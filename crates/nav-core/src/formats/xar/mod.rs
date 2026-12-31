//! Bounded xar container parsing — the *metadata* of a macOS `.pkg` (structure,
//! signature, install-script contents). Payload inspection is out of scope,
//! deferred to §6.1/§6.2's explicit-command path.
//!
//! Layout: 28-byte BE header, then a zlib-compressed XML table of contents,
//! then the heap. The TOC is a *tree* — a nested `.pkg` is a
//! `<file type="directory">` with children — so it carries §6.2's depth ceiling.
//!
//! Two format quirks, both confirmed against real packages:
//! - A `<file>`'s `<name>` can appear *after* its children, so paths are
//!   resolved in a second pass once every node's name is known.
//! - The `encoding` attribute is unreliable: `application/x-gzip` entries are
//!   really zlib, and `Scripts` (`application/octet-stream`) is really gzip.
//!   [`read_entry`] dispatches on the leading bytes (gzip, zlib, bzip2).
//!
//! Hand-written per §3. XML goes through [`crate::formats::xml`], shared with the plist
//! reader so there is only one XML implementation to fuzz.

use crate::formats::bytes::{be_u16, be_u32, be_u64};
use crate::formats::decode::DecodeError;
use crate::formats::inflate;

mod budget;
mod entry;
mod toc;

use entry::{decode_entry, held_entry};
use toc::walk_toc;

pub use budget::ReadBudget;
pub use entry::{entry_allowance, entry_cost, NestedEntry, NestedRead, NestedSink};

/// `xar!`, read big-endian.
const XAR_MAGIC: u32 = 0x7861_7221;
/// Size of the fixed header this parser understands.
const XAR_HEADER_LEN: usize = 28;
/// Sanity ceiling; real headers are exactly 28 bytes.
const MAX_HEADER_LEN: usize = 1024;
/// The only xar version this parser implements (every `.pkg` in the wild).
const SUPPORTED_VERSION: u16 = 1;

/// Ceilings applied while reading a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XarLimits {
    /// Maximum inflated TOC size.
    pub max_toc_bytes: usize,
    /// Maximum `<file>` nodes recorded.
    pub max_entries: usize,
    /// Maximum nesting depth of `<file>` elements — §6.2's recursion-depth
    /// limit, whose default is 4.
    pub max_depth: usize,
    /// Maximum decompressed size of any single heap entry read back.
    pub max_entry_bytes: usize,
    /// Maximum total of compressed bytes consumed plus decoded bytes produced
    /// reading entries back from the heap across one archive.
    pub max_read_back_bytes: usize,
}

impl Default for XarLimits {
    fn default() -> Self {
        XarLimits {
            max_toc_bytes: 8 * 1024 * 1024,
            max_entries: 10_000,
            max_depth: 4,
            max_entry_bytes: 4 * 1024 * 1024,
            max_read_back_bytes: 256 * 1024 * 1024,
        }
    }
}

/// The fixed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XarHeader {
    pub header_size: u16,
    pub version: u16,
    pub toc_len_compressed: u64,
    pub toc_len_uncompressed: u64,
    /// 0 none, 1 sha1, 2 md5, 3 sha256, 4 sha512.
    pub checksum_alg: u32,
}

/// What a TOC entry claims to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XarKind {
    File,
    Directory,
    /// Anything else the TOC named (symlink, fifo, …), kept verbatim.
    Other(String),
    /// No `<type>` element present.
    Unspecified,
}

/// One `<file>` node from the TOC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XarFile {
    /// `/`-joined path from this node and its ancestors. Never normalized.
    pub path: String,
    /// Final path component.
    pub name: String,
    /// Nesting depth; 0 for a top-level entry.
    pub depth: usize,
    pub kind: XarKind,
    /// `<encoding style>`, if present. Advisory only — see module docs.
    pub encoding: Option<String>,
    /// Offset of this entry's bytes within the heap.
    pub offset: Option<u64>,
    /// Stored (still-compressed) length in the heap.
    pub length: Option<u64>,
    /// Claimed size after decompression. A declaration, not a fact.
    pub size: Option<u64>,
}

impl XarFile {
    /// Whether Phase 0a may read this entry back. Excludes `Payload`, which has
    /// the same gzip+cpio shape as `Scripts` but is deferred by §6.1.
    pub fn is_metadata_entry(&self) -> bool {
        matches!(
            self.name.as_str(),
            "PackageInfo" | "Distribution" | "Scripts"
        )
    }
}

/// The TOC's own `<signature>` (a direct child of `<toc>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XarSignature {
    /// e.g. `RSA`, or `CMS` for a notarized package.
    pub style: String,
    pub offset: Option<u64>,
    pub size: Option<u64>,
}

/// Why a walk stopped early. A halt means the view is partial — the caller
/// degrades completeness rather than reporting a clean scan (§10, §11.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XarHalt {
    /// Header is self-inconsistent (e.g. claims to be smaller than 28 bytes).
    BadHeader,
    /// Declares a xar version this parser doesn't implement; parsing it as v1
    /// would risk silent overclaiming (§10/§11.8).
    UnsupportedVersion,
    /// The TOC's byte range lies outside the data we hold (lying header, or a
    /// bounded read that stopped short).
    TocOutOfRange,
    /// The TOC inflates to more than `max_toc_bytes`, or its inflate passes
    /// its work cap or the caller's work limit (`parse_metered`); its
    /// declared size is ignored, as libxar ignores it. Not a maliciousness
    /// finding on its own (§6.2).
    TocTooLarge,
    /// The TOC is not a valid zlib stream.
    TocUndecodable,
    /// The TOC inflated but is not well-formed UTF-8 XML we can walk, holds a
    /// `<!DOCTYPE>` or other declaration, holds a base64 `<name>` that can't
    /// be decoded as libxar would, or has more namespace declarations in
    /// scope at once than NAV tracks (§6.2).
    TocMalformed,
    /// Hit `max_entries`.
    EntryLimit,
    /// Hit `max_depth` — §6.2's bounded recursion for nested containers.
    DepthLimit,
    /// The entries' full paths would total more than twice `max_toc_bytes`.
    PathLimit,
}

/// Bytes of resolved [`XarFile::path`]s allowed per byte of `max_toc_bytes`
/// (§6.2).
const PATH_BYTES_PER_TOC_BYTE: usize = 2;

/// A parsed container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XarArchive {
    pub header: XarHeader,
    pub files: Vec<XarFile>,
    pub signature: Option<XarSignature>,
    /// `style` of the TOC's own `<checksum>` (`sha1`, `md5`, `sha256`, …).
    pub checksum_style: Option<String>,
    /// Absolute offset where the heap begins.
    pub heap_start: u64,
    pub halted: Option<XarHalt>,
    /// Work the TOC's inflate did, failed or not: bytes written plus
    /// `inflate`'s block charges (§11.12); 0 if none was attempted.
    pub toc_bytes: usize,
}

impl XarArchive {
    pub fn is_complete(&self) -> bool {
        self.halted.is_none()
    }

    /// End of the recorded signature's heap range (absolute), or `None` if it
    /// lacks an `offset`, has no non-zero `size`, or the range overflows.
    pub fn signature_end(&self) -> Option<u64> {
        let sig = self.signature.as_ref()?;
        let (offset, size) = (sig.offset?, sig.size?);
        if size == 0 {
            return None;
        }
        self.heap_start.checked_add(offset)?.checked_add(size)
    }

    /// True when the root `<toc>`'s signature has an `offset` and a non-zero
    /// `size` whose heap range lies within `source_len`, the whole archive's
    /// length. Presence only: validity is not checked (§5.2).
    pub fn has_plausible_signature(&self, source_len: u64) -> bool {
        self.signature_end().is_some_and(|end| end <= source_len)
    }

    /// The entries Phase 0a is allowed to read back — see
    /// [`XarFile::is_metadata_entry`].
    pub fn metadata_entries(&self) -> impl Iterator<Item = &XarFile> {
        self.files.iter().filter(|f| f.is_metadata_entry())
    }
}

/// Why a heap entry could not be read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XarEntryError {
    /// The TOC gave no offset/length for this entry.
    NoHeapLocation,
    /// The entry's bytes lie outside the data we hold. A completeness problem,
    /// not corruption: with a bounded read a large installer's entry can just
    /// be past the end of what was read.
    OutOfRange,
    /// The entry's bytes are not a compression format we recognize.
    UnknownEncoding,
    /// Decompression failed or exceeded `max_entry_bytes` or inflate's work cap.
    Undecodable(DecodeError),
}

impl XarEntryError {
    /// The read stopped at a size or work limit.
    pub const BUDGET_EXCEEDED: XarEntryError =
        XarEntryError::Undecodable(DecodeError::BudgetExceeded);
}

/// True if `data` opens with the xar magic (`xar!`). [`parse`] uses this same
/// check to decide whether `data` is a package at all, so the two can't drift.
pub(crate) fn has_xar_magic(data: &[u8]) -> bool {
    be_u32(data, 0) == Some(XAR_MAGIC)
}

/// Parse a xar container's header and table of contents.
///
/// `None` only when `data` doesn't start with the xar magic (not a package).
/// Once the magic matches, every later failure yields an archive carrying a
/// [`XarHalt`] — the header and recovered entries are still evidence.
pub fn parse(data: &[u8], limits: &XarLimits) -> Option<XarArchive> {
    parse_metered(data, limits, usize::MAX).map(|(archive, _)| archive)
}

/// [`parse`], with the TOC inflate's metered work (output plus block
/// charges, [`XarArchive::toc_bytes`]) capped at `max_toc_work`, a stop
/// there halting [`XarHalt::TocTooLarge`]. The flag is true when that cap
/// refused output or a block charge, even if `max_toc_bytes` would have
/// stopped a later block anyway.
pub(crate) fn parse_metered(
    data: &[u8],
    limits: &XarLimits,
    max_toc_work: usize,
) -> Option<(XarArchive, bool)> {
    if !has_xar_magic(data) {
        return None;
    }

    let header = XarHeader {
        header_size: be_u16(data, 4)?,
        version: be_u16(data, 6)?,
        toc_len_compressed: be_u64(data, 8)?,
        toc_len_uncompressed: be_u64(data, 16)?,
        checksum_alg: be_u32(data, 24)?,
    };

    // From here on, never return `None` — that would report a damaged package
    // as "not a package".
    let mut archive = XarArchive {
        header,
        files: Vec::new(),
        signature: None,
        checksum_style: None,
        heap_start: 0,
        halted: None,
        toc_bytes: 0,
    };

    let header_size = header.header_size as usize;
    if !(XAR_HEADER_LEN..=MAX_HEADER_LEN).contains(&header_size) {
        archive.halted = Some(XarHalt::BadHeader);
        return Some((archive, false));
    }
    if header.version != SUPPORTED_VERSION {
        archive.halted = Some(XarHalt::UnsupportedVersion);
        return Some((archive, false));
    }

    let toc_end = match header_size.checked_add(usize_or_max(header.toc_len_compressed)) {
        Some(e) => e,
        None => {
            archive.halted = Some(XarHalt::TocOutOfRange);
            return Some((archive, false));
        }
    };
    archive.heap_start = toc_end as u64;

    let Some(toc_compressed) = data.get(header_size..toc_end) else {
        archive.halted = Some(XarHalt::TocOutOfRange);
        return Some((archive, false));
    };
    if toc_compressed.is_empty() {
        archive.halted = Some(XarHalt::TocUndecodable);
        return Some((archive, false));
    }

    // libxar ignores the declared uncompressed size, so only the cap bounds it.
    let mut toc = Vec::new();
    let (_, paid, result) = inflate::zlib_decompress_metered_to(
        toc_compressed,
        limits.max_toc_bytes,
        max_toc_work,
        &mut |b| toc.extend_from_slice(b),
    );
    archive.toc_bytes = paid.work;
    if let Err(e) = result {
        archive.halted = Some(match e {
            DecodeError::BudgetExceeded => XarHalt::TocTooLarge,
            _ => XarHalt::TocUndecodable,
        });
        return Some((archive, paid.refused));
    }

    walk_toc(&toc, limits, &mut archive);
    Some((archive, false))
}

/// Read one entry's bytes back out of the heap, decompressing under budget.
///
/// `data` must be the buffer handed to [`parse`]; an entry past it is
/// `OutOfRange`. Reads past an in-memory prefix go through [`ReadBudget`].
pub fn read_entry(
    data: &[u8],
    archive: &XarArchive,
    file: &XarFile,
    limits: &XarLimits,
) -> Result<Vec<u8>, XarEntryError> {
    match read_entry_partial(data, archive, file, limits)? {
        (bytes, None) => Ok(bytes),
        (_, Some(e)) => Err(e),
    }
}

/// Like [`read_entry`], but an entry that fails partway (a compressed one
/// that breaks, a stored one over `max_entry_bytes`) still yields the bytes
/// before the failure, which may include an unverified or cut-short final
/// block. `Ok((bytes, None))` is a full read; `Ok((bytes, Some(err)))` is a
/// non-empty partial one. Callers must treat the latter as incomplete
/// evidence, never as a clean read.
pub fn read_entry_partial(
    data: &[u8],
    archive: &XarArchive,
    file: &XarFile,
    limits: &XarLimits,
) -> Result<(Vec<u8>, Option<XarEntryError>), XarEntryError> {
    decode_entry(&held_entry(data, archive, file)?, limits)
}

fn usize_or_max(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

#[cfg(test)]
/// A xar whose TOC is `toc_body` inside `<xar><toc>`, zlib-wrapped as one
/// stored block (test TOCs are far below 64 KiB).
pub(crate) fn toc_xar_bytes(toc_body: &str) -> Vec<u8> {
    let toc = format!("<?xml version=\"1.0\"?><xar><toc>{toc_body}</toc></xar>");
    let len = toc.len() as u16;
    let mut z = vec![0x78, 0x01, 0x01];
    z.extend_from_slice(&len.to_le_bytes());
    z.extend_from_slice(&(!len).to_le_bytes());
    z.extend_from_slice(toc.as_bytes());
    z.extend_from_slice(&inflate::checksum::adler32(toc.as_bytes()).to_be_bytes());
    xar_from_zlib_toc(&z, toc.len() as u64)
}

#[cfg(test)]
/// A version-1 xar whose TOC is the zlib stream `z`, declaring
/// `toc_len_uncompressed` bytes once inflated.
pub(crate) fn xar_from_zlib_toc(z: &[u8], toc_len_uncompressed: u64) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"xar!");
    v.extend_from_slice(&28u16.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&(z.len() as u64).to_be_bytes());
    v.extend_from_slice(&toc_len_uncompressed.to_be_bytes());
    v.extend_from_slice(&1u32.to_be_bytes());
    v.extend_from_slice(z);
    v
}

#[cfg(test)]
/// [`stored_zlib`] with `n` empty stored blocks ahead of `toc`: each costs
/// inflate a block charge and decodes to nothing.
pub(crate) fn padded_zlib(toc: &[u8], n: usize) -> Vec<u8> {
    let stored = stored_zlib(toc);
    let mut z = stored[..2].to_vec();
    for _ in 0..n {
        z.extend_from_slice(&[0x00, 0x00, 0x00, 0xff, 0xff]);
    }
    z.extend_from_slice(&stored[2..]);
    z
}

#[cfg(test)]
/// A zlib stream holding `toc` (under 64 KiB) as one stored block.
pub(crate) fn stored_zlib(toc: &[u8]) -> Vec<u8> {
    let len = toc.len() as u16;
    let mut z = vec![0x78, 0x01, 0x01];
    z.extend_from_slice(&len.to_le_bytes());
    z.extend_from_slice(&(!len).to_le_bytes());
    z.extend_from_slice(toc);
    z.extend_from_slice(&inflate::checksum::adler32(toc).to_be_bytes());
    z
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod oracle_tests;
