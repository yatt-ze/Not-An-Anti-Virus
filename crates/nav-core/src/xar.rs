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
//! Hand-written per §3. XML goes through [`crate::xml`], shared with the plist
//! reader so there is only one XML implementation to fuzz.

use crate::budget::ShareBudget;
use crate::context::MAX_RANGE_READ;
use crate::decode::DecodeError;
use crate::inflate;
use crate::source::ByteSource;
use crate::xml::{self, Event, Next, Scanner};
use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::HashMap;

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
    /// The TOC inflates to more than `max_toc_bytes` or exceeds inflate's
    /// work cap; its declared size is ignored, as libxar ignores it. Not a
    /// maliciousness finding on its own (§6.2).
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
        return Some(archive);
    }
    if header.version != SUPPORTED_VERSION {
        archive.halted = Some(XarHalt::UnsupportedVersion);
        return Some(archive);
    }

    let toc_end = match header_size.checked_add(usize_or_max(header.toc_len_compressed)) {
        Some(e) => e,
        None => {
            archive.halted = Some(XarHalt::TocOutOfRange);
            return Some(archive);
        }
    };
    archive.heap_start = toc_end as u64;

    let Some(toc_compressed) = data.get(header_size..toc_end) else {
        archive.halted = Some(XarHalt::TocOutOfRange);
        return Some(archive);
    };
    if toc_compressed.is_empty() {
        archive.halted = Some(XarHalt::TocUndecodable);
        return Some(archive);
    }

    // libxar ignores the declared uncompressed size, so only the cap bounds it.
    let mut toc = Vec::new();
    let (_, paid, result) = inflate::zlib_decompress_metered_to(
        toc_compressed,
        limits.max_toc_bytes,
        usize::MAX,
        &mut |b| toc.extend_from_slice(b),
    );
    archive.toc_bytes = paid.work;
    if let Err(e) = result {
        archive.halted = Some(match e {
            DecodeError::BudgetExceeded => XarHalt::TocTooLarge,
            _ => XarHalt::TocUndecodable,
        });
        return Some(archive);
    }

    walk_toc(&toc, limits, &mut archive);
    Some(archive)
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

/// Where `file`'s bytes lie in `src`: absolute start and length. `OutOfRange`
/// if the range overflows or runs past the source's end (held bytes count).
fn entry_span(
    src: &(impl ByteSource + ?Sized),
    archive: &XarArchive,
    file: &XarFile,
) -> Result<(u64, usize), XarEntryError> {
    let (offset, length) = match (file.offset, file.length) {
        (Some(o), Some(l)) => (o, l),
        _ => return Err(XarEntryError::NoHeapLocation),
    };
    let start = archive
        .heap_start
        .checked_add(offset)
        .ok_or(XarEntryError::OutOfRange)?;
    let end = start.checked_add(length).ok_or(XarEntryError::OutOfRange)?;
    let len = usize::try_from(length).map_err(|_| XarEntryError::OutOfRange)?;
    if end > src.source_len().max(src.held_len()) {
        return Err(XarEntryError::OutOfRange);
    }
    Ok((start, len))
}

/// The entry's bytes, if `src` holds all of them in memory.
fn held_entry<'s>(
    src: &'s (impl ByteSource + ?Sized),
    archive: &XarArchive,
    file: &XarFile,
) -> Result<Cow<'s, [u8]>, XarEntryError> {
    let (start, len) = entry_span(src, archive, file)?;
    if start + len as u64 > src.held_len() {
        return Err(XarEntryError::OutOfRange);
    }
    src.read_range(start, len).ok_or(XarEntryError::OutOfRange)
}

/// Most leading bytes of an entry read to price and dispatch it: enough for
/// every magic [`raw_cost`] and [`may_nest`] check.
const PROBE_LEN: usize = 16;

/// Up to [`PROBE_LEN`] leading bytes of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Probe {
    bytes: [u8; PROBE_LEN],
    len: usize,
}

impl Probe {
    fn new(bytes: &[u8]) -> Self {
        let len = bytes.len().min(PROBE_LEN);
        let mut probe = Probe {
            bytes: [0; PROBE_LEN],
            len,
        };
        probe.bytes[..len].copy_from_slice(&bytes[..len]);
        probe
    }

    fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// A probe read from disk at one entry start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedProbe {
    probe: Probe,
    /// Shortest probe length whose read failed; no longer one is retried.
    failed_at: Option<usize>,
    /// Probe disk bytes charged but not yet netted from an input charge.
    credit: usize,
}

/// An entry's span and its probed leading bytes.
#[derive(Debug, Clone, Copy)]
struct Head {
    start: u64,
    len: usize,
    probe: Probe,
}

impl Head {
    /// The entry's first `min(len, PROBE_LEN)` bytes.
    fn header(&self) -> &[u8] {
        let probe = self.probe.get();
        probe.get(..self.len).unwrap_or(probe)
    }
}

/// Reads `len` bytes at `start`, borrowed when `src` holds them all.
/// Otherwise reads from disk only what lies past both `src.held_len()` and
/// `known` (bytes already read at `start`), so no byte is fetched twice;
/// [`disk_bytes`] is that count.
fn fetch<'s>(
    src: &'s (impl ByteSource + ?Sized),
    start: u64,
    len: usize,
    known: &[u8],
) -> Option<Cow<'s, [u8]>> {
    let end = start.checked_add(len as u64)?;
    let held = src.held_len();
    if end <= held {
        return src.read_range(start, len);
    }
    let mut buf = Vec::with_capacity(len);
    let in_memory = usize::try_from(held.saturating_sub(start)).ok()?;
    if in_memory > 0 {
        buf.extend_from_slice(&src.read_range(start, in_memory)?);
    }
    let known = known.get(..len).unwrap_or(known);
    buf.extend_from_slice(known.get(buf.len()..).unwrap_or_default());
    let have = buf.len();
    if have < len {
        buf.resize(len, 0);
        src.read_exact_at(start + have as u64, &mut buf[have..])?;
    }
    Some(Cow::Owned(buf))
}

/// Bytes [`fetch`] reads from disk for the same arguments.
fn disk_bytes(src: &(impl ByteSource + ?Sized), start: u64, len: usize, known: usize) -> usize {
    let end = start.saturating_add(len as u64);
    let from = src
        .held_len()
        .max(start.saturating_add(known.min(len) as u64));
    usize::try_from(end.saturating_sub(from)).unwrap_or(usize::MAX)
}

/// An xz stream: a format with no decoder here.
fn is_xz(raw: &[u8]) -> bool {
    raw.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00])
}

/// What [`ReadBudget::read_entry_partial`] charges for `file`'s input: its heap
/// length, or for a bzip2 stream at least one block of its declared size.
/// `Err` for an entry that cannot be located, or is xz (reading it costs
/// nothing). `data` as for [`read_entry`].
pub fn entry_cost(
    data: &[u8],
    archive: &XarArchive,
    file: &XarFile,
) -> Result<usize, XarEntryError> {
    let raw = held_entry(data, archive, file)?;
    raw_cost(&raw, raw.len())
}

/// [`entry_cost`] of an entry of `len` bytes opening with `header`.
fn raw_cost(header: &[u8], len: usize) -> Result<usize, XarEntryError> {
    if is_xz(header) {
        return Err(XarEntryError::UnknownEncoding);
    }
    Ok(match crate::bzip2::block_size(header) {
        Some(block) => len.max(block),
        None => len,
    })
}

/// Whether [`decode_entry`] reads `raw` as zlib, the one encoding split for a
/// nested layer. Stored bytes cannot be gzip (stored gzip is decoded as gzip);
/// gzip-in-gzip is out of scope; bzip2's input charge is a block of decode
/// work, so a third for it would only leave entries unread.
fn may_nest(raw: &[u8]) -> bool {
    !is_xz(raw)
        && !crate::bzip2::has_bzip2_magic(raw)
        && !inflate::has_gzip_magic(raw)
        && inflate::has_zlib_header(raw)
}

/// The allowance a read of `file` needs to take all its input: [`entry_cost`]
/// times 3 for a [`ReadBudget::read_entry_nested`] read of a zlib entry
/// (`nested`), else times 2. Errors as `entry_cost`; `data` as for
/// [`read_entry`] ([`ReadBudget::entry_allowance`] probes past a prefix).
pub fn entry_allowance(
    data: &[u8],
    archive: &XarArchive,
    file: &XarFile,
    nested: bool,
) -> Result<usize, XarEntryError> {
    let raw = held_entry(data, archive, file)?;
    allowance(&raw, raw.len(), nested)
}

/// [`entry_allowance`] of an entry of `len` bytes opening with `header`.
fn allowance(header: &[u8], len: usize, nested: bool) -> Result<usize, XarEntryError> {
    let cost = raw_cost(header, len)?;
    let parts = if nested && may_nest(header) { 3 } else { 2 };
    Ok(cost.saturating_mul(parts))
}

/// Decodes one entry's raw heap bytes under `limits`; results as [`read_entry_partial`].
fn decode_entry(
    raw: &[u8],
    limits: &XarLimits,
) -> Result<(Vec<u8>, Option<XarEntryError>), XarEntryError> {
    let mut bytes = Vec::new();
    let caps = Caps::all(limits.max_entry_bytes, usize::MAX);
    let decoded = decode_entry_to(raw, caps, &mut |b| bytes.extend_from_slice(b));
    decoded.result.map(|gap| (bytes, gap))
}

/// Where [`ReadBudget::read_entry_nested`] sends what it decodes.
pub trait NestedSink {
    /// The decoded entry, or the first member of a gzip inside it, in order;
    /// if none of that member decoded, the gzip's bytes from where its decoder
    /// stopped.
    fn first(&mut self, bytes: &[u8]);
    /// The gzip members after the first, decoded and joined: the nested
    /// gzip's, then the entry's own. Never part of a gap.
    fn later(&mut self, bytes: &[u8]);
    /// Called between the nested gzip's later members and the entry's own.
    fn later_from_entry(&mut self) {}
}

/// A [`ReadBudget::read_entry_partial_nested`] result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedRead<'d> {
    /// Why the outer output is not the whole entry or first member, if it is not.
    pub gap: Option<XarEntryError>,
    /// The outer output when it is a gzip, held for [`ReadBudget::decode_nested`];
    /// otherwise `None`, and the output went to [`NestedSink::first`].
    pub held: Option<Vec<u8>>,
    /// Bytes the outer read decoded, held or sent.
    pub written: usize,
    /// The input read: borrowed from an in-memory source, owned once read
    /// from disk. [`NestedRead::rest`] is its tail from `rest_at`.
    input: Cow<'d, [u8]>,
    rest_at: usize,
}

impl NestedRead<'_> {
    /// The input past a gzip entry's first member (empty if none, or if that
    /// member did not decode in full), already charged as input.
    pub fn rest(&self) -> &[u8] {
        self.input.get(self.rest_at..).unwrap_or_default()
    }
}

/// A [`ReadBudget::read_entry_nested`] result; the bytes went to the sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedEntry {
    /// The nested gzip's input past where it failed, when some of it decoded;
    /// at most `max_entry_bytes`.
    pub unread: Vec<u8>,
    /// `unread` stops short of the end of that input.
    pub unread_cut: bool,
    /// Why [`NestedSink::first`] did not get the whole entry or first member.
    pub gap: Option<XarEntryError>,
}

/// Output ceilings for [`decode_entry_to`], by encoding.
#[derive(Debug, Clone, Copy)]
struct Caps {
    /// A gzip or zlib stream's output.
    stream: usize,
    /// A gzip or zlib stream's output plus block work (input not counted).
    max_paid: usize,
    bzip2: usize,
    stored: usize,
}

impl Caps {
    /// Every encoding's output capped at `cap`.
    fn all(cap: usize, max_paid: usize) -> Self {
        Caps {
            stream: cap,
            max_paid,
            bzip2: cap,
            stored: cap,
        }
    }
}

/// A [`decode_entry_to`] result.
struct Decoded {
    /// The gap, or `Err` when the decode failed having written nothing.
    result: Result<Option<XarEntryError>, XarEntryError>,
    /// Bytes written to the sink.
    written: usize,
    /// The output cap that applied to this entry's encoding.
    cap: usize,
    /// Just past the first member of a gzip entry that decoded in full, else
    /// the input's length.
    end: usize,
    /// Inflate's block work; 0 for other encodings.
    blocks: usize,
    /// `max_paid` alone stopped the decode ([`inflate::Paid::capped`]).
    capped: bool,
    /// Read as a gzip or zlib stream (not stored bytes or bzip2).
    stream: bool,
    /// Copied as stored bytes, not decompressed.
    stored: bool,
    /// Input a stream read before it ended or stopped; 0 for other encodings.
    consumed: usize,
}

impl Decoded {
    /// The decode error the result stopped on, if any.
    fn stop_error(&self) -> Option<DecodeError> {
        match self.result {
            Ok(Some(XarEntryError::Undecodable(e))) | Err(XarEntryError::Undecodable(e)) => Some(e),
            _ => None,
        }
    }
}

/// Decodes one entry's raw heap bytes under `caps`, sending the output to
/// `out`. On failure `out` has had everything written before it.
fn decode_entry_to(raw: &[u8], caps: Caps, out: &mut inflate::Sink) -> Decoded {
    let plain = |result: Result<Option<XarEntryError>, XarEntryError>, written, cap| Decoded {
        // Decoded bytes are kept as evidence for every error kind (§5.2).
        result: match result {
            Ok(Some(e)) if written == 0 => Err(e),
            result => result,
        },
        written,
        cap,
        end: raw.len(),
        blocks: 0,
        capped: false,
        stream: false,
        stored: false,
        consumed: 0,
    };
    let gap = |result: Result<(), DecodeError>| Ok(result.err().map(XarEntryError::Undecodable));
    let stream = |result, paid: inflate::Paid, end, consumed| Decoded {
        end,
        blocks: paid.work - paid.output,
        capped: paid.capped,
        stream: true,
        consumed,
        ..plain(gap(result), paid.output, caps.stream)
    };
    if inflate::has_gzip_magic(raw) {
        let (used, paid, result) =
            inflate::gzip_decompress_metered_to(raw, caps.stream, caps.max_paid, out);
        // The 8-byte trailer follows the consumed input.
        let end = match result {
            Ok(()) => used.saturating_add(8).min(raw.len()),
            Err(_) => raw.len(),
        };
        return stream(result, paid, end, used);
    }
    // Dispatch on the bytes, not the `encoding` attribute (see module docs).
    // Formats we have no decoder for (xz) must not come back as "stored" text.
    if is_xz(raw) {
        plain(Err(XarEntryError::UnknownEncoding), 0, 0)
    } else if crate::bzip2::has_bzip2_magic(raw) {
        let (bytes, result) = crate::bzip2::bzip2_decompress_partial(raw, caps.bzip2);
        if !bytes.is_empty() {
            out(&bytes);
        }
        plain(gap(result), bytes.len(), caps.bzip2)
    } else if raw.first().is_some_and(|b| b & 0x0f == 8) {
        // Plausible zlib CMF; if the header checks fail, treat it as stored.
        let (used, paid, result) =
            inflate::zlib_decompress_metered_to(raw, caps.stream, caps.max_paid, out);
        match result {
            // A header failure writes nothing.
            Err(DecodeError::BadHeader) => {
                let (result, written) = stored(raw, caps.stored, out);
                Decoded {
                    stored: true,
                    ..plain(result, written, caps.stored)
                }
            }
            result => stream(result, paid, raw.len(), used),
        }
    } else {
        let (result, written) = stored(raw, caps.stored, out);
        Decoded {
            stored: true,
            ..plain(result, written, caps.stored)
        }
    }
}

/// Whether a decode that stopped on `err` was stopped by the entry's allowance:
/// a budget stop under a cap below `max_entry_bytes` (`below_max`), or at
/// inflate's paid cap alone (`capped`).
fn stopped_by_share(err: Option<DecodeError>, below_max: bool, capped: bool) -> bool {
    err == Some(DecodeError::BudgetExceeded) && (below_max || capped)
}

/// How many times `max_entry_bytes` a nested read holds of a gzip its outer
/// layer decodes to (§5.2, #123).
const HELD_ENTRY_MULTIPLE: usize = 4;

/// Routes a nested read's outer output: held, up to a cap, when it opens with
/// gzip magic (a layer for [`ReadBudget::decode_nested`]), else passed to
/// [`NestedSink::first`].
enum Route {
    /// Fewer than two bytes seen.
    Undecided(Vec<u8>),
    Held(Vec<u8>),
    Passing,
}

impl Route {
    /// Routes `bytes`; returns false if some were dropped past `cap`.
    fn push(&mut self, bytes: &[u8], cap: usize, sink: &mut dyn NestedSink) -> bool {
        match self {
            Route::Undecided(head) => {
                head.extend_from_slice(bytes);
                if head.len() >= 2 {
                    let head = std::mem::take(head);
                    if inflate::has_gzip_magic(&head) {
                        *self = Route::Held(Vec::new());
                        return self.push(&head, cap, sink);
                    }
                    sink.first(&head);
                    *self = Route::Passing;
                }
                true
            }
            Route::Held(held) => {
                let room = cap.saturating_sub(held.len());
                held.extend_from_slice(bytes.get(..room).unwrap_or(bytes));
                bytes.len() <= room
            }
            Route::Passing => {
                sink.first(bytes);
                true
            }
        }
    }

    /// The held gzip, if any, after passing on an undecided byte.
    fn finish(self, sink: &mut dyn NestedSink) -> Option<Vec<u8>> {
        match self {
            Route::Undecided(head) => {
                if !head.is_empty() {
                    sink.first(&head);
                }
                None
            }
            Route::Held(held) => Some(held),
            Route::Passing => None,
        }
    }
}

/// Work spent reading entries back from one archive's heap (§6.2): compressed
/// bytes consumed, decoded bytes produced and inflate's block work, against
/// an archive-wide total and a per-entry allowance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadBudget {
    limits: XarLimits,
    shares: ShareBudget,
    cut_by_share: bool,
    cut_at_limit: bool,
    input_over_share: bool,
    /// Bytes decompressed, nested layers included.
    decoded: usize,
    /// Probes read from disk, by entry start.
    probes: HashMap<u64, CachedProbe>,
}

impl ReadBudget {
    /// A fresh budget of `limits.max_read_back_bytes`; `limits` also governs
    /// later reads. Until [`ReadBudget::start_entry`] the whole budget is
    /// the entry allowance.
    pub fn new(limits: &XarLimits) -> Self {
        ReadBudget {
            limits: *limits,
            shares: ShareBudget::new(limits.max_read_back_bytes),
            cut_by_share: false,
            cut_at_limit: false,
            input_over_share: false,
            decoded: 0,
            probes: HashMap::new(),
        }
    }

    /// [`entry_allowance`] for an entry anywhere in `src`: its leading bytes
    /// are probed past `src.held_len()` if need be, as [`ReadBudget::charge`]d
    /// disk reads. `BudgetExceeded` if the allowance cannot pay for the probe.
    pub fn entry_allowance(
        &mut self,
        src: &(impl ByteSource + ?Sized),
        archive: &XarArchive,
        file: &XarFile,
        nested: bool,
    ) -> Result<usize, XarEntryError> {
        let head = self.head(src, archive, file)?;
        allowance(head.header(), head.len, nested)
    }

    /// `file`'s span and first `min(len, PROBE_LEN)` bytes. Bytes `src` holds
    /// are free; disk bytes are charged before they are read, and a probe is
    /// read once per entry start (later entries there reuse it).
    fn head(
        &mut self,
        src: &(impl ByteSource + ?Sized),
        archive: &XarArchive,
        file: &XarFile,
    ) -> Result<Head, XarEntryError> {
        let (start, len) = entry_span(src, archive, file)?;
        let want = len.min(PROBE_LEN);
        let head = |probe| Ok(Head { start, len, probe });
        if want == 0 {
            return head(Probe::new(&[]));
        }
        let cached = self.probes.get(&start).copied();
        let known = cached.map_or(Probe::new(&[]), |c| c.probe);
        if known.len >= want {
            return head(known);
        }
        if cached.and_then(|c| c.failed_at).is_some_and(|f| want >= f) {
            return Err(XarEntryError::OutOfRange);
        }
        let disk = disk_bytes(src, start, want, known.len);
        if disk > self.shares.entry_remaining() {
            return Err(XarEntryError::BUDGET_EXCEEDED);
        }
        self.charge(disk);
        let read = fetch(src, start, want, known.get()).map(|b| Probe::new(&b));
        if disk > 0 {
            let mut c = cached.unwrap_or(CachedProbe {
                probe: known,
                failed_at: None,
                credit: 0,
            });
            c.credit += disk;
            match read {
                Some(p) => c.probe = p,
                None => c.failed_at = Some(c.failed_at.map_or(want, |f| f.min(want))),
            }
            self.probes.insert(start, c);
        }
        read.map_or(Err(XarEntryError::OutOfRange), head)
    }

    /// Takes up to `max` of the probe charge at `start` not yet netted out.
    fn take_probe_credit(&mut self, start: u64, max: usize) -> usize {
        let Some(c) = self.probes.get_mut(&start) else {
            return 0;
        };
        let taken = c.credit.min(max);
        c.credit -= taken;
        taken
    }

    /// Whether the last entry read stopped at its allowance before reaching
    /// `max_entry_bytes` (where that applies) or the end of what Installer
    /// reads (a stored entry's input, a stream's first member). Not set by
    /// corruption, by a stop at `max_entry_bytes`, by input cut past a
    /// complete stream, or by later gzip members. Reset by every read method,
    /// including on `Err`.
    pub fn last_cut_by_share(&self) -> bool {
        self.cut_by_share
    }

    /// Whether the last nested read stopped at a size limit instead: a bzip2
    /// entry's output at `max_entry_bytes`, or a gzip it decodes to past what
    /// is held of it. Reset by every read method, including on `Err`.
    pub fn last_cut_at_limit(&self) -> bool {
        self.cut_at_limit
    }

    /// Whether the last entry read was a gzip or zlib stream cut at its input
    /// share that had read more than half the input share of an entry given
    /// the whole budget. Reset by every read method, including on `Err`.
    pub fn last_input_over_share(&self) -> bool {
        self.input_over_share
    }

    /// Bytes still available across the archive.
    pub fn remaining(&self) -> usize {
        self.shares.remaining()
    }

    /// Bytes decompressed so far (§11.12); stored entries are not counted.
    pub fn decoded(&self) -> usize {
        self.decoded
    }

    /// Gives the next entry an equal share of what remains. `entries_left`
    /// counts it and every entry still to come. Call once before each entry,
    /// cheapest ([`entry_allowance`]) first, so unused allowance carries to later ones.
    pub fn start_entry(&mut self, entries_left: usize) {
        self.start_share(entries_left);
    }

    /// Gives the next entry one of `parts` equal shares of what remains;
    /// `parts` may exceed the entries to come to leave room for entries not
    /// yet known.
    pub fn start_share(&mut self, parts: usize) {
        self.shares.start_share(parts);
    }

    /// Charges `n` bytes against the archive total and the current entry's
    /// allowance (a nested layer, or an entry read). Saturates at zero.
    pub fn charge(&mut self, n: usize) {
        self.shares.charge(n);
    }

    /// The decoded-size cap for the current entry: the smaller of
    /// `limits.max_entry_bytes` and its allowance.
    pub fn entry_cap(&self) -> usize {
        self.limits
            .max_entry_bytes
            .min(self.shares.entry_remaining())
    }

    /// [`read_entry_partial`] under the current entry's allowance: at most half
    /// of it pays for input (a bzip2 entry at least one block), the rest is left
    /// for output and a gzip or zlib entry's block work, which stops the decode
    /// when it runs out. Charges the input read, the bytes returned and that
    /// work, nothing if the entry cannot be located, is xz, or does not fit.
    /// An entry longer than that half is cut, and then always reports
    /// `Undecodable(BudgetExceeded)` with non-empty bytes, or `Err`.
    pub fn read_entry_partial(
        &mut self,
        src: &(impl ByteSource + ?Sized),
        archive: &XarArchive,
        file: &XarFile,
    ) -> Result<(Vec<u8>, Option<XarEntryError>), XarEntryError> {
        let mut bytes = Vec::new();
        self.read_into(src, archive, file, false, &mut |b| {
            bytes.extend_from_slice(b)
        })
        .map(|read| (bytes, read.gap))
    }

    /// Reads an entry whose output may hold a nested gzip (`Scripts`), sending
    /// what it decodes to `sink`: the outer read as
    /// [`ReadBudget::read_entry_partial_nested`], then, if its output is gzip,
    /// that gzip's first member, then every later gzip member, all under the
    /// entry's allowance, which their decode work is charged to. Unlike
    /// [`ReadBudget::read_entry_partial`], output is not cut at
    /// `max_entry_bytes`: the allowance and inflate's work cap stop it. A
    /// bzip2 entry's output is still cut there, and a held gzip at four times
    /// it ([`ReadBudget::last_cut_at_limit`]). `Err` as `read_entry_partial`,
    /// with nothing sent. Sort such entries by [`entry_allowance`] with
    /// `nested` set.
    pub fn read_entry_nested(
        &mut self,
        src: &(impl ByteSource + ?Sized),
        archive: &XarArchive,
        file: &XarFile,
        sink: &mut dyn NestedSink,
    ) -> Result<NestedEntry, XarEntryError> {
        let read = self.read_entry_partial_nested(src, archive, file, sink)?;
        Ok(self.decode_nested(read, sink))
    }

    /// The rest of [`ReadBudget::read_entry_nested`] after its outer step:
    /// decodes a held gzip and any later members into `sink`. Call only with
    /// the result of the [`ReadBudget::read_entry_partial_nested`] just made
    /// on this budget.
    pub fn decode_nested(
        &mut self,
        read: NestedRead<'_>,
        sink: &mut dyn NestedSink,
    ) -> NestedEntry {
        let NestedRead {
            gap,
            held,
            input,
            rest_at,
            ..
        } = read;
        let mut entry = NestedEntry {
            unread: Vec::new(),
            unread_cut: false,
            gap,
        };
        if let Some(raw) = held {
            let (written, used, result, by_share) = self.decode_gzip(&raw, &mut |b| sink.first(b));
            self.cut_by_share |= by_share;
            match result {
                Ok(()) => {
                    // The trailer (CRC-32, ISIZE) follows the consumed input.
                    let rest = raw.get(used.saturating_add(8)..).unwrap_or_default();
                    self.decode_later_members(rest, sink);
                }
                Err(e) => {
                    entry.gap.get_or_insert(XarEntryError::Undecodable(e));
                    let left = raw.get(used..).unwrap_or_default();
                    if written == 0 {
                        sink.first(left);
                    } else {
                        let kept = left.get(..self.limits.max_entry_bytes).unwrap_or(left);
                        entry.unread = kept.to_vec();
                        entry.unread_cut = kept.len() < left.len() || gap.is_some();
                    }
                }
            }
        }
        sink.later_from_entry();
        self.decode_later_members(input.get(rest_at..).unwrap_or_default(), sink);
        entry
    }

    /// One gzip member of already-charged bytes into `out`, its output and
    /// block work charged and capped at the entry's allowance. Returns the
    /// bytes written, the input consumed, the result, and whether the
    /// allowance stopped it (every budget stop here is the allowance's).
    fn decode_gzip(
        &mut self,
        data: &[u8],
        out: &mut inflate::Sink,
    ) -> (usize, usize, Result<(), DecodeError>, bool) {
        let cap = self.shares.entry_remaining();
        let over = Err(DecodeError::BudgetExceeded);
        if cap == 0 {
            return (0, 0, over, true);
        }
        let (used, spent, result) = inflate::gzip_decompress_metered_to(data, cap, cap, out);
        self.charge(spent.work);
        self.decoded = self.decoded.saturating_add(spent.output);
        (spent.output, used, result, result == over)
    }

    /// Decodes the gzip members that open `rest` into [`NestedSink::later`],
    /// joined as `gunzip` joins them. Stops at bytes that do not start a
    /// member, at a member that fails (after what it decoded), or when the
    /// allowance is spent.
    fn decode_later_members(&mut self, mut rest: &[u8], sink: &mut dyn NestedSink) {
        while inflate::has_gzip_magic(rest) {
            let (_, used, result, _) = self.decode_gzip(rest, &mut |b| sink.later(b));
            if result.is_err() {
                break;
            }
            rest = rest.get(used.saturating_add(8)..).unwrap_or_default();
        }
    }

    /// The outer read of [`ReadBudget::read_entry_nested`]. A zlib entry gets
    /// at most a third of the allowance for input and half of the rest for
    /// output and block work, so the nested layer keeps at least a third of
    /// the allowance; other entries are read as by
    /// [`ReadBudget::read_entry_partial`], with output capped as
    /// `read_entry_nested` describes. Output that opens with gzip magic is
    /// held in the result, up to its cap; other output goes to
    /// [`NestedSink::first`].
    pub fn read_entry_partial_nested<'d>(
        &mut self,
        src: &'d (impl ByteSource + ?Sized),
        archive: &XarArchive,
        file: &XarFile,
        sink: &mut dyn NestedSink,
    ) -> Result<NestedRead<'d>, XarEntryError> {
        let mut route = Route::Undecided(Vec::new());
        let held_cap = self
            .limits
            .max_entry_bytes
            .saturating_mul(HELD_ENTRY_MULTIPLE);
        let mut kept_all = true;
        let read = self.read_into(src, archive, file, true, &mut |b| {
            kept_all &= route.push(b, held_cap, sink);
        });
        let held = route.finish(sink);
        let Read {
            mut gap,
            input,
            rest_at,
            written,
        } = read?;
        if !kept_all {
            self.cut_at_limit = true;
            gap.get_or_insert(XarEntryError::BUDGET_EXCEEDED);
        }
        Ok(NestedRead {
            gap,
            held,
            written,
            input,
            rest_at,
        })
    }

    /// The reads above, sending output to `out`; `nested` selects the split
    /// for [`may_nest`] entries. Input past `src.held_len()` is read only
    /// after it is charged, at most [`MAX_RANGE_READ`] of it; an entry longer
    /// than that is cut there, a gap but not a cut by its share.
    fn read_into<'d>(
        &mut self,
        src: &'d (impl ByteSource + ?Sized),
        archive: &XarArchive,
        file: &XarFile,
        nested: bool,
        out: &mut inflate::Sink,
    ) -> Result<Read<'d>, XarEntryError> {
        self.cut_by_share = false;
        self.cut_at_limit = false;
        self.input_over_share = false;
        let over = XarEntryError::BUDGET_EXCEEDED;
        let head = self.head(src, archive, file)?;
        let header = head.header();
        if is_xz(header) {
            return Err(XarEntryError::UnknownEncoding);
        }
        let nests = nested && may_nest(header);
        let divisor = if nests { 3 } else { 2 };
        let share = self.shares.entry_remaining() / divisor;
        if self.limits.max_entry_bytes == 0 {
            return Err(over);
        }
        if share == 0 {
            self.cut_by_share = true;
            return Err(over);
        }
        // One read past the prefix is at most `MAX_RANGE_READ`; a cut there is
        // a gap (unreadable), never a share cut.
        let readable = usize::try_from(src.held_len().saturating_sub(head.start))
            .unwrap_or(usize::MAX)
            .saturating_add(MAX_RANGE_READ);
        let (input_len, cost, cut, capped) = match crate::bzip2::block_size(header) {
            // A block is decoded before its first output byte is checked.
            Some(block) => {
                let cost = head.len.max(block);
                if cost > share {
                    self.cut_by_share = true;
                    return Err(over);
                }
                if head.len > readable {
                    return Err(over);
                }
                (head.len, cost, false, false)
            }
            None => {
                let input = head.len.min(share);
                let capped = input > readable;
                let input = input.min(readable);
                (input, input, head.len > input, capped)
            }
        };
        // Charged before the read, so a failed read still counts; probe bytes
        // inside the input were already charged by `head`.
        let probed = disk_bytes(src, head.start, input_len.min(head.probe.len), 0);
        let billed = self.take_probe_credit(head.start, probed);
        self.charge(cost - billed);
        let input =
            fetch(src, head.start, input_len, head.probe.get()).ok_or(XarEntryError::OutOfRange)?;
        // Output and block work; a nested entry leaves half for its inner layer.
        let max_paid = if nests {
            self.shares.entry_remaining() / 2
        } else {
            self.shares.entry_remaining()
        };
        let cap = self.entry_cap().min(max_paid);
        let caps = if nested {
            // Stored input is already within the allowance; bzip2 output is
            // held whole, so it keeps the entry cap.
            Caps {
                stream: max_paid,
                max_paid,
                bzip2: cap,
                stored: usize::MAX,
            }
        } else {
            Caps::all(cap, max_paid)
        };
        let decoded = decode_entry_to(&input, caps, out);
        // Below `max_entry_bytes` any budget stop is the allowance's: the cap is
        // then `max_paid`, which bounds the input too, so inflate's work cap
        // cannot trip. A nested stream's cap is always `max_paid`.
        let below_max = decoded.cap < self.limits.max_entry_bytes || (nested && decoded.stream);
        let err = decoded.stop_error();
        // A cut input stops a stored read, or a stream only if it ran out mid-stream.
        let cut_short = cut
            && match err {
                None => !decoded.stream,
                Some(e) => e == DecodeError::Truncated,
            };
        self.cut_by_share =
            (cut_short && !capped) || stopped_by_share(err, below_max, decoded.capped);
        self.cut_at_limit =
            nested && err == Some(DecodeError::BudgetExceeded) && !self.cut_by_share;
        // Half a lone entry's input share: a stream must itself be that long.
        let lone_share = self.limits.max_read_back_bytes / divisor;
        self.input_over_share = cut && !capped && decoded.consumed > lone_share / 2;
        self.charge(decoded.written);
        self.charge(decoded.blocks);
        if !decoded.stored {
            self.decoded = self.decoded.saturating_add(decoded.written);
        }
        let read = |gap| Read {
            gap,
            input,
            rest_at: decoded.end,
            written: decoded.written,
        };
        match (cut, decoded.result) {
            (true, Ok(_)) if decoded.written > 0 => Ok(read(Some(over))),
            (true, Ok(_) | Err(XarEntryError::Undecodable(_))) => Err(over),
            (_, result) => result.map(read),
        }
    }
}

/// A [`ReadBudget::read_into`] result: the gap, the input read, where a gzip
/// entry's input past its first member starts in it, and the bytes sent.
struct Read<'d> {
    gap: Option<XarEntryError>,
    input: Cow<'d, [u8]>,
    rest_at: usize,
    written: usize,
}

/// An entry stored without compression, sent to `out`, and the bytes sent.
/// Over `cap` it sends the first `cap` bytes with `BudgetExceeded`, or
/// nothing and `Err` if that is none.
fn stored(
    raw: &[u8],
    cap: usize,
    out: &mut inflate::Sink,
) -> (Result<Option<XarEntryError>, XarEntryError>, usize) {
    let over = XarEntryError::BUDGET_EXCEEDED;
    match raw.get(..cap) {
        Some(prefix) if prefix.len() < raw.len() => {
            if prefix.is_empty() {
                (Err(over), 0)
            } else {
                out(prefix);
                (Ok(Some(over)), prefix.len())
            }
        }
        _ => {
            if !raw.is_empty() {
                out(raw);
            }
            (Ok(None), raw.len())
        }
    }
}

// --- TOC walking ---------------------------------------------------------

/// A `<file>` node under construction. Fields arrive in no fixed order (and
/// `<name>` may follow the children), so paths are resolved in a second pass.
struct Node {
    parent: Option<usize>,
    name: Option<String>,
    kind: XarKind,
    encoding: Option<String>,
    offset: Option<u64>,
    length: Option<u64>,
    size: Option<u64>,
    depth: usize,
}

/// How libxar's TOC walk treats an element's children: which `<file>`s it
/// lists, and whose text it reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Before the first `<xar>` (at any depth), which libxar skips to.
    BeforeXar,
    /// From the first `<xar>` to its `<toc>` child: other children are read
    /// whole.
    Xar,
    /// From that `<toc>` to the end: a `<file>` child is an entry.
    Toc,
    /// A listed entry: a `<file>` child is an entry, the rest its properties.
    Entry,
    /// Inside a property, a `<signature>` or another `<toc>`, read whole.
    Skipped,
}

impl Scope {
    /// The scope of a child element `name` opened in this one.
    fn child(self, name: &str) -> Scope {
        match (self, name) {
            (Scope::BeforeXar, "xar") => Scope::Xar,
            (Scope::BeforeXar, _) => Scope::BeforeXar,
            (Scope::Xar, "toc") => Scope::Toc,
            (Scope::Toc | Scope::Entry, "file") => Scope::Entry,
            _ => Scope::Skipped,
        }
    }
}

fn walk_toc(toc: &[u8], limits: &XarLimits, archive: &mut XarArchive) {
    if !reads_as_utf8(toc) {
        archive.halted = Some(XarHalt::TocMalformed);
        return;
    }
    let mut sc = Scanner::new(toc);
    // Open elements as the XML nests them: well-formedness, namespace scope
    // and the root `<signature>`.
    let mut elems: Vec<&str> = Vec::new();
    // The same elements' names as written, prefix included.
    let mut qnames: Vec<&str> = Vec::new();
    // The elements libxar has open, with their scopes, and the document's
    // scope outside any of them. A self-closing `<file/>` stays open here
    // (libxar sees no end tag for it), so this can run deeper than `elems`.
    let mut ctx: Vec<(&str, Scope)> = Vec::new();
    let mut root = Scope::BeforeXar;
    let mut open_files: Vec<usize> = Vec::new();
    let mut nodes: Vec<Node> = Vec::new();
    let mut sig: Option<XarSignature> = None;
    // True while the recorded root-level `<signature>` is the open element.
    let mut in_sig = false;
    // A TOC with no `<toc>` child of the first `<xar>` must halt, not come
    // back "complete, zero files" (which reads as "package contains nothing").
    let mut saw_toc = false;
    // The open `<file>`'s `<name>` is `enctype="base64"`; a base64 name NAV
    // can't decode as libxar would leaves the TOC incomplete (#180).
    let mut name_b64 = false;
    let mut bad_name = false;
    let mut ns = Prefixes::default();

    loop {
        let next = sc.next_event();
        // libxml2 applies a DTD's entities and attribute defaults; NAV skips
        // it. A misplaced `<?xml` is fatal to libxml2 (#367).
        if sc.saw_declaration() || sc.saw_misplaced_xml_decl() {
            archive.halted = Some(XarHalt::TocMalformed);
            break;
        }
        match next {
            Next::End => {
                // Elements still open at EOF => the TOC was cut short.
                if !elems.is_empty() {
                    archive.halted = Some(XarHalt::TocMalformed);
                }
                break;
            }
            Next::Bad => {
                archive.halted = Some(XarHalt::TocMalformed);
                break;
            }
            Next::Event(Event::Open {
                name,
                attrs,
                self_closing,
            }) => {
                if !ns.declare(attrs, elems.len() + 1) {
                    archive.halted = Some(XarHalt::TocMalformed);
                    break;
                }
                let qname = name;
                let name = ns.local(name);
                let parent = ancestor(&ctx, 1);
                let parent_elem = parent.map(|(n, _)| n);
                let here = parent.map_or(root, |(_, s)| s);
                let scope = here.child(name);
                if matches!(scope, Scope::Xar | Scope::Toc) {
                    // libxar's loops for `<xar>` and its `<toc>` run from here
                    // to the end of the document.
                    root = scope;
                    ctx.iter_mut().for_each(|c| c.1 = scope);
                    saw_toc |= scope == Scope::Toc;
                }
                let in_entry = here == Scope::Entry;

                match name {
                    "file" if scope == Scope::Entry => {
                        if open_files.len() >= limits.max_depth {
                            archive.halted = Some(XarHalt::DepthLimit);
                            break;
                        }
                        if nodes.len() >= limits.max_entries {
                            archive.halted = Some(XarHalt::EntryLimit);
                            break;
                        }
                        let idx = nodes.len();
                        nodes.push(Node {
                            parent: open_files.last().copied(),
                            name: None,
                            kind: XarKind::Unspecified,
                            encoding: None,
                            offset: None,
                            length: None,
                            size: None,
                            depth: open_files.len(),
                        });
                        open_files.push(idx);
                    }
                    "name" if in_entry => {
                        name_b64 = ns.has_attr(attrs, "enctype", "base64");
                    }
                    // libxar locates an entry by its last direct `<data>` alone.
                    "data" if in_entry => {
                        if let Some(n) = open_files.last().and_then(|&i| nodes.get_mut(i)) {
                            n.offset = None;
                            n.length = None;
                            n.size = None;
                            n.encoding = None;
                        }
                    }
                    "encoding"
                        if parent_elem == Some("data")
                            && ancestor(&ctx, 2).is_some_and(|(_, s)| s == Scope::Entry) =>
                    {
                        if let Some(n) = open_files.last().and_then(|&i| nodes.get_mut(i)) {
                            n.encoding = ns.attr(attrs, "style");
                        }
                    }
                    "signature" if sig.is_none() && elems.as_slice() == ["xar", "toc"] => {
                        sig = Some(XarSignature {
                            style: ns.attr(attrs, "style").unwrap_or_default(),
                            offset: None,
                            size: None,
                        });
                        in_sig = !self_closing;
                    }
                    "checksum" if archive.checksum_style.is_none() => {
                        archive.checksum_style = ns.attr(attrs, "style");
                    }
                    _ => {}
                }

                if self_closing {
                    ns.close(elems.len());
                    // An empty `<file/>` takes what follows, up to the next
                    // end tag, as libxar reads it.
                    if scope == Scope::Entry {
                        ctx.push((name, scope));
                    }
                } else {
                    elems.push(name);
                    qnames.push(qname);
                    ctx.push((name, scope));
                }
            }
            Next::Event(Event::Close { name: qname }) => {
                let name = ns.local(qname);
                if name == "signature" && elems.len() == 3 {
                    in_sig = false;
                }
                // libxml2 refuses an end tag whose qualified name differs
                // from the open one, and xar and pkgutil then refuse the
                // whole archive (#367).
                if qnames.pop() != Some(qname) {
                    archive.halted = Some(XarHalt::TocMalformed);
                    break;
                }
                elems.pop();
                ns.close(elems.len());
                // libxar ends its innermost open element at any end tag.
                if ctx.pop().is_some_and(|(_, s)| s == Scope::Entry) {
                    open_files.pop();
                }
            }
            // libxar sets a value from text nodes only: CDATA and
            // whitespace-only text leave it as it was (#182).
            Next::Event(Event::CData(_)) => {}
            Next::Event(Event::Text(raw)) if is_blank(raw) => {}
            Next::Event(Event::Text(raw)) => {
                let Some(elem) = ancestor(&elems, 1) else {
                    continue;
                };
                let parent = ancestor(&elems, 2);

                // Offset/size of the recorded signature only; any other
                // <signature> never fills it in.
                if parent == Some("signature") {
                    if let (Some(s), true) = (sig.as_mut(), in_sig && elems.len() == 4) {
                        match elem {
                            "offset" => s.offset = parse_u64(xml::decode_entities(raw).as_bytes()),
                            "size" => s.size = parse_u64(xml::decode_entities(raw).as_bytes()),
                            _ => {}
                        }
                    }
                    continue;
                }

                let Some(i) = open_files.last().copied() else {
                    continue;
                };
                let Some(node) = nodes.get_mut(i) else {
                    continue;
                };

                // Only a listed entry's own properties, by libxar's nesting:
                // text inside any other element there, an unlisted `<file>`
                // included, is skipped.
                let Some((elem, _)) = ancestor(&ctx, 1) else {
                    continue;
                };
                let in_entry = ancestor(&ctx, 2).is_some_and(|(_, s)| s == Scope::Entry);
                let in_data = ancestor(&ctx, 2).is_some_and(|(n, _)| n == "data")
                    && ancestor(&ctx, 3).is_some_and(|(_, s)| s == Scope::Entry);
                match elem {
                    "name" if in_entry => {
                        let text = xml::decode_entities(raw);
                        node.name = if name_b64 {
                            let decoded = base64_name(&text);
                            bad_name |= decoded.is_none();
                            decoded.filter(|n| !n.is_empty())
                        } else {
                            Some(text)
                        };
                    }
                    "type" if in_entry => {
                        node.kind = match xml::decode_entities(raw).as_str() {
                            "file" => XarKind::File,
                            "directory" => XarKind::Directory,
                            other => XarKind::Other(other.to_string()),
                        }
                    }
                    "offset" if in_data => {
                        node.offset = strtoll(xml::decode_entities(raw).as_bytes(), 0);
                    }
                    "length" if in_data => {
                        node.length = strtoll(xml::decode_entities(raw).as_bytes(), 10);
                    }
                    "size" if in_data => {
                        node.size = parse_u64(xml::decode_entities(raw).as_bytes())
                    }
                    _ => {}
                }
            }
        }
    }

    if (bad_name || !saw_toc) && archive.halted.is_none() {
        archive.halted = Some(XarHalt::TocMalformed);
    }

    archive.signature = sig;
    let (files, cut) = resolve_paths(&nodes, limits);
    archive.files = files;
    if cut && archive.halted.is_none() {
        archive.halted = Some(XarHalt::PathLimit);
    }
}

/// The `n`th innermost open element's entry: 1 is the current one, 2 its
/// parent.
fn ancestor<T: Copy>(stack: &[T], n: usize) -> Option<T> {
    stack
        .len()
        .checked_sub(n)
        .and_then(|i| stack.get(i))
        .copied()
}

/// Second pass: now that every node's name is known, build full paths, in
/// TOC order until their total would pass [`PATH_BYTES_PER_TOC_BYTE`] times
/// `max_toc_bytes`. Returns the entries and whether that cut them short.
/// A node's parent always precedes it in `nodes`.
fn resolve_paths(nodes: &[Node], limits: &XarLimits) -> (Vec<XarFile>, bool) {
    let budget = limits.max_toc_bytes.saturating_mul(PATH_BYTES_PER_TOC_BYTE);
    let mut spent = 0usize;
    let mut out: Vec<XarFile> = Vec::with_capacity(nodes.len());
    for n in nodes {
        let name = n.name.as_deref().unwrap_or("<unnamed>");
        let parent = n.parent.and_then(|p| out.get(p)).map(|p| p.path.as_str());
        let len = parent.map_or(0, |p| p.len() + 1) + name.len();
        spent = spent.saturating_add(len);
        if spent > budget {
            return (out, true);
        }
        let path = match parent {
            Some(p) => format!("{p}/{name}"),
            None => name.to_string(),
        };
        out.push(XarFile {
            path,
            name: name.to_string(),
            depth: n.depth,
            kind: n.kind.clone(),
            encoding: n.encoding.clone(),
            offset: n.offset,
            length: n.length,
            size: n.size,
        });
    }
    (out, false)
}

/// Whether libxml2 reads `toc` as UTF-8, as NAV does: no UTF-16/32 byte
/// order mark or other signature libxml2 detects in the first four bytes,
/// and no XML declaration naming an encoding but UTF-8 or, for an
/// all-ASCII TOC, US-ASCII (§6.2).
fn reads_as_utf8(toc: &[u8]) -> bool {
    let b = toc.strip_prefix(xml::UTF8_BOM).unwrap_or(toc);
    let head = b.get(..4).unwrap_or(b);
    // UTF-16 and UCS-4, with or without a BOM, put a NUL in the first four
    // bytes; `Lo\xA7\x94` is `<?xm` in EBCDIC.
    if b.starts_with(b"\xFE\xFF")
        || b.starts_with(b"\xFF\xFE")
        || head.contains(&0)
        || head == b"Lo\xA7\x94"
    {
        return false;
    }
    // Names libxml2 read as UTF-8 or ASCII, any case; its ASCII decoder
    // stops at the first byte >= 0x80 (#367).
    let utf8 = |v: &[u8]| {
        [&b"UTF-8"[..], b"UTF8", b"UTF_8"]
            .iter()
            .any(|n| v.eq_ignore_ascii_case(n))
    };
    let ascii = |v: &[u8]| v.eq_ignore_ascii_case(b"US-ASCII") || v.eq_ignore_ascii_case(b"ASCII");
    xml::declares_encoding(b, utf8)
        || (b.is_ascii() && xml::declares_encoding(b, |v| utf8(v) || ascii(v)))
}

/// A `<name enctype="base64">` value decoded and cut at a NUL, as libxar
/// does, or `None` unless it is canonical base64 (padded, no inner spaces):
/// libxar misreads or refuses anything else.
fn base64_name(text: &str) -> Option<String> {
    let t = text.trim_matches([' ', '\t', '\n', '\r']);
    let body = t.trim_end_matches('=');
    let canonical = t.len().is_multiple_of(4)
        && t.len() - body.len() <= 2
        && body.bytes().all(|b| crate::base64::char_value(b).is_some());
    if !canonical {
        return None;
    }
    let (bytes, _) =
        crate::base64::decode_bounded(t.as_bytes(), t.len(), crate::base64::OnInvalid::Stop);
    let name = bytes.split(|&b| b == 0).next().unwrap_or(&[]);
    Some(String::from_utf8_lossy(name).into_owned())
}

/// Most namespace declarations in scope at once (§6.2).
const MAX_NS_DECLARATIONS: usize = 256;

/// Namespace prefixes declared on the open elements. libxml2 strips only a
/// prefix declared in scope, so an undeclared `<x:name>` is a different
/// element to libxar (#181).
#[derive(Default)]
struct Prefixes {
    /// Declarations in document order, with the depth each was made at.
    stack: Vec<(String, usize)>,
    /// How many in-scope declarations each prefix has.
    count: HashMap<String, usize>,
}

impl Prefixes {
    /// Record an element's `xmlns:p` declarations at `depth`. An empty
    /// namespace is an error to libxml2 and declares nothing. False, past
    /// the last one that fits, once [`MAX_NS_DECLARATIONS`] are in scope.
    fn declare(&mut self, attrs: &[u8], depth: usize) -> bool {
        for (name, value) in xml::attrs(attrs) {
            let Some(p) = name.strip_prefix(b"xmlns:") else {
                continue;
            };
            if xml::decode_entities(value).is_empty() {
                continue;
            }
            if self.stack.len() >= MAX_NS_DECLARATIONS {
                return false;
            }
            let p = String::from_utf8_lossy(p).into_owned();
            *self.count.entry(p.clone()).or_default() += 1;
            self.stack.push((p, depth));
        }
        true
    }

    /// Drop declarations made deeper than `depth` (their element closed).
    fn close(&mut self, depth: usize) {
        while self.stack.last().is_some_and(|(_, d)| *d > depth) {
            if let Some((p, _)) = self.stack.pop() {
                if let Entry::Occupied(mut n) = self.count.entry(p) {
                    let left = n.get().saturating_sub(1);
                    if left == 0 {
                        n.remove();
                    } else {
                        *n.get_mut() = left;
                    }
                }
            }
        }
    }

    /// `name`'s local name if its prefix is in scope (`xml` and `xmlns`
    /// always are), else `name` whole.
    fn local<'a>(&self, name: &'a str) -> &'a str {
        let local = xml::local_name(name);
        let prefix = name.split_once(':').map_or("", |(p, _)| p);
        let declared =
            matches!(prefix, "xml" | "xmlns") || self.count.get(prefix).is_some_and(|&n| n > 0);
        if declared {
            local
        } else {
            name
        }
    }

    /// Whether any attribute whose name resolves to `want` decodes to
    /// `value`, as libxar tests `enctype` (an `xmlns:enctype` counts too).
    fn has_attr(&self, attrs: &[u8], want: &str, value: &str) -> bool {
        xml::attrs(attrs).any(|(n, v)| {
            std::str::from_utf8(n).is_ok_and(|n| self.local(n) == want)
                && xml::decode_entities(v) == value
        })
    }

    /// The decoded value of the attribute whose name resolves to `want`.
    fn attr(&self, attrs: &[u8], want: &str) -> Option<String> {
        xml::attrs(attrs)
            .find(|(n, _)| std::str::from_utf8(n).is_ok_and(|n| self.local(n) == want))
            .map(|(_, v)| xml::decode_entities(v))
    }
}

/// True if `raw` decodes to XML whitespace only, which libxml2 reports as a
/// whitespace node rather than text.
fn is_blank(raw: &[u8]) -> bool {
    xml::decode_entities(raw)
        .bytes()
        .all(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
}

/// Parse element text as C `strtoll` does, as libxar reads `<offset>`
/// (`radix` 0: `0x` hex, a leading `0` octal) and `<length>` (`radix` 10):
/// leading whitespace and a sign allowed, stopping at the first non-digit.
/// `None` with no digits, a negative value, or past `i64::MAX`.
fn strtoll(raw: &[u8], radix: u32) -> Option<u64> {
    let start = raw
        .iter()
        .position(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
        .unwrap_or(raw.len());
    let mut t = raw.get(start..)?;
    let negative = t.first() == Some(&b'-');
    if matches!(t.first(), Some(b'-' | b'+')) {
        t = t.get(1..)?;
    }
    let (radix, digits) = match (radix, t) {
        (0, [b'0', b'x' | b'X', rest @ ..]) if rest.first().is_some_and(u8::is_ascii_hexdigit) => {
            (16, rest)
        }
        (0, [b'0', ..]) => (8, t),
        (0, _) => (10, t),
        (r, _) => (r, t),
    };
    let mut v: u64 = 0;
    let mut any = false;
    for &c in digits {
        let Some(d) = char::from(c).to_digit(radix) else {
            break;
        };
        v = v.checked_mul(u64::from(radix))?.checked_add(u64::from(d))?;
        any = true;
    }
    (any && v <= i64::MAX as u64 && !(negative && v != 0)).then_some(v)
}

/// Parse element text as a decimal `u64`, rejecting anything else.
fn parse_u64(raw: &[u8]) -> Option<u64> {
    // Hand-rolled trim: `<[u8]>::trim_ascii` is stable only since 1.80.
    let start = raw
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(raw.len());
    let end = raw
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    let t = raw.get(start..end)?;
    if t.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &c in t {
        v = v
            .checked_mul(10)?
            .checked_add(u64::from(char::from(c).to_digit(10)?))?;
    }
    Some(v)
}

fn usize_or_max(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

fn be_u16(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        d.get(off..off.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn be_u32(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        d.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn be_u64(d: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(
        d.get(off..off.checked_add(8)?)?.try_into().ok()?,
    ))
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
    z.extend_from_slice(&inflate::adler32(toc.as_bytes()).to_be_bytes());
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
/// A zlib stream holding `toc` (under 64 KiB) as one stored block.
pub(crate) fn stored_zlib(toc: &[u8]) -> Vec<u8> {
    let len = toc.len() as u16;
    let mut z = vec![0x78, 0x01, 0x01];
    z.extend_from_slice(&len.to_le_bytes());
    z.extend_from_slice(&(!len).to_le_bytes());
    z.extend_from_slice(toc);
    z.extend_from_slice(&inflate::adler32(toc).to_be_bytes());
    z
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! pkg {
        ($name:literal) => {
            include_bytes!(concat!("../testdata/xar/", $name, ".pkg")).as_slice()
        };
    }
    macro_rules! adversarial {
        ($name:literal) => {
            include_bytes!(concat!("../testdata/xar/", $name, ".xar")).as_slice()
        };
    }

    fn adversarial_vectors() -> Vec<(&'static str, &'static [u8])> {
        vec![
            ("valid_minimal", adversarial!("valid_minimal")),
            ("truncated_header", adversarial!("truncated_header")),
            ("bad_magic", adversarial!("bad_magic")),
            ("hdrsize_absurd", adversarial!("hdrsize_absurd")),
            ("hdrsize_zero", adversarial!("hdrsize_zero")),
            ("toc_c_past_eof", adversarial!("toc_c_past_eof")),
            ("toc_u_absurd", adversarial!("toc_u_absurd")),
            ("toc_not_zlib", adversarial!("toc_not_zlib")),
            ("toc_empty", adversarial!("toc_empty")),
            ("version_absurd", adversarial!("version_absurd")),
            ("toc_not_xml", adversarial!("toc_not_xml")),
            ("toc_unclosed", adversarial!("toc_unclosed")),
            ("toc_doctype_literal", adversarial!("toc_doctype_literal")),
            ("toc_dtd_subset", adversarial!("toc_dtd_subset")),
            ("toc_utf7", adversarial!("toc_utf7")),
            ("toc_utf16_bom", adversarial!("toc_utf16_bom")),
            ("deep_nesting", adversarial!("deep_nesting")),
            ("wide_toc", adversarial!("wide_toc")),
            ("heap_past_eof", adversarial!("heap_past_eof")),
            ("heap_entry_bomb", adversarial!("heap_entry_bomb")),
            ("offset_overflow", adversarial!("offset_overflow")),
        ]
    }

    #[test]
    fn reads_a_real_pkgbuild_package() {
        let a = parse(pkg!("benign"), &XarLimits::default()).expect("should be a xar");
        assert!(a.is_complete(), "halted: {:?}", a.halted);
        assert_eq!(a.header.header_size, 28);
        assert_eq!(a.header.version, 1);
        assert_eq!(a.header.checksum_alg, 1); // sha1
        assert_eq!(a.checksum_style.as_deref(), Some("sha1"));
        assert!(a.signature.is_none(), "pkgbuild output is unsigned");

        let mut names: Vec<&str> = a.files.iter().map(|f| f.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["Bom", "PackageInfo", "Payload", "Scripts"]);

        // Every top-level entry sits at depth 0 with a heap location.
        for f in &a.files {
            assert_eq!(f.depth, 0);
            assert!(f.offset.is_some() && f.length.is_some(), "{}", f.name);
        }
    }

    /// A productbuild package nests a whole `.pkg`, and repeats names across
    /// levels — which is why paths, not names, identify an entry.
    #[test]
    fn reads_a_nested_productbuild_package() {
        let a = parse(pkg!("product"), &XarLimits::default()).expect("xar");
        assert!(a.is_complete(), "halted: {:?}", a.halted);

        let paths: Vec<&str> = a.files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.contains(&"Distribution"), "{paths:?}");
        assert!(paths.contains(&"benign.pkg"), "{paths:?}");
        // Nested children carry their parent in the path.
        assert!(paths.contains(&"benign.pkg/Scripts"), "{paths:?}");
        assert!(paths.contains(&"benign.pkg/PackageInfo"), "{paths:?}");

        let nested = a
            .files
            .iter()
            .find(|f| f.path == "benign.pkg")
            .expect("nested package present");
        assert_eq!(nested.kind, XarKind::Directory);
        assert_eq!(nested.depth, 0);

        let child = a
            .files
            .iter()
            .find(|f| f.path == "benign.pkg/Scripts")
            .expect("nested Scripts present");
        assert_eq!(child.depth, 1);
        // The bare name repeats across levels; only the path is unique.
        assert_eq!(
            a.files.iter().filter(|f| f.name == "Scripts").count(),
            1,
            "product.pkg has one Scripts per contained package"
        );
    }

    /// The point of the module: reach the install-script text for the string
    /// and entropy rules to score.
    #[test]
    fn recovers_install_script_contents() {
        let data = pkg!("suspicious");
        let a = parse(data, &XarLimits::default()).expect("xar");
        assert!(a.is_complete());

        let scripts = a
            .metadata_entries()
            .find(|f| f.name == "Scripts")
            .expect("Scripts is a metadata entry");
        let archive = read_entry(data, &a, scripts, &XarLimits::default()).expect("readable");

        let cpio = crate::cpio::parse(&archive, &crate::cpio::CpioLimits::default())
            .expect("Scripts holds a cpio archive");
        let script = cpio
            .entries
            .iter()
            .find(|e| e.name.ends_with("preinstall"))
            .expect("preinstall present");
        let text = String::from_utf8_lossy(script.data);
        assert!(text.contains("curl -fsSL"));
        assert!(text.contains("base64 -d"));
        assert!(text.contains("osascript -e"));
    }

    /// `PackageInfo` is labelled `application/x-gzip` but is really zlib.
    /// Dispatching on the label rather than the bytes fails here.
    #[test]
    fn entry_encoding_label_is_not_trusted() {
        let data = pkg!("benign");
        let a = parse(data, &XarLimits::default()).expect("xar");

        let info = a
            .files
            .iter()
            .find(|f| f.name == "PackageInfo")
            .expect("PackageInfo present");
        assert_eq!(info.encoding.as_deref(), Some("application/x-gzip"));
        let bytes = read_entry(data, &a, info, &XarLimits::default()).expect("readable");
        assert!(String::from_utf8_lossy(&bytes).contains("<pkg-info"));

        let scripts = a
            .files
            .iter()
            .find(|f| f.name == "Scripts")
            .expect("Scripts present");
        // Labelled octet-stream, actually gzip — the opposite way round.
        assert_eq!(
            scripts.encoding.as_deref(),
            Some("application/octet-stream")
        );
        let bytes = read_entry(data, &a, scripts, &XarLimits::default()).expect("readable");
        assert_eq!(bytes.get(..6), Some(b"070707".as_slice()));
    }

    #[test]
    fn payload_is_not_a_metadata_entry() {
        let a = parse(pkg!("benign"), &XarLimits::default()).expect("xar");
        let meta: Vec<&str> = a.metadata_entries().map(|f| f.name.as_str()).collect();
        assert!(meta.contains(&"Scripts"));
        assert!(meta.contains(&"PackageInfo"));
        assert!(
            !meta.contains(&"Payload"),
            "payload inspection is Phase 0b (§6.1)"
        );
        assert!(!meta.contains(&"Bom"));
    }

    #[test]
    fn a_package_without_scripts_is_complete_and_scriptless() {
        let a = parse(pkg!("noscripts"), &XarLimits::default()).expect("xar");
        assert!(a.is_complete());
        assert!(a.files.iter().all(|f| f.name != "Scripts"));
        // Absence of scripts must not look like a failure to read them.
        assert!(a.metadata_entries().any(|f| f.name == "PackageInfo"));
    }

    /// Mirrors `parse`'s own magic check.
    #[test]
    fn has_xar_magic_matches_parses_gate() {
        assert!(has_xar_magic(b"xar!\x00\x1c\x00\x01"));
        assert!(!has_xar_magic(b""));
        assert!(!has_xar_magic(b"PK\x03\x04"));
    }

    #[test]
    fn non_xar_input_is_not_a_package() {
        assert!(parse(b"", &XarLimits::default()).is_none());
        assert!(parse(b"#!/bin/sh\n", &XarLimits::default()).is_none());
        assert!(parse(adversarial!("bad_magic"), &XarLimits::default()).is_none());
    }

    /// A hostile *TOC* must be rejected as not-a-xar or come back halted, never
    /// as a clean archive. The excluded vectors have valid TOCs and hostile
    /// *heap* pointers only — those are `read_entry`'s job, covered by
    /// `heap_pointers_outside_the_buffer_are_out_of_range` and
    /// `a_heap_entry_bomb_is_stopped_by_the_entry_budget` — or, for
    /// `toc_u_absurd`, only a declared size libxar ignores
    /// (`declared_toc_size_is_ignored`).
    #[test]
    fn hostile_tocs_halt_rather_than_look_clean() {
        for (name, bytes) in adversarial_vectors() {
            if matches!(
                name,
                "valid_minimal"
                    | "heap_past_eof"
                    | "heap_entry_bomb"
                    | "offset_overflow"
                    | "toc_u_absurd"
            ) {
                continue;
            }
            match parse(bytes, &XarLimits::default()) {
                None => {}
                Some(a) => assert!(
                    !a.is_complete(),
                    "{name}: hostile container reported complete with {} files",
                    a.files.len()
                ),
            }
        }
    }

    /// A xar whose whole TOC document, prolog included, is `doc`.
    fn doc_xar(doc: impl AsRef<[u8]>) -> Vec<u8> {
        let doc = doc.as_ref();
        xar_from_zlib_toc(&stored_zlib(doc), doc.len() as u64)
    }

    /// A `<file>` named `Scripts` whose data is at heap offset `off`.
    fn scripts_at(off: u64) -> String {
        format!(
            r#"<file id="1"><name>Scripts</name><type>file</type><data><offset>{off}</offset><length>300</length></data></file>"#
        )
    }

    /// A `<!DOCTYPE>` or other declaration halts the walk as `TocMalformed`:
    /// libxml2 reads its literals whole and applies its entities and
    /// attribute defaults (§6.2).
    #[test]
    fn declarations_halt_the_walk() {
        let decoy = format!("<xar><toc>{}</toc></xar>", scripts_at(1));
        let real = format!("<xar><toc>{}</toc></xar>", scripts_at(200));
        let p = "<p:file id=\"1\"><p:name>Scripts</p:name><p:data><p:offset>200</p:offset>\
                 <p:length>300</p:length></p:data></p:file>";
        let data = "<data><offset>200</offset><length>300</length></data>";
        for doc in [
            format!("<!DOCTYPE xar SYSTEM 'x>{decoy}<!--'>{real}<!--x-->"),
            format!("<!DOCTYPE xar [<!ENTITY e 'x>{decoy}<!--'>]>{real}<!--x-->"),
            format!(
                "<!DOCTYPE xar [<!ATTLIST toc xmlns:p CDATA #FIXED \"urn:x\">]>\
                 <xar><toc>{p}</toc></xar>"
            ),
            format!(
                "<!DOCTYPE xar [<!ENTITY b \"base64\">]><xar><toc>\
                 <file id=\"1\"><name enctype=\"&b;\">U2NyaXB0cw==</name>{data}</file></toc></xar>"
            ),
            format!("{real}<!DOCTYPE x>"),
        ] {
            let doc = format!("<?xml version=\"1.0\"?>{doc}");
            let a = parse(&doc_xar(&doc), &XarLimits::default()).expect("xar");
            assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{doc}");
        }
        let ok = parse(
            &doc_xar(format!("<?xml version=\"1.0\"?><!-- x -->{real}")),
            &XarLimits::default(),
        );
        assert!(ok.expect("xar").is_complete());
    }

    /// A mismatched or stray end tag halts the walk: libxml2 stops there,
    /// so a later `<data>` can't move the entry (#367).
    #[test]
    fn mismatched_close_halts() {
        let later = "<data><offset>200</offset><length>300</length></data>";
        for junk in [
            "<foo></bar>",
            "</bar>",
            "<a:foo xmlns:a=\"u\"></foo>",
            "<a:foo xmlns:a=\"u\" xmlns:b=\"u\"></b:foo>",
        ] {
            let a = toc_archive(&format!(
                r#"<file id="1"><name>Scripts</name><data><offset>1</offset><length>300</length></data>{junk}{later}</file>"#
            ));
            assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{junk}");
            let f = a.files.first().expect("file");
            assert_eq!(f.offset, Some(1), "{junk}");
        }
        let prefixed = toc_archive(&format!(
            r#"<a:file xmlns:a="urn:x" id="1"><a:name>Scripts</a:name>{later}</a:file>"#
        ));
        assert!(prefixed.is_complete(), "{:?}", prefixed.halted);
        assert_eq!(prefixed.files.first().and_then(|f| f.offset), Some(200));
    }

    /// A processing instruction targeting `xml`, other than the declaration
    /// at the very start, halts the walk: libxml2 refuses it (#367).
    #[test]
    fn misplaced_xml_decl_halts() {
        let real = format!("<xar><toc>{}</toc></xar>", scripts_at(200));
        for pre in [
            " <?xml version=\"1.0\" encoding=\"UTF-7\"?>",
            "\n<?xml?>",
            "<?XML x?>",
        ] {
            let a = parse(&doc_xar(format!("{pre}{real}")), &XarLimits::default()).expect("xar");
            assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{pre:?}");
        }
        // libxml2 ends the target at the first byte that can't be in a name.
        for pi in ["<?xml version=\"1.0\"?>", "<?xml\x0C?>", "<?xml;?>"] {
            let mid = real.replace("<toc>", &format!("<toc>{pi}"));
            let a = parse(&doc_xar(mid), &XarLimits::default()).expect("xar");
            assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{pi:?}");
        }
        for ok in [
            "<?xml version=\"1.0\"?>",
            "\u{feff}<?xml version=\"1.0\"?>",
            "<?xml-x a?>",
            "<?xml.x?>",
        ] {
            let a = parse(&doc_xar(format!("{ok}{real}")), &XarLimits::default()).expect("xar");
            assert!(a.is_complete(), "{ok:?}: {:?}", a.halted);
        }
    }

    /// A TOC libxml2 would decode as anything but UTF-8 halts as
    /// `TocMalformed`; UTF-8 under libxml2's names, and US-ASCII without a
    /// byte >= 0x80, read (§6.2, #367).
    #[test]
    fn foreign_encodings_halt() {
        let decoy = format!("<xar><toc>{}</toc></xar>", scripts_at(1));
        let real = format!("<xar><toc>{}</toc></xar>", scripts_at(200));
        // `+ADwAIQAtAC0-` and `+AC0ALQA+-` are UTF-7 for `<!--` and `-->`.
        let utf7 = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-7\"?>+ADwAIQAtAC0-{decoy}+AC0ALQA+-{}",
            real.replace('<', "+ADw-")
        );
        let utf16le: Vec<u8> = real.bytes().flat_map(|c| [c, 0]).collect();
        let mut halts: Vec<Vec<u8>> = vec![utf7.into_bytes(), utf16le.clone()];
        for enc in ["UTF-16", "utf-7", "ISO-8859-1", "UTF-8 ", "EBCDIC-US"] {
            halts.push(format!("<?xml version='1.0' encoding = '{enc}'?>{real}").into_bytes());
        }
        for bom in [
            &b"\xFF\xFE"[..],
            b"\xFE\xFF",
            b"\xEF\xBB\xBF\xFF\xFE",
            b"Lo\xA7\x94",
        ] {
            halts.push([bom, real.as_bytes()].concat());
        }
        halts.push([&b"\xFF\xFE"[..], &utf16le].concat());
        for enc in ["US-ASCII", "ascii"] {
            let decl = format!("<?xml version=\"1.0\" encoding=\"{enc}\"?>");
            halts.push(format!("{decl}<!-- \u{e9} -->{real}").into_bytes());
        }
        for doc in &halts {
            let a = parse(&doc_xar(doc), &XarLimits::default()).expect("xar");
            assert_eq!(
                a.halted,
                Some(XarHalt::TocMalformed),
                "{}",
                doc.escape_ascii()
            );
        }
        for decl in [
            "",
            "<?xml version=\"1.0\"?>",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<?xml version=\"1.0\" encoding='utf-8' standalone=\"yes\"?>",
            "<?xml version=\"1.0\" encoding=\"US-ASCII\"?>",
            "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<?xml version=\"1.0\" encoding=\"utf8\"?><!-- \u{e9} -->",
            "<?xml version=\"1.0\" encoding=\"UTF_8\"?>",
            "<?xml version=\"1.0\" encoding=\"ASCII\"?>",
        ] {
            let a = parse(&doc_xar(format!("{decl}{real}")), &XarLimits::default()).expect("xar");
            assert!(a.is_complete(), "{decl}: {:?}", a.halted);
            assert_eq!(a.files[0].offset, Some(200), "{decl}");
        }
    }

    /// An entry's location and encoding come from its last direct `<data>`
    /// alone: a `<data>` deeper in the file, or inside that `<data>`, is
    /// ignored, and a later direct `<data>` replaces it whole (§6.2).
    #[test]
    fn only_direct_data_counts() {
        let data = |off: u64, len: u64, enc: &str| {
            format!(
                r#"<data><offset>{off}</offset><length>{len}</length><size>{len}</size><encoding style="{enc}"/></data>"#
            )
        };
        let real = data(200, 300, "application/x-gzip");
        let decoy = data(1, 2, "application/x-bzip2");
        let gz = Some("application/x-gzip");
        let bz = Some("application/x-bzip2");
        for (body, want) in [
            (
                format!("{real}<x-meta>{decoy}</x-meta>"),
                (Some(200), Some(300), gz),
            ),
            (
                real.replace("<length>", &format!("{decoy}<length>")),
                (Some(200), Some(300), gz),
            ),
            (format!("{decoy}{real}"), (Some(200), Some(300), gz)),
            (format!("{real}{decoy}"), (Some(1), Some(2), bz)),
            (
                format!("{real}<data><size>5</size></data>"),
                (None, None, None),
            ),
            (format!("{real}<data/>"), (None, None, None)),
        ] {
            let a = toc_archive(&format!(
                r#"<file id="1"><name>Scripts</name><type>file</type>{body}</file>"#
            ));
            let f = &a.files[0];
            assert_eq!((f.offset, f.length, f.encoding.as_deref()), want, "{body}");
        }
    }

    /// Heap and signature numbers are parsed after entity decoding, as
    /// libxml2 hands libxar decoded text (§6.2).
    #[test]
    fn numbers_decode_entities() {
        let a = toc_archive(
            r#"<signature style="RSA"><offset>&#50;0</offset><size>2&#x30;</size></signature><file id="1"><name>Scripts</name><data><offset>20&#48;</offset><length>3&#x30;6</length><size>&#51;06</size></data></file>"#,
        );
        let f = &a.files[0];
        assert_eq!(
            (f.offset, f.length, f.size),
            (Some(200), Some(306), Some(306))
        );
        let sig = a.signature.expect("signature");
        assert_eq!((sig.offset, sig.size), (Some(20), Some(20)));
    }

    /// A `<name>` is base64 if any attribute whose local name is `enctype`
    /// decodes to exactly `base64`, wherever it sits among the attributes
    /// (§6.2).
    #[test]
    fn any_base64_enctype() {
        let data = "<data><offset>200</offset><length>300</length></data>";
        for (attrs, want) in [
            (r#" p:enctype="x" enctype="base64""#, "Scripts"),
            (r#" enctype="base64" p:enctype="x""#, "Scripts"),
            (r#" enctype="x" p:enctype="base64""#, "Scripts"),
            (r#" xmlns:enctype="base64""#, "Scripts"),
            (r#" enctype="base&#54;4""#, "Scripts"),
            (r#" enctype="Base64""#, "U2NyaXB0cw=="),
            (r#" q:enctype="base64""#, "U2NyaXB0cw=="),
        ] {
            let a = toc_archive(&format!(
                r#"<file id="1" xmlns:p="urn:p"><name{attrs}>U2NyaXB0cw==</name>{data}</file>"#
            ));
            assert_eq!(a.files[0].name, want, "{attrs}");
        }
    }

    /// Only the `<file>`s libxar lists are entries: those in the `<toc>`
    /// child of the first `<xar>` or after it at its level, and their
    /// `<file>` children. One before that `<toc>`, inside another element, a
    /// `<signature>` or a later `<toc>` is not, and its text changes no entry
    /// (§6.2).
    #[test]
    fn only_listed_files_count() {
        let file = |id: u32, name: &str, inner: &str| {
            format!(r#"<file id="{id}"><name>{name}</name>{inner}</file>"#)
        };
        let doc = [
            "<?xml version=\"1.0\"?><xar>".to_string(),
            file(8, "Before", ""),
            "<toc>".to_string(),
            file(
                1,
                "A",
                &format!(
                    "<x-meta>{}</x-meta>{}",
                    file(9, "InMeta", "<type>directory</type>"),
                    file(2, "Child", "")
                ),
            ),
            format!("<x-meta>{}</x-meta>", file(7, "TocMeta", "")),
            format!(
                "<signature style=\"RSA\">{}</signature>",
                file(6, "InSig", "")
            ),
            "</toc>".to_string(),
            format!("<toc>{}</toc>", file(5, "LaterToc", "")),
            file(3, "After", ""),
            "</xar>".to_string(),
        ]
        .concat();
        let a = parse(&doc_xar(&doc), &XarLimits::default()).expect("xar");
        assert!(a.is_complete(), "{:?}", a.halted);
        let paths: Vec<&str> = a.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["A", "A/Child", "After"]);
        assert_eq!(a.files[0].kind, XarKind::Unspecified);

        // Unlisted files count toward neither the depth nor the entry limit.
        let limits = XarLimits {
            max_entries: 2,
            ..XarLimits::default()
        };
        let deep = "<file><name>x</name>".repeat(6) + &"</file>".repeat(6);
        let a = parse(&toc_xar_bytes(&format!("<x-meta>{deep}</x-meta>")), &limits).expect("xar");
        assert!(a.is_complete() && a.files.is_empty(), "{:?}", a.halted);
    }

    /// The TOC is the `<toc>` child of the first `<xar>` at any depth: a
    /// `<toc>` before that `<xar>` or inside another of its children is not
    /// read, and without one the walk halts (§6.2).
    #[test]
    fn toc_only_under_xar() {
        let decoy = format!("<toc>{}</toc>", scripts_at(1));
        let real = format!("<toc>{}</toc>", scripts_at(200));
        for doc in [
            format!("<r>{decoy}<xar>{real}</xar></r>"),
            format!("<xar><x-meta>{decoy}</x-meta>{real}</xar>"),
            format!("<xar><subdoc subdoc_name=\"s\">{decoy}</subdoc>{real}</xar>"),
            format!("<xar><file id=\"9\"><name>F</name>{decoy}</file>{real}</xar>"),
            format!("<r><a><xar>{real}</xar></a></r>"),
            format!(
                "<xar xmlns:p=\"urn:p\"><p:toc>{}</p:toc></xar>",
                scripts_at(200)
            ),
        ] {
            let doc = format!("<?xml version=\"1.0\"?>{doc}");
            let a = parse(&doc_xar(&doc), &XarLimits::default()).expect("xar");
            assert!(a.is_complete(), "{doc}: {:?}", a.halted);
            let located: Vec<_> = a
                .files
                .iter()
                .map(|f| (f.path.as_str(), f.offset))
                .collect();
            assert_eq!(located, [("Scripts", Some(200))], "{doc}");
        }
        for doc in [
            format!("<r>{real}</r>"),
            format!("<xar><xar>{real}</xar></xar>"),
            format!("<xar><x-meta>{real}</x-meta></xar>"),
        ] {
            let doc = format!("<?xml version=\"1.0\"?>{doc}");
            let a = parse(&doc_xar(&doc), &XarLimits::default()).expect("xar");
            assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{doc}");
        }
    }

    /// A self-closing `<file/>` stays open, as libxar sees no end tag for
    /// it: what follows, up to the next end tag, is its content (§6.2).
    #[test]
    fn self_closing_file_stays_open() {
        let data = |off: u64| format!("<data><offset>{off}</offset><length>300</length></data>");
        let cases = [
            (
                format!(
                    r#"<file id="1"/><name>comp.pkg</name><type>directory</type><file id="2"><name>Scripts</name>{}</file>"#,
                    data(200)
                ),
                vec![("comp.pkg", None), ("comp.pkg/Scripts", Some(200))],
            ),
            (
                r#"<file id="1"><name>A</name><file id="2"/><name>B</name></file><file id="3"><name>C</name></file>"#
                    .to_string(),
                vec![("A", None), ("A/B", None), ("A/C", None)],
            ),
            (
                format!(
                    r#"<file id="1"><name>Scripts</name>{}<file id="2"/>{}</file>"#,
                    data(200),
                    data(1)
                ),
                vec![("Scripts", Some(200)), ("Scripts/<unnamed>", Some(1))],
            ),
        ];
        for (body, want) in cases {
            let a = toc_archive(&body);
            assert!(a.is_complete(), "{body}: {:?}", a.halted);
            let got: Vec<_> = a
                .files
                .iter()
                .map(|f| (f.path.as_str(), f.offset))
                .collect();
            assert_eq!(got, want, "{body}");
        }
    }

    /// The header's declared uncompressed TOC size neither caps nor halts
    /// the inflate, as libxar ignores it (§6.2).
    #[test]
    fn declared_toc_size_is_ignored() {
        let toc = b"<?xml version=\"1.0\"?><xar><toc><file><name>x</name></file></toc></xar>";
        let z = stored_zlib(toc);
        let real = toc.len() as u64;
        for declared in [0, 1, real - 1, real, real + 100, 1 << 40, u64::MAX] {
            let a = parse(&xar_from_zlib_toc(&z, declared), &XarLimits::default()).expect("xar");
            assert!(a.is_complete(), "declared {declared}: {:?}", a.halted);
            assert_eq!(a.files.len(), 1);
        }
        let absurd = parse(adversarial!("toc_u_absurd"), &XarLimits::default()).expect("xar");
        assert!(absurd.is_complete(), "{:?}", absurd.halted);
    }

    /// `max_toc_bytes` alone caps the inflated TOC, whatever is declared
    /// (§6.2).
    #[test]
    fn toc_inflate_stops_at_the_cap() {
        let toc = b"<?xml version=\"1.0\"?><xar><toc></toc></xar>";
        let z = stored_zlib(toc);
        let real = toc.len() as u64;
        let fits = XarLimits {
            max_toc_bytes: toc.len(),
            ..XarLimits::default()
        };
        let short = XarLimits {
            max_toc_bytes: toc.len() - 1,
            ..XarLimits::default()
        };
        for declared in [0, real, u64::MAX] {
            let toc_of = |limits| parse(&xar_from_zlib_toc(&z, declared), limits).expect("xar");
            assert!(toc_of(&fits).is_complete());
            assert_eq!(toc_of(&short).halted, Some(XarHalt::TocTooLarge));
        }
    }

    /// `toc_bytes` is the inflate's work, output plus block charges, whether
    /// it succeeds or fails (§11.12).
    #[test]
    fn toc_bytes_is_the_work_done() {
        let limits = XarLimits::default();
        let work = |z: &[u8]| {
            inflate::zlib_decompress_metered(z, limits.max_toc_bytes, usize::MAX)
                .1
                .work
        };
        let toc = b"<?xml version=\"1.0\"?><xar><toc></toc></xar>";
        let z = stored_zlib(toc);
        let ok = parse(&xar_from_zlib_toc(&z, 5000), &limits).expect("xar");
        assert!(ok.is_complete());
        assert_eq!(ok.toc_bytes, work(&z));
        assert!(ok.toc_bytes >= toc.len());

        // Blocks that decode to nothing are paid for too.
        let mut padding = vec![0x78, 0x9c];
        padding.extend_from_slice(&inflate::empty_dynamic_blocks(100));
        padding.extend_from_slice(&1u32.to_be_bytes());
        let empty = parse(&xar_from_zlib_toc(&padding, 0), &limits).expect("xar");
        assert_eq!(empty.halted, Some(XarHalt::TocMalformed));
        assert_eq!(empty.toc_bytes, work(&padding));
        assert!(empty.toc_bytes >= 100 * inflate::DYNAMIC_BLOCK_WORK);

        let mut cut = z.clone();
        cut.truncate(z.len() - 10); // mid stored block
        let mut bad = z.clone();
        bad[2] = 0x07; // reserved block type
        for broken in [cut, bad] {
            let a = parse(&xar_from_zlib_toc(&broken, 5000), &limits).expect("xar");
            assert_eq!(a.halted, Some(XarHalt::TocUndecodable));
            assert_eq!(a.toc_bytes, work(&broken));
        }
    }

    #[test]
    fn toc_of_empty_dynamic_blocks_halts_as_too_large() {
        let limits = XarLimits {
            max_toc_bytes: 64 * 1024,
            ..XarLimits::default()
        };
        let blocks = inflate::work_cap(limits.max_toc_bytes) / inflate::DYNAMIC_BLOCK_WORK * 2;
        let raw = inflate::empty_dynamic_blocks(blocks);
        let mut z = vec![0x78, 0x9c];
        z.extend_from_slice(&raw);
        z.extend_from_slice(&1u32.to_be_bytes());
        let v = xar_from_zlib_toc(&z, 1);
        let a = parse(&v, &limits).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::TocTooLarge));
        assert!(!a.is_complete());
    }

    #[test]
    fn an_unknown_xar_version_is_not_parsed_as_version_one() {
        let a = parse(adversarial!("version_absurd"), &XarLimits::default()).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::UnsupportedVersion));
        assert!(a.files.is_empty());
        // The header is still reported — it tells the caller why.
        assert_eq!(a.header.version, 0xFFFF);
    }

    #[test]
    fn nesting_depth_is_bounded() {
        let a = parse(adversarial!("deep_nesting"), &XarLimits::default()).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::DepthLimit));
        assert!(a.files.len() <= XarLimits::default().max_depth + 1);
    }

    #[test]
    fn entry_count_is_bounded() {
        let limits = XarLimits {
            max_entries: 32,
            ..XarLimits::default()
        };
        let a = parse(adversarial!("wide_toc"), &limits).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::EntryLimit));
        assert_eq!(a.files.len(), 32);
    }

    /// One-entry xar whose heap is `blob`.
    fn single_entry(blob: &[u8]) -> Vec<u8> {
        let toc = format!(
            r#"<file id="1"><name>Distribution</name><type>file</type><data><offset>0</offset><length>{n}</length><size>{n}</size></data></file>"#,
            n = blob.len()
        );
        let mut bytes = toc_xar_bytes(&toc);
        bytes.extend_from_slice(blob);
        bytes
    }

    fn read_single(blob: &[u8], limits: &XarLimits) -> Result<Vec<u8>, XarEntryError> {
        let bytes = single_entry(blob);
        let a = parse(&bytes, limits).expect("xar");
        let f = a.files.first().expect("entry");
        read_entry(&bytes, &a, f, limits)
    }

    /// xz is not decoded and must not come back as stored bytes.
    #[test]
    fn xz_entries_are_unknown_encodings() {
        assert_eq!(
            read_single(b"\xFD7zXZ\x00\x00\x04", &XarLimits::default()),
            Err(XarEntryError::UnknownEncoding)
        );
        // Plain text that merely starts with B is still stored.
        assert_eq!(
            read_single(b"BZx", &XarLimits::default()),
            Ok(b"BZx".to_vec())
        );
    }

    #[test]
    fn bzip2_entries_are_decoded() {
        let hello = include_bytes!("../testdata/bzip2/hello.in");
        assert_eq!(
            read_single(hello, &XarLimits::default()),
            Ok(b"hello".to_vec())
        );
    }

    #[test]
    fn a_corrupt_bzip2_entry_is_undecodable() {
        let mut bad = include_bytes!("../testdata/bzip2/hello.in").to_vec();
        bad[10] ^= 0x80; // block CRC
        assert_eq!(
            read_single(&bad, &XarLimits::default()),
            Err(XarEntryError::Undecodable(DecodeError::ChecksumMismatch))
        );
        // A bare header is a truncated stream, not "unknown".
        assert_eq!(
            read_single(b"BZh1", &XarLimits::default()),
            Err(XarEntryError::Undecodable(DecodeError::Truncated))
        );
    }

    /// A bzip2 entry missing its trailer: strict read fails, but libxar (so
    /// Installer) still yields the plaintext; the partial reader does too.
    #[test]
    fn a_bzip2_entry_without_its_trailer_reads_partially() {
        let full = include_bytes!("../testdata/bzip2/distribution_dropper.in");
        let cut = crate::bzip2::cut_trailer(full);
        let limits = XarLimits::default();
        let bytes = single_entry(cut);
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        let trunc = XarEntryError::Undecodable(DecodeError::Truncated);
        assert_eq!(read_entry(&bytes, &a, f, &limits), Err(trunc));
        let plain = include_bytes!("../testdata/bzip2/distribution_dropper.out");
        assert_eq!(
            read_entry_partial(&bytes, &a, f, &limits),
            Ok((plain.to_vec(), Some(trunc)))
        );
        // An entry that fails before its first block yields nothing.
        let bytes = single_entry(&cut[..8]);
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        assert_eq!(read_entry_partial(&bytes, &a, f, &limits), Err(trunc));
    }

    type PartialRead = Result<(Vec<u8>, Option<XarEntryError>), XarEntryError>;

    /// `read_entry` and `read_entry_partial` on a one-entry xar holding `blob`.
    fn read_both(blob: &[u8], limits: &XarLimits) -> (Result<Vec<u8>, XarEntryError>, PartialRead) {
        let bytes = single_entry(blob);
        let a = parse(&bytes, limits).expect("xar");
        let f = a.files.first().expect("entry");
        (
            read_entry(&bytes, &a, f, limits),
            read_entry_partial(&bytes, &a, f, limits),
        )
    }

    /// Strict read fails with `err`; the partial read yields `want` plus `err`.
    fn assert_reads_partially(blob: &[u8], want: &[u8], err: DecodeError) {
        let e = XarEntryError::Undecodable(err);
        let (strict, partial) = read_both(blob, &XarLimits::default());
        assert_eq!(strict, Err(e));
        assert_eq!(partial, Ok((want.to_vec(), Some(e))));
    }

    #[test]
    fn a_zlib_entry_without_its_adler_reads_partially() {
        let full = include_bytes!("../testdata/inflate/zlib_distribution_dropper.in");
        let plain = include_bytes!("../testdata/inflate/zlib_distribution_dropper.out");
        assert_reads_partially(&full[..full.len() - 4], plain, DecodeError::Truncated);
        assert_reads_partially(&full[..full.len() - 2], plain, DecodeError::Truncated);

        let mut bad = full.to_vec();
        *bad.last_mut().expect("non-empty") ^= 0xff;
        assert_reads_partially(&bad, plain, DecodeError::ChecksumMismatch);
    }

    #[test]
    fn a_zlib_entry_cut_mid_stream_reads_a_prefix() {
        let full = include_bytes!("../testdata/inflate/zlib_distribution_padded.in");
        let plain = include_bytes!("../testdata/inflate/zlib_distribution_padded.out");
        let e = XarEntryError::Undecodable(DecodeError::Truncated);
        let (strict, partial) = read_both(&full[..full.len() - 10], &XarLimits::default());
        assert_eq!(strict, Err(e));
        let (bytes, gap) = partial.expect("partial read");
        assert_eq!(gap, Some(e));
        assert!(!bytes.is_empty() && bytes.len() < plain.len());
        assert!(plain.starts_with(&bytes));
    }

    #[test]
    fn a_gzip_entry_without_its_trailer_reads_partially() {
        let full = include_bytes!("../testdata/gzip/scripts_dropper.in");
        let plain = include_bytes!("../testdata/gzip/scripts_dropper.out");
        assert_reads_partially(&full[..full.len() - 8], plain, DecodeError::Truncated);
    }

    #[test]
    fn a_gzip_entry_cut_mid_stream_reads_a_prefix() {
        let full = include_bytes!("../testdata/gzip/scripts_dropper_long.in");
        let plain = include_bytes!("../testdata/gzip/scripts_dropper_long.out");
        let e = XarEntryError::Undecodable(DecodeError::Truncated);
        let (strict, partial) = read_both(&full[..full.len() - 8 - 100], &XarLimits::default());
        assert_eq!(strict, Err(e));
        let (bytes, gap) = partial.expect("partial read");
        assert_eq!(gap, Some(e));
        assert!(!bytes.is_empty() && bytes.len() < plain.len());
        assert!(plain.starts_with(&bytes));
    }

    #[test]
    fn a_gzip_entry_with_a_bad_crc_or_isize_reads_in_full() {
        let full = include_bytes!("../testdata/gzip/scripts_dropper.in");
        let plain = include_bytes!("../testdata/gzip/scripts_dropper.out");
        for from_end in [8, 4] {
            let mut bad = full.to_vec();
            let i = bad.len() - from_end;
            *bad.get_mut(i).expect("in range") ^= 0xff;
            assert_reads_partially(&bad, plain, DecodeError::ChecksumMismatch);
        }
    }

    #[test]
    fn an_over_budget_gzip_entry_yields_exactly_the_budget() {
        let full = include_bytes!("../testdata/gzip/scripts_dropper_long.in");
        let plain = include_bytes!("../testdata/gzip/scripts_dropper_long.out");
        let limits = XarLimits {
            max_entry_bytes: 100,
            ..XarLimits::default()
        };
        let e = XarEntryError::Undecodable(DecodeError::BudgetExceeded);
        let (strict, partial) = read_both(full, &limits);
        assert_eq!(strict, Err(e));
        assert_eq!(partial, Ok((plain[..100].to_vec(), Some(e))));
    }

    #[test]
    fn a_zlib_entry_failing_before_any_output_is_undecodable() {
        let e = XarEntryError::Undecodable(DecodeError::Truncated);
        let (strict, partial) = read_both(&[0x78, 0x9c], &XarLimits::default());
        assert_eq!(strict, Err(e));
        assert_eq!(partial, Err(e));
    }

    #[test]
    fn an_over_budget_zlib_entry_yields_exactly_the_budget() {
        let full = include_bytes!("../testdata/inflate/zlib_distribution_padded.in");
        let plain = include_bytes!("../testdata/inflate/zlib_distribution_padded.out");
        let limits = XarLimits {
            max_entry_bytes: 100,
            ..XarLimits::default()
        };
        let e = XarEntryError::Undecodable(DecodeError::BudgetExceeded);
        let (strict, partial) = read_both(full, &limits);
        assert_eq!(strict, Err(e));
        assert_eq!(partial, Ok((plain[..100].to_vec(), Some(e))));
    }

    fn budget_limits() -> XarLimits {
        XarLimits {
            max_entry_bytes: 1000,
            max_read_back_bytes: 2500,
            ..XarLimits::default()
        }
    }

    const BUDGET_ERR: XarEntryError = XarEntryError::Undecodable(DecodeError::BudgetExceeded);

    const ORDINARY: &[u8] = include_bytes!("../testdata/inflate/zlib_distribution_ordinary.in");
    /// Compressed length and decoded length of `ORDINARY`.
    const ORDINARY_IN: usize = 402;
    const ORDINARY_OUT: usize = 844;
    /// What reading `ORDINARY` in full is charged: input, output and its one
    /// dynamic block.
    const ORDINARY_COST: usize = ORDINARY_IN + ORDINARY_OUT + inflate::DYNAMIC_BLOCK_WORK;

    /// A zlib stream of `n` empty non-final stored blocks: `5n + 11` bytes in,
    /// nothing out.
    fn empty_blocks_zlib(n: usize) -> Vec<u8> {
        let mut v = vec![0x78, 0x01];
        for _ in 0..n {
            v.extend_from_slice(&[0x00, 0x00, 0x00, 0xff, 0xff]);
        }
        v.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01]);
        v
    }

    /// Heap entries `(offset, length)` named `Distribution`, over `heap`.
    fn entries_over(heap: &[u8], spans: &[(usize, usize)]) -> Vec<u8> {
        let body: String = spans
            .iter()
            .map(|(o, l)| {
                format!(
                    r#"<file id="1"><name>Distribution</name><type>file</type><data><offset>{o}</offset><length>{l}</length><size>{l}</size></data></file>"#
                )
            })
            .collect();
        let mut bytes = toc_xar_bytes(&body);
        bytes.extend_from_slice(heap);
        bytes
    }

    /// `n` entries named `Distribution`, all pointing at one heap blob.
    fn shared_blob_entries(blob: &[u8], n: usize) -> Vec<u8> {
        entries_over(blob, &vec![(0, blob.len()); n])
    }

    #[test]
    fn the_read_back_budget_is_charged_for_input_and_output() {
        assert_eq!(ORDINARY.len(), ORDINARY_IN);
        let plain = include_bytes!("../testdata/inflate/zlib_distribution_ordinary.out");
        assert_eq!(plain.len(), ORDINARY_OUT);
        let limits = XarLimits {
            max_entry_bytes: 1000,
            max_read_back_bytes: 14_000,
            ..XarLimits::default()
        };
        let bytes = shared_blob_entries(ORDINARY, 6);
        let a = parse(&bytes, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);
        let cost = ORDINARY_COST;

        for (i, f) in a.files.iter().enumerate() {
            budget.start_entry(a.files.len() - i);
            let got = budget.read_entry_partial(&bytes, &a, f);
            assert_eq!(got, Ok((plain.to_vec(), None)));
            assert_eq!(budget.remaining(), 14_000 - (i + 1) * cost);
        }
    }

    #[test]
    fn an_exhausted_budget_reads_nothing() {
        let limits = budget_limits();
        let bytes = single_entry(b"abc");
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        let mut budget = ReadBudget::new(&limits);
        budget.charge(usize::MAX);
        assert_eq!(budget.remaining(), 0);
        assert_eq!(budget.read_entry_partial(&bytes, &a, f), Err(BUDGET_ERR));

        // Not even a zero-length entry is read once nothing is left.
        let empty = single_entry(b"");
        let a = parse(&empty, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        assert_eq!(budget.read_entry_partial(&empty, &a, f), Err(BUDGET_ERR));
        assert_eq!(budget.remaining(), 0);
        let mut fresh = ReadBudget::new(&limits);
        assert_eq!(
            fresh.read_entry_partial(&empty, &a, f),
            Ok((Vec::new(), None))
        );
    }

    #[test]
    fn entries_get_a_fair_share_and_unused_allowance_carries_forward() {
        let limits = XarLimits {
            max_entry_bytes: 4000,
            max_read_back_bytes: 4000,
            ..XarLimits::default()
        };
        // Three 10-byte stored entries, then a 1500-byte one.
        let heap = vec![b'a'; 1530];
        let bytes = entries_over(&heap, &[(0, 10), (10, 10), (20, 10), (30, 1500)]);
        let a = parse(&bytes, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);

        for (i, f) in a.files.iter().take(3).enumerate() {
            budget.start_entry(4 - i);
            assert!(budget.entry_cap() <= 4000 / (4 - i));
            let got = budget.read_entry_partial(&bytes, &a, f);
            assert_eq!(got, Ok((vec![b'a'; 10], None)));
        }
        assert_eq!(budget.remaining(), 4000 - 3 * 20);

        // A quarter of the total is 1000; the last entry costs 3000.
        budget.start_entry(1);
        let f = a.files.get(3).expect("entry");
        let (got, gap) = budget.read_entry_partial(&bytes, &a, f).expect("reads");
        assert_eq!((got.len(), gap), (1500, None));
        assert_eq!(budget.remaining(), 4000 - 60 - 3000);

        // Up front, an entry gets at most its share, input and output together:
        // 1000 allows a 500-byte prefix and 500 bytes of output.
        let mut budget = ReadBudget::new(&limits);
        budget.start_entry(4);
        let big = a.files.get(3).expect("entry");
        assert_eq!(
            budget.read_entry_partial(&bytes, &a, big),
            Ok((vec![b'a'; 500], Some(BUDGET_ERR)))
        );
        assert_eq!(budget.remaining(), 4000 - 1000);
    }

    #[test]
    fn a_stored_entry_larger_than_the_remaining_budget_yields_its_prefix() {
        let limits = XarLimits {
            max_entry_bytes: 1000,
            max_read_back_bytes: 1000,
            ..XarLimits::default()
        };
        let blob = vec![b'a'; 800];
        let bytes = single_entry(&blob);
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        let mut budget = ReadBudget::new(&limits);
        // At most half the allowance pays for input; the same half is output.
        assert_eq!(
            budget.read_entry_partial(&bytes, &a, f),
            Ok((blob[..500].to_vec(), Some(BUDGET_ERR)))
        );
        assert_eq!(budget.remaining(), 0);
    }

    #[test]
    fn a_nested_read_splits_zlib_in_three_and_stored_in_two() {
        let zlib = include_bytes!("../testdata/inflate/zlib_scripts_gzip_stored.in");
        let limits = XarLimits {
            max_entry_bytes: 1 << 20,
            max_read_back_bytes: 3000,
            ..XarLimits::default()
        };
        let bytes = single_entry(zlib);
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        assert_eq!(entry_allowance(&bytes, &a, f, true), Ok(3 * zlib.len()));
        assert_eq!(entry_allowance(&bytes, &a, f, false), Ok(2 * zlib.len()));
        let mut budget = ReadBudget::new(&limits);
        let mut sink = Collect::default();
        let read = budget
            .read_entry_partial_nested(&bytes, &a, f, &mut sink)
            .expect("reads");
        assert!(read.rest().is_empty());
        // All the input, then half of what is left for output and the one
        // dynamic block's work. The output is a gzip: held, not sent.
        let block = inflate::DYNAMIC_BLOCK_WORK;
        let out = read.held.expect("gzip held");
        assert!(sink.first.is_empty());
        assert_eq!(out.len(), (3000 - zlib.len()) / 2 - block);
        assert_eq!(read.written, out.len());
        assert_eq!(read.gap, Some(BUDGET_ERR));
        assert_eq!(budget.entry_cap(), 3000 - zlib.len() - out.len() - block);

        // Stored bytes cannot nest: half the allowance for input, as unnested.
        let limits = XarLimits {
            max_entry_bytes: 1000,
            max_read_back_bytes: 1000,
            ..XarLimits::default()
        };
        let blob = vec![b'a'; 800];
        let bytes = single_entry(&blob);
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        assert_eq!(entry_allowance(&bytes, &a, f, true), Ok(1600));
        let mut budget = ReadBudget::new(&limits);
        let mut sink = Collect::default();
        let read = budget
            .read_entry_partial_nested(&bytes, &a, f, &mut sink)
            .expect("reads");
        assert_eq!(
            (read.gap, &read.held, read.written),
            (Some(BUDGET_ERR), &None, 500)
        );
        assert!(read.rest().is_empty());
        assert_eq!(sink.first, &blob[..500]);
        assert_eq!(budget.remaining(), 0);
    }

    /// Collects what a nested read sends.
    #[derive(Default)]
    struct Collect {
        first: Vec<u8>,
        later: Vec<u8>,
    }

    impl NestedSink for Collect {
        fn first(&mut self, bytes: &[u8]) {
            self.first.extend_from_slice(bytes);
        }

        fn later(&mut self, bytes: &[u8]) {
            self.later.extend_from_slice(bytes);
        }
    }

    /// A gzip of `n` empty dynamic blocks: no output, `n` KiB of block work.
    fn gzip_of_empty_dynamic_blocks(n: usize) -> Vec<u8> {
        let mut gz = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3];
        gz.extend(inflate::empty_dynamic_blocks(n));
        gz.extend_from_slice(&[0; 8]); // CRC-32 and ISIZE of nothing
        gz
    }

    /// Entries sharing an offset but not a length are each read, but the
    /// nested gzip's block work is charged: no more of them decode it in full
    /// than the budget pays for (#117).
    #[test]
    fn nested_block_work_is_bounded_by_the_budget() {
        let gz = gzip_of_empty_dynamic_blocks(64);
        let inner_work = 64 * inflate::DYNAMIC_BLOCK_WORK;
        let blob = stored_zlib(&gz);
        // Alone, the entry decodes in full with exactly its input, its outer
        // output and stored block, and the inner work, and not with a byte less.
        let exact = blob.len() + gz.len() + inflate::BLOCK_WORK + inner_work;
        let one = single_entry(&blob);
        for (allowance, gap) in [(exact, None), (exact - 1, Some(BUDGET_ERR))] {
            let limits = XarLimits {
                max_read_back_bytes: allowance,
                ..XarLimits::default()
            };
            let a = parse(&one, &limits).expect("xar");
            let mut budget = ReadBudget::new(&limits);
            let read = budget.read_entry_nested(&one, &a, &a.files[0], &mut Collect::default());
            assert_eq!(read.map(|e| e.gap), Ok(gap), "{allowance}");
        }

        let n = 200;
        let spans: Vec<(usize, usize)> = (0..n).map(|i| (0, blob.len() + i)).collect();
        let mut heap = blob.clone();
        heap.resize(blob.len() + n, 0);
        let bytes = entries_over(&heap, &spans);
        // Room for every outer read and its output, not for the inner work.
        let limits = XarLimits {
            max_read_back_bytes: n * 3 * (blob.len() + n),
            ..XarLimits::default()
        };
        assert!(limits.max_read_back_bytes < n * inner_work);
        let a = parse(&bytes, &limits).expect("xar");
        assert_eq!(a.files.len(), n);
        let mut budget = ReadBudget::new(&limits);
        let mut full = 0;
        for (i, f) in a.files.iter().enumerate() {
            budget.start_entry(n - i);
            match budget.read_entry_nested(&bytes, &a, f, &mut Collect::default()) {
                Ok(e) if e.gap.is_none() => full += 1,
                Ok(e) => assert_eq!(e.gap, Some(BUDGET_ERR)),
                Err(e) => assert_eq!(e, BUDGET_ERR),
            }
        }
        assert!(full * inner_work <= limits.max_read_back_bytes, "{full}");
    }

    /// Entries sharing an offset but not a length are each read, but their
    /// own block work is charged: no more of them decode in full than the
    /// budget pays for (#117).
    #[test]
    fn outer_block_work_is_bounded_by_the_budget() {
        let mut blob = vec![0x78, 0x01];
        blob.extend(inflate::empty_dynamic_blocks(64));
        blob.extend_from_slice(&inflate::adler32(&[]).to_be_bytes());
        let work = 64 * inflate::DYNAMIC_BLOCK_WORK;
        // Alone, it decodes in full with exactly its input and block work.
        let one = single_entry(&blob);
        for (allowance, gap) in [
            (blob.len() + work, None),
            (blob.len() + work - 1, Some(BUDGET_ERR)),
        ] {
            let limits = XarLimits {
                max_read_back_bytes: allowance,
                ..XarLimits::default()
            };
            let a = parse(&one, &limits).expect("xar");
            let mut budget = ReadBudget::new(&limits);
            let read = budget.read_entry_partial(&one, &a, &a.files[0]);
            let expected = match gap {
                None => Ok((Vec::new(), None)),
                Some(e) => Err(e),
            };
            assert_eq!(read, expected, "{allowance}");
        }

        let n = 200;
        let spans: Vec<(usize, usize)> = (0..n).map(|i| (0, blob.len() + i)).collect();
        let mut heap = blob.clone();
        heap.resize(blob.len() + n, 0);
        let bytes = entries_over(&heap, &spans);
        // Room for every input, not for the block work.
        let limits = XarLimits {
            max_read_back_bytes: n * 2 * (blob.len() + n),
            ..XarLimits::default()
        };
        assert!(limits.max_read_back_bytes < n * work);
        let a = parse(&bytes, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);
        let mut full = 0;
        for (i, f) in a.files.iter().enumerate() {
            budget.start_entry(n - i);
            match budget.read_entry_partial(&bytes, &a, f) {
                Ok((_, None)) => full += 1,
                other => assert_eq!(other, Err(BUDGET_ERR)),
            }
        }
        assert!(full * work <= limits.max_read_back_bytes, "{full}");
    }

    /// One entry over `blob`, read nested or not under `max_entry_bytes` and
    /// an allowance of `allowance`: its gap and [`ReadBudget::last_cut_by_share`].
    fn cut_by_share(
        blob: &[u8],
        max_entry_bytes: usize,
        allowance: usize,
        nested: bool,
    ) -> (Option<XarEntryError>, bool) {
        let limits = XarLimits {
            max_entry_bytes,
            max_read_back_bytes: allowance,
            ..XarLimits::default()
        };
        let bytes = single_entry(blob);
        let a = parse(&bytes, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);
        let gap = if nested {
            match budget.read_entry_nested(&bytes, &a, &a.files[0], &mut Collect::default()) {
                Ok(e) => e.gap,
                Err(e) => Some(e),
            }
        } else {
            match budget.read_entry_partial(&bytes, &a, &a.files[0]) {
                Ok((_, gap)) => gap,
                Err(e) => Some(e),
            }
        };
        (gap, budget.last_cut_by_share())
    }

    #[test]
    fn a_read_reports_whether_its_allowance_stopped_it() {
        let over = Some(BUDGET_ERR);
        let big = 1 << 20;
        // Stored: input cut by the allowance, versus output cut at the cap.
        let blob = vec![b'a'; 800];
        assert_eq!(cut_by_share(&blob, big, 1000, false), (over, true));
        assert_eq!(cut_by_share(&blob, 500, big, false), (over, false));
        assert_eq!(cut_by_share(&blob, big, 1600, false), (None, false));

        // zlib output: the allowance, the cap, a tie (the cap alone binds), a fit.
        let enough = ORDINARY_COST;
        assert_eq!(cut_by_share(ORDINARY, big, enough - 1, false), (over, true));
        assert_eq!(cut_by_share(ORDINARY, 100, big, false), (over, false));
        let tie = ORDINARY_OUT - 1;
        assert_eq!(
            cut_by_share(ORDINARY, tie, enough - 1, false),
            (over, false)
        );
        assert_eq!(cut_by_share(ORDINARY, big, enough, false), (None, false));
        // A cut-short stream is corrupt, not over its allowance.
        let short = &ORDINARY[..ORDINARY.len() - 10];
        assert!(!cut_by_share(short, big, big, false).1);
        // Its outer output nested: half the allowance after input (1/3).
        assert_eq!(
            cut_by_share(ORDINARY, big, 3 * ORDINARY_IN, true),
            (over, true)
        );

        // The nested gzip's block work, at its exact boundary.
        let gz = gzip_of_empty_dynamic_blocks(64);
        let inner = stored_zlib(&gz);
        let exact = inner.len() + gz.len() + inflate::BLOCK_WORK + 64 * inflate::DYNAMIC_BLOCK_WORK;
        assert_eq!(cut_by_share(&inner, big, exact, true), (None, false));
        assert_eq!(cut_by_share(&inner, big, exact - 1, true), (over, true));
        // A nested read is not cut at `max_entry_bytes`, which the outer
        // output (the gzip) is over; an unnested one is (#123).
        assert_eq!(cut_by_share(&inner, gz.len() - 1, big, true), (None, false));
        assert_eq!(
            cut_by_share(&inner, gz.len() - 1, big, false),
            (over, false)
        );

        // A later gzip member the allowance stops never makes the entry unreadable.
        let mut joined = gzip_of_empty_dynamic_blocks(1);
        joined.extend_from_slice(&gz);
        let blob = stored_zlib(&joined);
        let allowance = 3 * (blob.len() + inflate::BLOCK_WORK);
        let left = allowance - blob.len() - joined.len() - inflate::BLOCK_WORK;
        assert!((inflate::DYNAMIC_BLOCK_WORK..64 * inflate::DYNAMIC_BLOCK_WORK).contains(&left));
        assert_eq!(cut_by_share(&blob, big, allowance, true), (None, false));

        // Input cut only past a complete gzip member or zlib stream: what
        // Installer reads was read, so the allowance did not stop it.
        let mut gz = gzip_of_empty_dynamic_blocks(1);
        let gz_len = gz.len();
        gz.resize(gz_len + 2000, 0);
        let allowance = 2 * (gz_len + inflate::DYNAMIC_BLOCK_WORK);
        assert_eq!(cut_by_share(&gz, big, allowance, false), (over, false));
        let zlib = [ORDINARY, &[0; 2000]].concat();
        assert_eq!(cut_by_share(&zlib, big, 2 * 1900, false), (over, false));

        // A stream the cut leaves mid-way: a long gzip FNAME header.
        let mut named = vec![0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 3];
        named.resize(1010, b'n');
        named.push(0);
        named.extend_from_slice(&gzip_of_empty_dynamic_blocks(1)[10..]);
        assert_eq!(cut_by_share(&named, big, 1000, false), (over, true));
        assert_eq!(cut_by_share(&named, big, big, false), (None, false));
    }

    /// An entry opening with gzip magic but a bad gzip header is not decoded
    /// or held: it fails, sending nothing, whatever its length.
    #[test]
    fn a_bad_gzip_header_is_neither_stored_nor_held() {
        let limits = XarLimits {
            max_entry_bytes: 1000,
            ..XarLimits::default()
        };
        let mut blob = vec![0x1f, 0x8b, 0x00];
        blob.resize(30_000, 0x41);
        let bytes = single_entry(&blob);
        let a = parse(&bytes, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);
        let mut sink = Collect::default();
        let read = budget.read_entry_partial_nested(&bytes, &a, &a.files[0], &mut sink);
        assert!(read.is_err());
        assert!(sink.first.is_empty() && !budget.last_cut_at_limit());
    }

    /// A nested read stops at a size limit, not its allowance, when a bzip2
    /// entry's output passes `max_entry_bytes` or a gzip it decodes to passes
    /// four times that.
    #[test]
    fn a_nested_read_reports_a_cut_at_a_size_limit() {
        let read = |blob: &[u8], max_entry_bytes| {
            let limits = XarLimits {
                max_entry_bytes,
                ..XarLimits::default()
            };
            let bytes = single_entry(blob);
            let a = parse(&bytes, &limits).expect("xar");
            let mut budget = ReadBudget::new(&limits);
            let mut sink = Collect::default();
            let read = budget.read_entry_partial_nested(&bytes, &a, &a.files[0], &mut sink);
            let read = read.expect("reads");
            let flags = (budget.last_cut_at_limit(), budget.last_cut_by_share());
            ((read.gap, read.held.map(|h| h.len())), flags)
        };
        let big = include_bytes!("../testdata/bzip2/distribution_big.in");
        let ((gap, _), flags) = read(big, 4 << 20);
        assert_eq!((gap, flags), (Some(BUDGET_ERR), (true, false)));

        let body = vec![b'a'; 5000];
        let n = u16::try_from(body.len()).expect("one block");
        let mut gz = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3, 1];
        gz.extend_from_slice(&n.to_le_bytes());
        gz.extend_from_slice(&(!n).to_le_bytes());
        gz.extend_from_slice(&body);
        gz.extend_from_slice(&inflate::crc32(&body).to_le_bytes());
        gz.extend_from_slice(&5000u32.to_le_bytes());
        let ((gap, held), flags) = read(&stored_zlib(&gz), 1000);
        assert_eq!(held, Some(4000));
        assert_eq!((gap, flags), (Some(BUDGET_ERR), (true, false)));
        // Within the cap: neither.
        let ((gap, _), flags) = read(&stored_zlib(&gz), 2000);
        assert_eq!((gap, flags), (None, (false, false)));
    }

    #[test]
    fn charge_saturates_at_zero() {
        let mut budget = ReadBudget::new(&budget_limits());
        assert_eq!(budget.entry_cap(), 1000);
        budget.charge(2000);
        assert_eq!(budget.remaining(), 500);
        assert_eq!(budget.entry_cap(), 500);
        budget.charge(usize::MAX);
        assert_eq!(budget.remaining(), 0);
        assert_eq!(budget.entry_cap(), 0);
    }

    #[test]
    fn start_entry_with_nothing_left_to_read_does_not_divide_by_zero() {
        let mut budget = ReadBudget::new(&budget_limits());
        budget.start_entry(0);
        assert_eq!(budget.entry_cap(), 1000);
    }

    #[test]
    fn an_entry_with_large_input_and_no_output_is_charged_for_its_input() {
        let blob = empty_blocks_zlib(800);
        let input = blob.len();
        // Input plus the 801 stored blocks' work.
        let full = input + 801 * inflate::BLOCK_WORK;
        let limits = XarLimits {
            max_entry_bytes: 1000,
            max_read_back_bytes: 2 * full + input,
            ..XarLimits::default()
        };
        let bytes = shared_blob_entries(&blob, 20);
        let a = parse(&bytes, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);
        let mut ok = 0;
        for f in &a.files {
            budget.start_entry(1);
            match budget.read_entry_partial(&bytes, &a, f) {
                Ok((out, None)) => {
                    assert!(out.is_empty());
                    ok += 1;
                }
                other => assert_eq!(other, Err(BUDGET_ERR)),
            }
        }
        assert_eq!(ok, 2);
        assert!(ok <= limits.max_read_back_bytes / full);
        // The two full reads, plus the prefixes cut from what was left.
        assert!(budget.remaining() <= limits.max_read_back_bytes - 2 * input);
    }

    #[test]
    fn a_decode_failure_charges_its_input_and_a_locate_failure_nothing() {
        let limits = budget_limits();
        let bytes = single_entry(b"abc");
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        let mut budget = ReadBudget::new(&limits);
        // Heap cut off before the entry's bytes.
        assert_eq!(
            budget.read_entry_partial(bytes.get(..bytes.len() - 1).expect("cut"), &a, f),
            Err(XarEntryError::OutOfRange)
        );
        assert_eq!(budget.remaining(), 2500);

        // A stream that decodes to nothing and then fails its checksum.
        let mut blob = empty_blocks_zlib(10);
        *blob.last_mut().expect("non-empty") ^= 0xff;
        let bytes = single_entry(&blob);
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        let mut budget = ReadBudget::new(&limits);
        assert!(budget.read_entry_partial(&bytes, &a, f).is_err());
        // Its input and its 11 stored blocks.
        assert_eq!(
            budget.remaining(),
            2500 - blob.len() - 11 * inflate::BLOCK_WORK
        );
    }

    type PartialResult = Result<(Vec<u8>, Option<XarEntryError>), XarEntryError>;

    /// One entry's allowance of `allowance`, over a heap of `blob`.
    fn read_with_allowance(blob: &[u8], allowance: usize) -> (PartialResult, usize) {
        let limits = XarLimits {
            max_entry_bytes: 1 << 20,
            max_read_back_bytes: allowance,
            ..XarLimits::default()
        };
        let bytes = single_entry(blob);
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        let mut budget = ReadBudget::new(&limits);
        let got = budget.read_entry_partial(&bytes, &a, f);
        (got, allowance - budget.remaining())
    }

    #[test]
    fn a_locate_failure_or_an_xz_entry_charges_nothing() {
        let limits = budget_limits();
        let bytes = single_entry(b"abc");
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        let mut budget = ReadBudget::new(&limits);
        let short = bytes.get(..bytes.len() - 1).expect("cut");
        assert_eq!(
            budget.read_entry_partial(short, &a, f),
            Err(XarEntryError::OutOfRange)
        );
        // A huge declared length is OutOfRange, not a charge.
        let huge = entries_over(b"abc", &[(0, 1 << 40)]);
        let a = parse(&huge, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        assert_eq!(
            budget.read_entry_partial(&huge, &a, f),
            Err(XarEntryError::OutOfRange)
        );
        // No heap location at all.
        let mut nowhere = f.clone();
        nowhere.offset = None;
        assert_eq!(
            budget.read_entry_partial(&huge, &a, &nowhere),
            Err(XarEntryError::NoHeapLocation)
        );
        assert_eq!(budget.remaining(), 2500);

        let xz = single_entry(b"\xFD7zXZ\x00\x00\x04");
        let a = parse(&xz, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        assert_eq!(
            budget.read_entry_partial(&xz, &a, f),
            Err(XarEntryError::UnknownEncoding)
        );
        assert_eq!(budget.remaining(), 2500);
    }

    #[test]
    fn an_entry_at_or_over_its_allowance_is_cut_and_reports_the_budget() {
        let plain = include_bytes!("../testdata/inflate/zlib_distribution_ordinary.out");
        // Equal to, then larger than, the allowance. A cut leaves less than
        // the 1 KiB a dynamic block is charged, so nothing decodes.
        for allowance in [ORDINARY_IN, ORDINARY_IN - 100] {
            let (got, charged) = read_with_allowance(ORDINARY, allowance);
            assert_eq!(got, Err(BUDGET_ERR));
            assert!(charged <= allowance, "{charged} > {allowance}");
        }
        // A stored block's 64 bytes fit, so its prefix is read.
        let text = &plain[..600];
        let z = stored_zlib(text);
        for allowance in [z.len(), z.len() - 100] {
            let (got, charged) = read_with_allowance(&z, allowance);
            let (bytes, gap) = got.expect("a cut prefix");
            assert!(!bytes.is_empty());
            assert!(text.starts_with(&bytes));
            assert_eq!(gap, Some(BUDGET_ERR));
            assert!(charged <= allowance, "{charged} > {allowance}");
        }
        let stored = vec![b'a'; 600];
        for allowance in [600, 400] {
            let (got, charged) = read_with_allowance(&stored, allowance);
            assert_eq!(
                got,
                Ok((stored[..allowance / 2].to_vec(), Some(BUDGET_ERR)))
            );
            assert!(charged <= allowance);
        }
    }

    #[test]
    fn a_cut_holding_a_whole_stream_is_still_a_gap() {
        let mut blob = include_bytes!("../testdata/inflate/zlib_hello.in").to_vec();
        let plain = include_bytes!("../testdata/inflate/zlib_hello.out");
        blob.extend_from_slice(&[0u8; 100]);
        // The stream sits inside the first half of a 200-byte allowance, and
        // the rest pays its fixed block and output.
        let (got, charged) = read_with_allowance(&blob, 200);
        assert_eq!(got, Ok((plain.to_vec(), Some(BUDGET_ERR))));
        assert!(charged <= 200);
        // Stored: the cut is the first half, never a full read.
        let (got, _) = read_with_allowance(&[b'a'; 40], 40);
        assert_eq!(got, Ok((vec![b'a'; 20], Some(BUDGET_ERR))));
    }

    #[test]
    fn an_entry_of_half_the_allowance_is_read_whole_and_one_more_is_cut() {
        let allowance = 1000;
        let whole = vec![b'a'; allowance / 2];
        let (got, charged) = read_with_allowance(&whole, allowance);
        assert_eq!(got, Ok((whole.clone(), None)));
        assert_eq!(charged, 2 * whole.len());

        let longer = vec![b'a'; allowance / 2 + 1];
        let (got, charged) = read_with_allowance(&longer, allowance);
        assert_eq!(got, Ok((whole, Some(BUDGET_ERR))));
        assert!(charged <= allowance);
    }

    #[test]
    fn a_cut_prefix_that_decodes_to_nothing_is_refused_not_an_empty_gap() {
        let mut blob = vec![0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
        blob.resize(100, 0);
        let (got, charged) = read_with_allowance(&blob, 100);
        assert_eq!(got, Err(BUDGET_ERR));
        assert!(charged <= 100);
    }

    #[test]
    fn a_zero_entry_cap_reads_nothing() {
        let limits = XarLimits {
            max_entry_bytes: 0,
            ..budget_limits()
        };
        let bytes = single_entry(b"abc");
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        let mut budget = ReadBudget::new(&limits);
        assert_eq!(budget.read_entry_partial(&bytes, &a, f), Err(BUDGET_ERR));
        assert_eq!(budget.remaining(), limits.max_read_back_bytes);
    }

    #[test]
    fn entry_cost_is_the_input_length_or_a_bzip2_block() {
        let limits = budget_limits();
        let cost_of = |blob: &[u8]| {
            let bytes = single_entry(blob);
            let a = parse(&bytes, &limits).expect("xar");
            let f = a.files.first().expect("entry");
            entry_cost(&bytes, &a, f)
        };
        assert_eq!(cost_of(ORDINARY), Ok(ORDINARY_IN));
        assert_eq!(cost_of(b"abc"), Ok(3));
        let hello = include_bytes!("../testdata/bzip2/hello.in");
        assert_eq!(cost_of(hello), Ok(900_000));
        let mut small = b"BZh1".to_vec();
        small.resize(30, 0);
        assert_eq!(cost_of(&small), Ok(100_000));
        let mut large = b"BZh1".to_vec();
        large.resize(100_001, 0);
        assert_eq!(cost_of(&large), Ok(100_001));
        assert_eq!(
            cost_of(b"\xFD7zXZ\x00\x00\x04"),
            Err(XarEntryError::UnknownEncoding)
        );

        let bytes = single_entry(b"abc");
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        let short = bytes.get(..bytes.len() - 1).expect("cut");
        assert_eq!(entry_cost(short, &a, f), Err(XarEntryError::OutOfRange));
        let mut nowhere = f.clone();
        nowhere.offset = None;
        assert_eq!(
            entry_cost(&bytes, &a, &nowhere),
            Err(XarEntryError::NoHeapLocation)
        );
    }

    #[test]
    fn a_bzip2_entry_is_charged_a_block_or_refused() {
        let hello = include_bytes!("../testdata/bzip2/hello.in");
        let block = 900_000;
        assert_eq!(crate::bzip2::block_size(hello), Some(block));
        // A block over half the allowance: refused, nothing charged.
        for allowance in [block - 1, 2 * block - 1] {
            let (got, charged) = read_with_allowance(hello, allowance);
            assert_eq!((got, charged), (Err(BUDGET_ERR), 0));
        }
        // A block equal to half the allowance: read, and charged the block.
        for allowance in [2 * block, 2 * block + 1] {
            let (got, charged) = read_with_allowance(hello, allowance);
            assert_eq!(got, Ok((b"hello".to_vec(), None)));
            assert!(charged >= block && charged <= allowance);
        }
    }

    #[test]
    fn bzip2_reads_are_bounded_by_the_budget_over_the_block_size() {
        let hello = include_bytes!("../testdata/bzip2/hello.in");
        let block = 900_000;
        let limits = XarLimits {
            max_entry_bytes: 1 << 20,
            max_read_back_bytes: 5 * block,
            ..XarLimits::default()
        };
        let bytes = shared_blob_entries(hello, 50);
        let a = parse(&bytes, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);
        let mut ok = 0;
        for f in &a.files {
            budget.start_entry(1);
            let before = budget.remaining();
            if budget.read_entry_partial(&bytes, &a, f).is_ok() {
                ok += 1;
                assert!(before - budget.remaining() >= block);
            }
        }
        assert!(ok >= 1 && ok <= limits.max_read_back_bytes / block);
    }

    #[test]
    fn total_work_never_exceeds_the_archive_budget() {
        let limits = XarLimits {
            max_entry_bytes: 700,
            max_read_back_bytes: 6000,
            ..XarLimits::default()
        };
        let bytes = shared_blob_entries(ORDINARY, 30);
        let a = parse(&bytes, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);
        let mut spent = 0;
        for (i, f) in a.files.iter().enumerate() {
            budget.start_entry(a.files.len() - i);
            let cap = budget.entry_cap();
            let before = budget.remaining();
            let allowance = before / (a.files.len() - i);
            if let Ok((out, _)) = budget.read_entry_partial(&bytes, &a, f) {
                assert!(out.len() <= cap.min(limits.max_entry_bytes));
            }
            assert!(before - budget.remaining() <= allowance);
            spent += before - budget.remaining();
            assert!(spent <= limits.max_read_back_bytes);
            assert_eq!(spent, limits.max_read_back_bytes - budget.remaining());
        }
    }

    #[test]
    fn a_bzip2_bomb_entry_is_stopped_by_the_entry_budget() {
        let limits = XarLimits {
            max_entry_bytes: 1 << 20,
            ..XarLimits::default()
        };
        assert_eq!(
            read_single(include_bytes!("../testdata/bzip2/bomb.in"), &limits),
            Err(XarEntryError::Undecodable(DecodeError::BudgetExceeded))
        );
    }

    /// libxar extracts only the first stream and ignores what follows.
    #[test]
    fn a_bzip2_entry_followed_by_junk_decodes_the_first_stream() {
        let mut blob = include_bytes!("../testdata/bzip2/hello.in").to_vec();
        blob.extend_from_slice(b"\x00\x01 trailing junk");
        assert_eq!(
            read_single(&blob, &XarLimits::default()),
            Ok(b"hello".to_vec())
        );
    }

    #[test]
    fn a_heap_entry_bomb_is_stopped_by_the_entry_budget() {
        let limits = XarLimits {
            max_entry_bytes: 64 * 1024,
            ..XarLimits::default()
        };
        let a = parse(adversarial!("heap_entry_bomb"), &limits).expect("xar");
        let f = a.files.first().expect("one entry");
        assert_eq!(
            read_entry(adversarial!("heap_entry_bomb"), &a, f, &limits),
            Err(XarEntryError::Undecodable(DecodeError::BudgetExceeded))
        );
    }

    /// A heap pointer past the end of the buffer is a completeness problem, not
    /// evidence (§10, §11.8).
    #[test]
    fn heap_pointers_outside_the_buffer_are_out_of_range() {
        for name in ["heap_past_eof", "offset_overflow"] {
            let bytes = adversarial_vectors()
                .into_iter()
                .find(|(n, _)| *n == name)
                .map(|(_, b)| b)
                .expect("vector");
            let Some(a) = parse(bytes, &XarLimits::default()) else {
                continue;
            };
            for f in &a.files {
                if f.offset.is_some() && f.length.is_some() {
                    assert_eq!(
                        read_entry(bytes, &a, f, &XarLimits::default()),
                        Err(XarEntryError::OutOfRange),
                        "{name}/{}",
                        f.path
                    );
                }
            }
        }
    }

    /// Truncation (like a bounded read stopping short) may change what is
    /// *available*, but never what an entry decodes to — anything that still
    /// reads back must be byte-identical to the whole-file read.
    #[test]
    fn truncation_changes_availability_not_content() {
        let full = pkg!("benign");
        let whole = parse(full, &XarLimits::default()).expect("xar");
        let mut recovered = 0usize;

        for n in (0..full.len()).step_by(7) {
            let Some(a) = parse(&full[..n], &XarLimits::default()) else {
                continue;
            };
            for f in &a.files {
                let Ok(bytes) = read_entry(&full[..n], &a, f, &XarLimits::default()) else {
                    continue; // unavailable at this truncation, which is fine
                };
                let reference = whole
                    .files
                    .iter()
                    .find(|w| w.path == f.path)
                    .and_then(|w| read_entry(full, &whole, w, &XarLimits::default()).ok())
                    .expect("entry should be readable from the whole package");
                assert_eq!(bytes, reference, "{} at truncation {n}", f.path);
                recovered += 1;
            }
        }
        // Guard against the test passing vacuously.
        assert!(recovered > 0, "no truncated read ever succeeded");
    }

    #[test]
    fn byte_corruption_never_panics_or_hangs() {
        let mut corpus: Vec<&[u8]> = adversarial_vectors().into_iter().map(|(_, b)| b).collect();
        corpus.push(pkg!("benign"));
        corpus.push(pkg!("product"));
        // Tight ceilings — the test only checks for panics/hangs, and the
        // wide/deep vectors are expensive to walk in full for no extra reach.
        let limits = XarLimits {
            max_toc_bytes: 64 * 1024,
            max_entries: 64,
            max_depth: 4,
            max_entry_bytes: 16 * 1024,
            ..XarLimits::default()
        };
        for bytes in corpus {
            for i in (0..bytes.len().min(900)).step_by(5) {
                for bit in [0u8, 4, 7] {
                    let mut v = bytes.to_vec();
                    if let Some(b) = v.get_mut(i) {
                        *b ^= 1 << bit;
                    }
                    let _ = parse(&v, &limits);
                }
            }
        }
    }

    #[test]
    fn numeric_text_is_strict() {
        assert_eq!(parse_u64(b"1234"), Some(1234));
        assert_eq!(parse_u64(b"  42 "), Some(42));
        assert_eq!(parse_u64(b""), None);
        assert_eq!(parse_u64(b"12a"), None);
        assert_eq!(parse_u64(b"-1"), None);
        assert_eq!(parse_u64(b"99999999999999999999999"), None);
    }

    /// `<offset>` reads as C `strtoll` base 0 and `<length>` base 10, as
    /// libxar reads them; cases checked against /usr/bin/xar (#179).
    #[test]
    fn heap_numbers_parse_as_libxar_does() {
        let base0 = [
            ("20", Some(20)),
            ("024", Some(20)),
            ("0X14", Some(20)),
            (" +20 ", Some(20)),
            ("20abc", Some(20)),
            ("0800", Some(0)),
            ("0x", Some(0)),
            ("-0", Some(0)),
            ("-5", None),
            ("", None),
            ("x", None),
            ("9223372036854775808", None),
        ];
        for (text, want) in base0 {
            assert_eq!(strtoll(text.as_bytes(), 0), want, "{text:?}");
        }
        for (text, want) in [("015", Some(15)), ("0x0d", Some(0)), ("13abc", Some(13))] {
            assert_eq!(strtoll(text.as_bytes(), 10), want, "{text:?}");
        }
        let a = toc_archive(
            r#"<file id="1"><name>Scripts</name><data><offset>01000</offset><length>010</length></data></file>"#,
        );
        let f = a.files.first().expect("file");
        assert_eq!((f.offset, f.length), (Some(512), Some(10)));
    }

    use super::toc_xar_bytes;

    fn toc_archive(toc_body: &str) -> XarArchive {
        parse(&toc_xar_bytes(toc_body), &XarLimits::default()).expect("xar")
    }

    /// Only a `<toc>`-level `<signature>` is recorded, with its own
    /// offset/size; a nested one is ignored and never fills them in.
    #[test]
    fn only_a_top_level_signature_is_recorded() {
        let nested = toc_archive(
            r#"<file id="1"><name>x</name><signature style="RSA"><offset>1</offset><size>2</size></signature></file>"#,
        );
        assert!(nested.is_complete());
        assert!(nested.signature.is_none());

        let top =
            toc_archive(r#"<signature style="RSA"><offset>0</offset><size>256</size></signature>"#);
        let sig = top.signature.expect("top-level signature");
        assert_eq!((sig.offset, sig.size), (Some(0), Some(256)));

        let both = toc_archive(
            r#"<signature style="RSA"><offset>5</offset><size>6</size></signature><file id="1"><name>x</name><signature style="RSA"><offset>1</offset><size>2</size></signature></file>"#,
        );
        let sig = both.signature.expect("top-level signature");
        assert_eq!((sig.offset, sig.size), (Some(5), Some(6)));
    }

    /// A prefix declared in scope is dropped from element and attribute
    /// names; an undeclared one is not, as libxar does (#181).
    #[test]
    fn toc_names_drop_only_a_declared_prefix() {
        let a = toc_archive(
            r#"<n:file xmlns:n="urn:x" id="1"><n:name>Scripts</n:name><n:type>file</n:type><n:data><n:offset>7</n:offset><n:length>3</n:length><n:encoding n:style="application/x-gzip"/></n:data></n:file><signature style="RSA"><offset>1</offset><size>2</size><n:offset>9</n:offset></signature>"#,
        );
        assert!(a.is_complete());
        let f = a.files.first().expect("file");
        assert!(f.is_metadata_entry());
        assert_eq!((f.path.as_str(), &f.kind), ("Scripts", &XarKind::File));
        assert_eq!((f.offset, f.length), (Some(7), Some(3)));
        assert_eq!(f.encoding.as_deref(), Some("application/x-gzip"));
        let sig = a.signature.expect("signature");
        assert_eq!((sig.offset, sig.size), (Some(1), Some(2)));

        // Undeclared, declared on a sibling, the built-in `xml` prefix, and
        // an empty declaration (declares nothing, unbinds nothing).
        let b = toc_archive(
            r#"<file id="1"><name>Scripts</name><x:name>readme</x:name><data><x:offset>9</x:offset><offset>7</offset></data></file><a xmlns:n="urn:x"/><file id="2"><n:name>Scripts</n:name></file><file id="3"><xml:name>Scripts</xml:name></file><file id="4" xmlns:n="urn:x"><name>Scripts</name><x:name xmlns:x="">readme</x:name><n:name xmlns:n="">kept</n:name></file>"#,
        );
        let got: Vec<_> = b
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.offset))
            .collect();
        assert_eq!(
            got,
            [
                ("Scripts", Some(7)),
                ("<unnamed>", None),
                ("Scripts", None),
                ("kept", None)
            ]
        );
    }

    /// A value is its last non-blank text node: CDATA and whitespace-only
    /// text are ignored, as libxar does (#182).
    #[test]
    fn toc_values_ignore_cdata_and_blank_text() {
        let a = toc_archive(
            r#"<file id="1"><name>Scripts<![CDATA[x]]><x/>&#32;
</name><data><offset>7<![CDATA[9]]><x/> </offset></data></file><file id="2"><name><![CDATA[Scripts]]></name></file><file id="3"><name>Scr<!--c-->ipts</name></file>"#,
        );
        assert!(a.is_complete());
        let got: Vec<_> = a
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.offset))
            .collect();
        assert_eq!(
            got,
            [("Scripts", Some(7)), ("<unnamed>", None), ("ipts", None)]
        );
    }

    /// A base64 `<name>` is decoded and cut at a NUL, as libxar does; one
    /// that isn't canonical base64 is unnamed and the TOC incomplete (#180).
    #[test]
    fn toc_base64_names_decode_as_libxar_does() {
        let a = toc_archive(
            r#"<file id="1"><name enctype="base64">
	U2NyaXB0cw==
</name></file><file id="2" xmlns:n="urn:x"><name n:enctype="base64">U2NyaXB0cwB4eHg=</name></file><file id="3"><name enctype="BASE64">U2NyaXB0cw==</name></file><file id="4"><name x:enctype="base64">U2NyaXB0cw==</name></file><file id="5"><name xmlns:enctype="base64">U2NyaXB0cw==</name></file>"#,
        );
        assert!(a.is_complete());
        let paths: Vec<_> = a.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "Scripts",
                "Scripts",
                "U2NyaXB0cw==",
                "U2NyaXB0cw==",
                "Scripts"
            ]
        );
        assert!(a.files.first().is_some_and(XarFile::is_metadata_entry));

        for bad in [
            "U2Ny cmlwdHM=",
            "U2Ny*cmlwdHM=",
            "U2NyaXB0cw",
            "U2NyaXB0cw=",
        ] {
            let a = toc_archive(&format!(
                r#"<file id="1"><name enctype="base64">{bad}</name></file>"#
            ));
            assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{bad}");
            assert_eq!(a.files.first().map(|f| f.path.as_str()), Some("<unnamed>"));
        }
    }

    /// Recording is by depth (`<xar><toc>`), not by parent name, and a later
    /// `<signature>` never overwrites the first one's fields.
    #[test]
    fn only_the_root_tocs_first_signature_is_recorded() {
        let nested_toc = toc_archive(
            r#"<file id="1"><toc><signature style="RSA"><offset>0</offset><size>8</size></signature></toc></file>"#,
        );
        assert!(nested_toc.signature.is_none());

        let bare_then_valid = toc_archive(
            r#"<signature style="RSA"/><signature style="RSA"><offset>0</offset><size>8</size></signature>"#,
        );
        let sig = bare_then_valid.signature.as_ref().expect("first signature");
        assert_eq!((sig.offset, sig.size), (None, None));
        assert!(!bare_then_valid.has_plausible_signature(u64::MAX));
    }

    #[test]
    fn plausible_signature_needs_offset_size_and_range() {
        let a =
            toc_archive(r#"<signature style="RSA"><offset>0</offset><size>10</size></signature>"#);
        let end = a.heap_start + 10;
        assert!(a.has_plausible_signature(end));
        assert!(!a.has_plausible_signature(end - 1));
        for body in [
            r#"<signature style="RSA"/>"#,
            r#"<signature style="RSA"><offset>0</offset></signature>"#,
            r#"<signature style="RSA"><offset>0</offset><size>0</size></signature>"#,
            r#"<signature style="RSA"><offset>18446744073709551615</offset><size>2</size></signature>"#,
        ] {
            assert!(
                !toc_archive(body).has_plausible_signature(u64::MAX),
                "{body}"
            );
        }
    }

    /// `data` with only its first `held` bytes in memory: reads past them
    /// are counted in `read`, and fail once they reach `fail_from`.
    struct Disk<'a> {
        data: &'a [u8],
        held: u64,
        fail_from: u64,
        read: std::cell::Cell<u64>,
    }

    impl<'a> Disk<'a> {
        fn new(data: &'a [u8], held: u64, fail_from: u64) -> Self {
            Disk {
                data,
                held,
                fail_from,
                read: std::cell::Cell::new(0),
            }
        }
    }

    impl ByteSource for Disk<'_> {
        fn source_len(&self) -> u64 {
            self.data.len() as u64
        }

        fn held_len(&self) -> u64 {
            self.held
        }

        fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            let end = off.checked_add(len as u64)?;
            if end > self.held {
                self.read.set(self.read.get() + end - off.max(self.held));
                if end > self.fail_from {
                    return None;
                }
            }
            self.data.read_range(off, len)
        }
    }

    /// The probe's disk bytes are charged once, not again as input (#151).
    #[test]
    fn a_disk_entry_is_charged_its_probe_and_the_rest_of_its_input_once() {
        let blob = vec![b'a'; 100];
        let bytes = single_entry(&blob);
        let a = parse(&bytes, &XarLimits::default()).expect("xar");
        let f = &a.files[0];
        let src = Disk::new(&bytes, a.heap_start, u64::MAX);
        let mut budget = ReadBudget::new(&XarLimits::default());
        let total = budget.remaining();
        assert_eq!(budget.entry_allowance(&src, &a, f, false), Ok(200));
        assert_eq!(total - budget.remaining(), PROBE_LEN);
        budget.start_entry(1);
        assert_eq!(budget.read_entry_partial(&src, &a, f), Ok((blob, None)));
        // 100 input (16 of it as the probe) and 100 output.
        assert_eq!(total - budget.remaining(), 200);
        assert_eq!(src.read.get(), 100);
    }

    /// A failed probe refuses only probes at least as long; a shorter entry
    /// at the same start still reads, in either order (#151).
    #[test]
    fn a_failed_probe_does_not_fail_a_shorter_entry_at_the_same_start() {
        let bytes = entries_over(&[b'a'; 16], &[(0, 5), (0, 16)]);
        let a = parse(&bytes, &XarLimits::default()).expect("xar");
        let (short, long) = (&a.files[0], &a.files[1]);
        for long_first in [true, false] {
            let src = Disk::new(&bytes, a.heap_start, a.heap_start + 5);
            let mut budget = ReadBudget::new(&XarLimits::default());
            let mut order = [short, long];
            if long_first {
                order.reverse();
            }
            for f in order {
                let want = if f.length == Some(5) {
                    Ok(10)
                } else {
                    Err(XarEntryError::OutOfRange)
                };
                assert_eq!(budget.entry_allowance(&src, &a, f, false), want);
            }
            let read = src.read.get();
            assert_eq!(budget.entry_allowance(&src, &a, short, false), Ok(10));
            assert_eq!(
                budget.entry_allowance(&src, &a, long, false),
                Err(XarEntryError::OutOfRange)
            );
            assert_eq!(src.read.get(), read, "nothing retried");
        }
    }

    #[test]
    fn an_empty_entry_needs_no_probe() {
        let bytes = entries_over(b"", &[(0, 0)]);
        let a = parse(&bytes, &XarLimits::default()).expect("xar");
        let src = Disk::new(&bytes, a.heap_start, a.heap_start);
        let mut budget = ReadBudget::new(&XarLimits::default());
        assert_eq!(budget.entry_allowance(&src, &a, &a.files[0], false), Ok(0));
        assert_eq!(src.read.get(), 0);
        assert!(budget.probes.is_empty());
    }

    /// Reads every entry of `a` from `src` in order, one share each, and
    /// returns what each read charged.
    fn read_all(src: &Disk<'_>, a: &XarArchive, budget: &mut ReadBudget) -> Vec<usize> {
        for f in &a.files {
            let _ = budget.entry_allowance(src, a, f, false);
        }
        let n = a.files.len();
        let mut charged = Vec::new();
        for (i, f) in a.files.iter().enumerate() {
            budget.start_entry(n - i);
            let before = budget.remaining();
            let _ = budget.read_entry_partial(src, a, f);
            charged.push(before - budget.remaining());
        }
        charged
    }

    /// Two reads of one range: one probe, whose credit only the first takes.
    #[test]
    fn a_range_read_twice_is_probed_once_and_credited_once() {
        let bytes = entries_over(&[b'a'; 100], &[(0, 100), (0, 100)]);
        let a = parse(&bytes, &XarLimits::default()).expect("xar");
        let src = Disk::new(&bytes, a.heap_start, u64::MAX);
        let mut budget = ReadBudget::new(&XarLimits::default());
        let total = budget.remaining();
        // Input (less the probe's 16) and output, then input and output.
        assert_eq!(read_all(&src, &a, &mut budget), vec![84 + 100, 100 + 100]);
        assert_eq!(total - budget.remaining(), PROBE_LEN + 384);
        // The probe once, then each read's bytes past it.
        assert_eq!(src.read.get(), 16 + 84 + 84);
    }

    /// A short and a long entry at one start share a probe charged in two
    /// steps (5, then 11); its 16-byte credit is claimed once in all.
    #[test]
    fn a_short_and_a_long_entry_at_one_start_claim_the_probe_credit_once() {
        let bytes = entries_over(&[b'a'; 100], &[(0, 5), (0, 100)]);
        let a = parse(&bytes, &XarLimits::default()).expect("xar");
        let src = Disk::new(&bytes, a.heap_start, u64::MAX);
        let mut budget = ReadBudget::new(&XarLimits::default());
        let total = budget.remaining();
        assert_eq!(read_all(&src, &a, &mut budget), vec![5, 89 + 100]);
        assert_eq!(total - budget.remaining(), 16 + 5 + 189);
        assert_eq!(src.read.get(), 100);
    }

    /// A read that fails after its probe still pays for its input, and the
    /// credit it took is not claimed again by the next entry there.
    #[test]
    fn a_failed_read_spends_the_probe_credit_once() {
        let bytes = entries_over(&[b'a'; 100], &[(0, 100), (0, 50)]);
        let a = parse(&bytes, &XarLimits::default()).expect("xar");
        let src = Disk::new(&bytes, a.heap_start, a.heap_start + 60);
        let mut budget = ReadBudget::new(&XarLimits::default());
        let total = budget.remaining();
        assert_eq!(read_all(&src, &a, &mut budget), vec![84, 50 + 50]);
        assert_eq!(total - budget.remaining(), 16 + 84 + 100);
        assert_eq!(src.read.get(), 16 + 84 + 34);
    }

    /// A stream cut at `MAX_RANGE_READ` is a gap, but neither a cut by its
    /// share nor input over the share, though it read more than half of it.
    #[test]
    fn a_read_capped_at_the_range_limit_is_not_a_share_cut() {
        let body = vec![0u8; MAX_RANGE_READ + (1 << 20)];
        let mut zlib = vec![0x78, 0x01];
        let chunks: Vec<&[u8]> = body.chunks(usize::from(u16::MAX)).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let n = u16::try_from(chunk.len()).expect("chunked");
            zlib.push(u8::from(i + 1 == chunks.len()));
            zlib.extend_from_slice(&n.to_le_bytes());
            zlib.extend_from_slice(&(!n).to_le_bytes());
            zlib.extend_from_slice(chunk);
        }
        zlib.extend_from_slice(&inflate::adler32(&body).to_be_bytes());
        // Share 20 MiB, over the 16 MiB cap; half a lone share is 10 MiB.
        let limits = XarLimits {
            max_entry_bytes: 64 << 20,
            max_read_back_bytes: 40 << 20,
            ..XarLimits::default()
        };
        let bytes = single_entry(&zlib);
        let a = parse(&bytes, &limits).expect("xar");
        let src = Disk::new(&bytes, a.heap_start, u64::MAX);
        let mut budget = ReadBudget::new(&limits);
        let (out, gap) = budget
            .read_entry_partial(&src, &a, &a.files[0])
            .expect("a prefix");
        assert!(!out.is_empty() && gap == Some(BUDGET_ERR));
        assert!(!budget.last_cut_by_share());
        assert!(!budget.last_input_over_share());
        assert_eq!(src.read.get(), MAX_RANGE_READ as u64);
    }

    /// Paths that would total more than twice `max_toc_bytes` halt the walk
    /// as `PathLimit`, keeping the entries resolved before it (§6.2).
    #[test]
    fn path_bytes_are_bounded() {
        let name = "a".repeat(4096);
        let leaves = "<file><name>x</name></file>".repeat(1500);
        let toc = format!(
            "<file><name>{name}</name><file><name>{name}</name><file><name>{name}</name>{leaves}</file></file></file>"
        );
        let limits = XarLimits {
            max_toc_bytes: 64 * 1024,
            ..XarLimits::default()
        };
        let a = parse(&toc_xar_bytes(&toc), &limits).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::PathLimit));
        let paths: usize = a.files.iter().map(|f| f.path.len()).sum();
        assert!(paths <= 2 * limits.max_toc_bytes, "{paths}");
        assert!(a.files.len() > 3, "{}", a.files.len());
        assert_eq!(a.files[3].path, format!("{name}/{name}/{name}/x"));
        // The same tree with short names is read in full.
        let short = toc.replace(&name, "d");
        assert!(parse(&toc_xar_bytes(&short), &limits)
            .expect("xar")
            .is_complete());
    }

    /// A halt keeps every entry read before it, one still open included;
    /// the halt alone makes the archive incomplete (#362).
    #[test]
    fn halt_keeps_entries() {
        let deep = "<file><name>d</name>".repeat(4);
        let open = format!("<file><name>done</name></file><file><name>open</name>{deep}");
        let a = parse(&toc_xar_bytes(&open), &XarLimits::default()).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::DepthLimit));
        let paths: Vec<&str> = a.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["done", "open", "open/d", "open/d/d", "open/d/d/d"]);

        // A TOC cut off mid-entry keeps what came before the cut.
        let cut = "<file><name>done</name></file><file><name>open</name></toc></xar>";
        let a = parse(&toc_xar_bytes(cut), &XarLimits::default()).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::TocMalformed));
        let paths: Vec<&str> = a.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["done", "open"]);
    }

    fn declaring(n: usize) -> String {
        (0..n).map(|i| format!(r#" xmlns:p{i}="u""#)).collect()
    }

    /// More than [`MAX_NS_DECLARATIONS`] in scope halt the walk as
    /// `TocMalformed`; declarations that went out of scope free their room
    /// (§6.2).
    #[test]
    fn namespace_scope_is_bounded() {
        let fits = toc_archive(&format!(
            "<a{}><file><name>x</name></file></a>",
            declaring(MAX_NS_DECLARATIONS)
        ));
        assert!(fits.is_complete(), "{:?}", fits.halted);
        let over = toc_archive(&format!("<a{}/>", declaring(MAX_NS_DECLARATIONS + 1)));
        assert_eq!(over.halted, Some(XarHalt::TocMalformed));
        // Declarations that go out of scope free their room.
        let siblings = format!("<a{}/>", declaring(MAX_NS_DECLARATIONS)).repeat(4);
        assert!(toc_archive(&siblings).is_complete());
    }

    /// A prefix whose last declaration closed is forgotten, not kept at 0.
    #[test]
    fn closed_prefixes_are_dropped() {
        let mut ns = Prefixes::default();
        assert!(ns.declare(br#" xmlns:a="u" xmlns:b="u""#, 1));
        assert!(ns.declare(br#" xmlns:a="v""#, 2));
        ns.close(1);
        assert_eq!(ns.count.get("a"), Some(&1));
        ns.close(0);
        assert!(ns.count.is_empty() && ns.stack.is_empty());
        assert_eq!(ns.local("a:file"), "a:file");
    }

    /// A `<data>` after `<!-->` or `<!--->` is inside a comment and does not
    /// relocate the entry (§6.2).
    #[test]
    fn short_comment_hides_data() {
        for opener in ["<!-->", "<!--->"] {
            let a = toc_archive(&format!(
                r#"<file id="1"><name>Scripts</name><type>file</type><data><offset>200</offset><length>300</length></data>{opener}<data><offset>1</offset><length>2</length></data>--></file>"#
            ));
            assert!(a.is_complete(), "{opener}: {:?}", a.halted);
            assert_eq!(a.files[0].offset, Some(200), "{opener}");
        }
    }
}

#[cfg(test)]
#[path = "xar/oracle_tests.rs"]
mod oracle_tests;
