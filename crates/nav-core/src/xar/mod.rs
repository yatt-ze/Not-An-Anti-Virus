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
mod tests;

#[cfg(test)]
mod oracle_tests;
