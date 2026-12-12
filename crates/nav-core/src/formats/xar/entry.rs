//! Reading heap entries: the read budget and nested decoding.

use crate::engine::source::ByteSource;
use crate::formats::decode::DecodeError;
use crate::formats::inflate;
use std::borrow::Cow;

use super::{XarArchive, XarEntryError, XarFile, XarLimits};

/// Where `file`'s bytes lie in `src`: absolute start and length. `OutOfRange`
/// if the range overflows or runs past the source's end (held bytes count).
pub(super) fn entry_span(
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
pub(super) fn held_entry<'s>(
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
pub(super) const PROBE_LEN: usize = 16;

/// Up to [`PROBE_LEN`] leading bytes of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Probe {
    bytes: [u8; PROBE_LEN],
    pub(super) len: usize,
}

impl Probe {
    pub(super) fn new(bytes: &[u8]) -> Self {
        let len = bytes.len().min(PROBE_LEN);
        let mut probe = Probe {
            bytes: [0; PROBE_LEN],
            len,
        };
        probe.bytes[..len].copy_from_slice(&bytes[..len]);
        probe
    }

    pub(super) fn get(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// A probe read from disk at one entry start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CachedProbe {
    pub(super) probe: Probe,
    /// Shortest probe length whose read failed; no longer one is retried.
    pub(super) failed_at: Option<usize>,
    /// Probe disk bytes charged but not yet netted from an input charge.
    pub(super) credit: usize,
}

/// An entry's span and its probed leading bytes.
#[derive(Debug, Clone, Copy)]
pub(super) struct Head {
    pub(super) start: u64,
    pub(super) len: usize,
    pub(super) probe: Probe,
}

impl Head {
    /// The entry's first `min(len, PROBE_LEN)` bytes.
    pub(super) fn header(&self) -> &[u8] {
        let probe = self.probe.get();
        probe.get(..self.len).unwrap_or(probe)
    }
}

/// Reads `len` bytes at `start`, borrowed when `src` holds them all.
/// Otherwise reads from disk only what lies past both `src.held_len()` and
/// `known` (bytes already read at `start`), so no byte is fetched twice;
/// [`disk_bytes`] is that count.
pub(super) fn fetch<'s>(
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
pub(super) fn disk_bytes(
    src: &(impl ByteSource + ?Sized),
    start: u64,
    len: usize,
    known: usize,
) -> usize {
    let end = start.saturating_add(len as u64);
    let from = src
        .held_len()
        .max(start.saturating_add(known.min(len) as u64));
    usize::try_from(end.saturating_sub(from)).unwrap_or(usize::MAX)
}

/// An xz stream: a format with no decoder here.
pub(super) fn is_xz(raw: &[u8]) -> bool {
    raw.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00])
}

/// What [`ReadBudget::read_entry_partial`](super::ReadBudget::read_entry_partial) charges for `file`'s input: its heap
/// length, or for a bzip2 stream at least one block of its declared size.
/// `Err` for an entry that cannot be located, or is xz (reading it costs
/// nothing). `data` as for [`read_entry`](super::read_entry).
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
    Ok(match crate::formats::bzip2::block_size(header) {
        Some(block) => len.max(block),
        None => len,
    })
}

/// Whether [`decode_entry`] reads `raw` as zlib, the one encoding split for a
/// nested layer. Stored bytes cannot be gzip (stored gzip is decoded as gzip);
/// gzip-in-gzip is out of scope; bzip2's input charge is a block of decode
/// work, so a third for it would only leave entries unread.
pub(super) fn may_nest(raw: &[u8]) -> bool {
    !is_xz(raw)
        && !crate::formats::bzip2::has_bzip2_magic(raw)
        && !inflate::has_gzip_magic(raw)
        && inflate::has_zlib_header(raw)
}

/// The allowance a read of `file` needs to take all its input: [`entry_cost`]
/// times 3 for a [`ReadBudget::read_entry_nested`](super::ReadBudget::read_entry_nested) read of a zlib entry
/// (`nested`), else times 2. Errors as `entry_cost`; `data` as for
/// [`read_entry`](super::read_entry) ([`ReadBudget::entry_allowance`](super::ReadBudget::entry_allowance) probes past a prefix).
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
pub(super) fn allowance(header: &[u8], len: usize, nested: bool) -> Result<usize, XarEntryError> {
    let cost = raw_cost(header, len)?;
    let parts = if nested && may_nest(header) { 3 } else { 2 };
    Ok(cost.saturating_mul(parts))
}

/// Decodes one entry's raw heap bytes under `limits`; results as
/// [`read_entry_partial`](super::read_entry_partial).
pub(super) fn decode_entry(
    raw: &[u8],
    limits: &XarLimits,
) -> Result<(Vec<u8>, Option<XarEntryError>), XarEntryError> {
    let mut bytes = Vec::new();
    let caps = Caps::all(limits.max_entry_bytes, usize::MAX);
    let decoded = decode_entry_to(raw, caps, &mut |b| bytes.extend_from_slice(b));
    decoded.result.map(|gap| (bytes, gap))
}

/// Where [`ReadBudget::read_entry_nested`](super::ReadBudget::read_entry_nested) sends what it decodes.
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

/// A [`ReadBudget::read_entry_partial_nested`](super::ReadBudget::read_entry_partial_nested) result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestedRead<'d> {
    /// Why the outer output is not the whole entry or first member, if it is not.
    pub gap: Option<XarEntryError>,
    /// The outer output when it is a gzip, held for [`ReadBudget::decode_nested`](super::ReadBudget::decode_nested);
    /// otherwise `None`, and the output went to [`NestedSink::first`].
    pub held: Option<Vec<u8>>,
    /// Bytes the outer read decoded, held or sent.
    pub written: usize,
    /// The input read: borrowed from an in-memory source, owned once read
    /// from disk. [`NestedRead::rest`] is its tail from `rest_at`.
    pub(super) input: Cow<'d, [u8]>,
    pub(super) rest_at: usize,
}

impl NestedRead<'_> {
    /// The input past a gzip entry's first member (empty if none, or if that
    /// member did not decode in full), already charged as input.
    pub fn rest(&self) -> &[u8] {
        self.input.get(self.rest_at..).unwrap_or_default()
    }
}

/// A [`ReadBudget::read_entry_nested`](super::ReadBudget::read_entry_nested) result; the bytes went to the sink.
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
pub(super) struct Caps {
    /// A gzip or zlib stream's output.
    pub(super) stream: usize,
    /// A gzip or zlib stream's output plus block work (input not counted).
    pub(super) max_paid: usize,
    pub(super) bzip2: usize,
    pub(super) stored: usize,
}

impl Caps {
    /// Every encoding's output capped at `cap`.
    pub(super) fn all(cap: usize, max_paid: usize) -> Self {
        Caps {
            stream: cap,
            max_paid,
            bzip2: cap,
            stored: cap,
        }
    }
}

/// A [`decode_entry_to`] result.
pub(super) struct Decoded {
    /// The gap, or `Err` when the decode failed having written nothing.
    pub(super) result: Result<Option<XarEntryError>, XarEntryError>,
    /// Bytes written to the sink.
    pub(super) written: usize,
    /// The output cap that applied to this entry's encoding.
    pub(super) cap: usize,
    /// Just past the first member of a gzip entry that decoded in full, else
    /// the input's length.
    pub(super) end: usize,
    /// Inflate's block work; 0 for other encodings.
    pub(super) blocks: usize,
    /// `max_paid` alone stopped the decode ([`inflate::Paid::capped`]).
    pub(super) capped: bool,
    /// Read as a gzip or zlib stream (not stored bytes or bzip2).
    pub(super) stream: bool,
    /// Copied as stored bytes, not decompressed.
    pub(super) stored: bool,
    /// Input a stream read before it ended or stopped; 0 for other encodings.
    pub(super) consumed: usize,
}

impl Decoded {
    /// The decode error the result stopped on, if any.
    pub(super) fn stop_error(&self) -> Option<DecodeError> {
        match self.result {
            Ok(Some(XarEntryError::Undecodable(e))) | Err(XarEntryError::Undecodable(e)) => Some(e),
            _ => None,
        }
    }
}

/// Decodes one entry's raw heap bytes under `caps`, sending the output to
/// `out`. On failure `out` has had everything written before it.
pub(super) fn decode_entry_to(raw: &[u8], caps: Caps, out: &mut inflate::Sink) -> Decoded {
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
    } else if crate::formats::bzip2::has_bzip2_magic(raw) {
        let (bytes, result) = crate::formats::bzip2::bzip2_decompress_partial(raw, caps.bzip2);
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
pub(super) fn stopped_by_share(err: Option<DecodeError>, below_max: bool, capped: bool) -> bool {
    err == Some(DecodeError::BudgetExceeded) && (below_max || capped)
}

/// How many times `max_entry_bytes` a nested read holds of a gzip its outer
/// layer decodes to (§5.2, #123).
pub(super) const HELD_ENTRY_MULTIPLE: usize = 4;

/// Routes a nested read's outer output: held, up to a cap, when it opens with
/// gzip magic (a layer for [`ReadBudget::decode_nested`](super::ReadBudget::decode_nested)), else passed to
/// [`NestedSink::first`].
pub(super) enum Route {
    /// Fewer than two bytes seen.
    Undecided(Vec<u8>),
    Held(Vec<u8>),
    Passing,
}

impl Route {
    /// Routes `bytes`; returns false if some were dropped past `cap`.
    pub(super) fn push(&mut self, bytes: &[u8], cap: usize, sink: &mut dyn NestedSink) -> bool {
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
    pub(super) fn finish(self, sink: &mut dyn NestedSink) -> Option<Vec<u8>> {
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
