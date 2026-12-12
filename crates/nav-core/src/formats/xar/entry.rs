//! Reading heap entries: the read budget and nested decoding.

use crate::engine::budget::ShareBudget;
use crate::engine::context::MAX_RANGE_READ;
use crate::engine::source::ByteSource;
use crate::formats::decode::DecodeError;
use crate::formats::inflate;
use std::borrow::Cow;
use std::collections::HashMap;

use super::{XarArchive, XarEntryError, XarFile, XarLimits};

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
pub(super) struct CachedProbe {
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
fn may_nest(raw: &[u8]) -> bool {
    !is_xz(raw)
        && !crate::formats::bzip2::has_bzip2_magic(raw)
        && !inflate::has_gzip_magic(raw)
        && inflate::has_zlib_header(raw)
}

/// The allowance a read of `file` needs to take all its input: [`entry_cost`]
/// times 3 for a [`ReadBudget::read_entry_nested`] read of a zlib entry
/// (`nested`), else times 2. Errors as `entry_cost`; `data` as for
/// [`read_entry`](super::read_entry) ([`ReadBudget::entry_allowance`] probes past a prefix).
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
    pub(super) probes: HashMap<u64, CachedProbe>,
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
    ///
    /// [`read_entry_partial`]: super::read_entry_partial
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
        let (input_len, cost, cut, capped) = match crate::formats::bzip2::block_size(header) {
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
