use super::entry::{
    allowance, decode_entry_to, disk_bytes, entry_span, fetch, is_xz, may_nest, stopped_by_share,
    CachedProbe, Caps, Head, NestedEntry, NestedRead, NestedSink, Probe, Route,
    HELD_ENTRY_MULTIPLE, PROBE_LEN,
};
use super::{XarArchive, XarEntryError, XarFile, XarLimits};
use crate::engine::budget::ShareBudget;
use crate::engine::context::MAX_RANGE_READ;
use crate::engine::source::ByteSource;
use crate::formats::decode::DecodeError;
use crate::formats::inflate;
use std::borrow::Cow;
use std::collections::HashMap;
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

    /// [`entry_allowance`](super::entry_allowance) for an entry anywhere in `src`: its leading bytes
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
    /// cheapest ([`entry_allowance`](super::entry_allowance)) first, so unused allowance carries to later ones.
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
    /// with nothing sent. Sort such entries by [`entry_allowance`](super::entry_allowance) with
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
