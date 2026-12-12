//! Bounded DEFLATE (RFC 1951) with zlib (RFC 1950) and gzip (RFC 1952)
//! wrappers. Needed to read a `.pkg`: the xar TOC is a zlib stream and the
//! install scripts are a gzip stream in the heap (§5.2, §6.1).
//!
//! Hand-written per §3 (no third-party code on the parse path). Contract:
//! never panics, every offset bounds-checked, and output never exceeds
//! `budget`: a write that would cross it is clamped, then the stream is
//! refused with [`InflateError::BudgetExceeded`]. Decode work (input read,
//! output written, plus a fixed charge per block) is likewise capped
//! at a multiple of `budget`; exceeding it is also `BudgetExceeded`. The
//! strict entry points return no bytes on error; the `_partial` ones return
//! the clamped output; the `_to` ones stream the same output to a sink,
//! holding only a 32 KiB back-reference window.
//! `BudgetExceeded` is a §6.2 policy stop, not evidence of malice — callers
//! must keep it distinct from `Malformed`.

use std::sync::OnceLock;

use crate::formats::decode::DecodeError;

/// Longest Huffman code permitted by RFC 1951 §3.2.7.
const MAX_BITS: usize = 15;

/// Work charged per stored or fixed block, in output-byte terms.
pub(crate) const BLOCK_WORK: usize = 64;

/// Work charged per dynamic block: roughly one table build.
pub(crate) const DYNAMIC_BLOCK_WORK: usize = 1024;

const WORK_PER_BUDGET_BYTE: usize = 4;
const WORK_SLACK: usize = 1 << 20;

/// `budget * 4 + 1 MiB`: the most decode work one stream may cost.
pub(crate) fn work_cap(budget: usize) -> usize {
    budget
        .saturating_mul(WORK_PER_BUDGET_BYTE)
        .saturating_add(WORK_SLACK)
}

/// One stream's decode-work ceilings and its block charges so far.
struct Work {
    /// The output budget.
    budget: usize,
    /// [`work_cap`] of the output budget, on input read plus [`Work::paid`].
    cap: usize,
    /// A ceiling on [`Work::paid`] alone; output stops where it would cross it.
    paid_cap: Option<usize>,
    blocks: usize,
    /// The stream stopped where [`Work::paid_cap`] alone was the binding limit.
    paid_stop: bool,
}

/// A metered decode's work past input read (`output` plus block charges), the
/// bytes it wrote, and whether its `max_paid` ceiling alone stopped it (the
/// output budget and work cap would have let it go on).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Paid {
    pub(crate) work: usize,
    pub(crate) output: usize,
    pub(crate) capped: bool,
}

impl Work {
    fn of_budget(budget: usize) -> Self {
        Work {
            budget,
            cap: work_cap(budget),
            paid_cap: None,
            blocks: 0,
            paid_stop: false,
        }
    }

    fn metered(budget: usize, max_paid: usize) -> Self {
        Work {
            paid_cap: Some(max_paid),
            ..Work::of_budget(budget)
        }
    }

    /// Output written plus the per-block charges: the work past input read.
    fn paid(&self, out: &Output) -> usize {
        out.len().saturating_add(self.blocks)
    }

    /// `BudgetExceeded` if the work is past a ceiling, noting whether
    /// [`Work::paid_cap`] was the only one (output still below the budget).
    fn check(&mut self, r: &BitReader, out: &Output) -> Result<(), InflateError> {
        let paid = self.paid(out);
        let over_cap = r.byte_pos().saturating_add(paid) > self.cap;
        if over_cap || self.paid_cap.is_some_and(|c| paid > c) {
            self.paid_stop = !over_cap && out.len() < self.budget;
            return Err(InflateError::BudgetExceeded);
        }
        Ok(())
    }

    fn paid_report(&self, out: &Output) -> Paid {
        Paid {
            work: self.paid(out),
            output: out.len(),
            capped: self.paid_stop,
        }
    }

    /// Adds a block's charge, unless that takes the work over a ceiling.
    fn charge_block(
        &mut self,
        r: &BitReader,
        out: &Output,
        charge: usize,
    ) -> Result<(), InflateError> {
        self.blocks = self.blocks.saturating_add(charge);
        let result = self.check(r, out);
        if result.is_err() {
            self.blocks -= charge;
        }
        result
    }

    /// The output cap for the next block.
    fn output_limit(&self, budget: usize) -> usize {
        match self.paid_cap {
            Some(c) => budget.min(c.saturating_sub(self.blocks)),
            None => budget,
        }
    }
}

/// Base lengths for length symbols 257..=285 (RFC 1951 §3.2.5).
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
/// Extra bits read after each length symbol.
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// Base distances for distance symbols 0..=29 (RFC 1951 §3.2.5).
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
/// Extra bits read after each distance symbol.
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// The order code-length code lengths arrive in for a dynamic block
/// (RFC 1951 §3.2.7).
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Inflate's name for the shared decode error.
pub type InflateError = DecodeError;

/// Where streamed output goes: called with each run of decoded bytes, in order.
pub type Sink<'s> = dyn FnMut(&[u8]) + 's;

/// Decode a raw DEFLATE stream, producing at most `budget` bytes.
pub fn inflate(data: &[u8], budget: usize) -> Result<Vec<u8>, InflateError> {
    let (out, result) = collect(|sink| inflate_to(data, budget, sink));
    result.map(|()| out)
}

/// [`inflate`], streaming: hands the output to `sink` as it is produced
/// instead of returning it. The same bytes and result; on error `sink` has
/// had everything written before the failure.
pub fn inflate_to(data: &[u8], budget: usize, sink: &mut Sink) -> Result<(), InflateError> {
    let mut out = Output::new(sink, Check::None);
    let result = inflate_into(data, budget, &mut Work::of_budget(budget), &mut out).map(|_| ());
    out.flush_all();
    result
}

/// Raw DEFLATE, metered as [`gzip_decompress_metered_to`]: output capped at
/// `budget`, output plus block work at `max_paid`. Returns the input consumed
/// (to the end of the final block, or where it stopped), the work and the result.
pub(crate) fn inflate_metered_to(
    data: &[u8],
    budget: usize,
    max_paid: usize,
    sink: &mut Sink,
) -> (usize, Paid, Result<(), InflateError>) {
    let mut work = Work::metered(budget, max_paid);
    let mut out = Output::new(sink, Check::None);
    let mut r = BitReader::new(data);
    let result = inflate_blocks(&mut r, budget, &mut work, &mut out);
    let used = r.bytes_consumed();
    out.flush_all();
    (used, work.paid_report(&out), result)
}

/// Runs a streaming decode into a `Vec`.
fn collect<T>(decode: impl FnOnce(&mut Sink) -> T) -> (Vec<u8>, T) {
    let mut out = Vec::new();
    let result = decode(&mut |b: &[u8]| out.extend_from_slice(b));
    (out, result)
}

/// Decode an RFC 1950 zlib stream (2-byte header, DEFLATE body, 4-byte BE
/// Adler-32), producing at most `budget` bytes. Entry point for the xar TOC.
pub fn zlib_decompress(data: &[u8], budget: usize) -> Result<Vec<u8>, InflateError> {
    let (out, result) = zlib_decompress_partial(data, budget);
    result.map(|()| out)
}

/// Like [`zlib_decompress`], but on error also returns every byte decoded
/// before the failure (at most `budget`), unverified by the trailer. A header
/// failure, including `BadHeader`, yields an empty `Vec`.
pub fn zlib_decompress_partial(data: &[u8], budget: usize) -> (Vec<u8>, Result<(), InflateError>) {
    collect(|sink| zlib_decompress_to(data, budget, sink))
}

/// [`zlib_decompress_partial`], streaming its output to `sink` (see [`inflate_to`]).
pub fn zlib_decompress_to(data: &[u8], budget: usize, sink: &mut Sink) -> Result<(), InflateError> {
    zlib_stream(data, budget, Work::of_budget(budget), sink).2
}

/// [`zlib_decompress_metered_to`] into a `Vec`.
#[cfg(test)]
pub(crate) fn zlib_decompress_metered(
    data: &[u8],
    budget: usize,
    max_paid: usize,
) -> (Vec<u8>, Paid, Result<(), InflateError>) {
    let (out, (_, paid, result)) =
        collect(|sink| zlib_decompress_metered_to(data, budget, max_paid, sink));
    (out, paid, result)
}

/// [`zlib_decompress_to`], metered as [`gzip_decompress_metered_to`]; also
/// returns the input consumed, as it does.
pub(crate) fn zlib_decompress_metered_to(
    data: &[u8],
    budget: usize,
    max_paid: usize,
    sink: &mut Sink,
) -> (usize, Paid, Result<(), InflateError>) {
    zlib_stream(data, budget, Work::metered(budget, max_paid), sink)
}

/// A zlib decode under `work` into `sink`: input consumed, work charged, result.
fn zlib_stream(
    data: &[u8],
    budget: usize,
    mut work: Work,
    sink: &mut Sink,
) -> (usize, Paid, Result<(), InflateError>) {
    let mut out = Output::new(sink, Check::adler32());
    let mut used = 0;
    let result = zlib_into(data, budget, &mut work, &mut out, &mut used);
    out.flush_all();
    (used, work.paid_report(&out), result)
}

/// Decode a zlib stream into `out`, setting `consumed` to the input read up
/// to the end of the DEFLATE data or where it stopped. On error `out` holds
/// whatever was written.
fn zlib_into(
    data: &[u8],
    budget: usize,
    work: &mut Work,
    out: &mut Output,
    consumed: &mut usize,
) -> Result<(), InflateError> {
    if data.len() < 2 {
        return Err(InflateError::Truncated);
    }
    if !has_zlib_header(data) {
        return Err(InflateError::BadHeader);
    }

    let body = data.get(2..).ok_or(InflateError::Truncated)?;
    let mut r = BitReader::new(body);
    let result = inflate_blocks(&mut r, budget, work, out);
    let used = r.bytes_consumed();
    *consumed = used.saturating_add(2);
    result?;

    let end = used.checked_add(4).ok_or(InflateError::Malformed)?;
    let trailer: [u8; 4] = body
        .get(used..end)
        .ok_or(InflateError::Truncated)?
        .try_into()
        .map_err(|_| InflateError::Truncated)?;
    if out.checksum() != u32::from_be_bytes(trailer) {
        return Err(InflateError::ChecksumMismatch);
    }
    Ok(())
}

/// A valid two-byte zlib header: CM 8 (deflate), a window of at most 32 KiB,
/// a correct check value, and no preset dictionary.
pub(crate) fn has_zlib_header(data: &[u8]) -> bool {
    let (Some(&cmf), Some(&flg)) = (data.first(), data.get(1)) else {
        return false;
    };
    cmf & 0x0f == 8
        && (cmf >> 4) <= 7
        && (u16::from(cmf) * 256 + u16::from(flg)) % 31 == 0
        && (flg >> 5) & 1 == 0
}

/// The gzip magic `1f 8b`: a gzip stream header.
pub(crate) fn has_gzip_magic(data: &[u8]) -> bool {
    data.starts_with(&[0x1f, 0x8b])
}

/// Decode an RFC 1952 gzip stream (10-byte header, optional
/// FEXTRA/FNAME/FCOMMENT/FHCRC fields, DEFLATE body, LE CRC-32 + ISIZE
/// trailer), producing at most `budget` bytes.
///
/// The xar `encoding` attribute is unreliable — entries labelled
/// `application/x-gzip` are actually zlib, the `Scripts` entry labelled
/// `application/octet-stream` is actually gzip — so callers dispatch between
/// this and [`zlib_decompress`] on the leading bytes, not the label.
pub fn gzip_decompress(data: &[u8], budget: usize) -> Result<Vec<u8>, InflateError> {
    let (out, result) = gzip_decompress_partial(data, budget);
    result.map(|()| out)
}

/// Like [`gzip_decompress`], but on error also returns every byte decoded
/// before the failure (at most `budget`), unverified by the trailer. A header
/// failure, including `BadHeader`, yields an empty `Vec`.
pub fn gzip_decompress_partial(data: &[u8], budget: usize) -> (Vec<u8>, Result<(), InflateError>) {
    let (out, _, result) = gzip_decompress_consumed(data, budget);
    (out, result)
}

/// Like [`gzip_decompress_partial`], also returning how many bytes of `data`
/// the decoder consumed before it stopped: 0 on a header failure, and never
/// more than `data.len()`. Input past that point was never decoded.
pub fn gzip_decompress_consumed(
    data: &[u8],
    budget: usize,
) -> (Vec<u8>, usize, Result<(), InflateError>) {
    let (out, (used, result)) = collect(|sink| gzip_decompress_to(data, budget, sink));
    (out, used, result)
}

/// [`gzip_decompress_consumed`], streaming its output to `sink` (see
/// [`inflate_to`]); returns the input consumed and the result.
pub fn gzip_decompress_to(
    data: &[u8],
    budget: usize,
    sink: &mut Sink,
) -> (usize, Result<(), InflateError>) {
    let (used, _, result) = gzip_stream(data, budget, Work::of_budget(budget), sink);
    (used, result)
}

/// [`gzip_decompress_metered_to`] into a `Vec`.
#[cfg(test)]
pub(crate) fn gzip_decompress_metered(
    data: &[u8],
    budget: usize,
    max_paid: usize,
) -> (Vec<u8>, usize, Paid, Result<(), InflateError>) {
    let (out, (used, paid, result)) =
        collect(|sink| gzip_decompress_metered_to(data, budget, max_paid, sink));
    (out, used, paid, result)
}

/// Like [`gzip_decompress_to`], also capping the work past input read
/// (output written plus the per-block charges) at `max_paid`, for a caller
/// that has already paid for the input. Also returns that work, which never
/// exceeds `max_paid`, as a [`Paid`].
pub(crate) fn gzip_decompress_metered_to(
    data: &[u8],
    budget: usize,
    max_paid: usize,
    sink: &mut Sink,
) -> (usize, Paid, Result<(), InflateError>) {
    gzip_stream(data, budget, Work::metered(budget, max_paid), sink)
}

/// A gzip decode under `work` into `sink`: input consumed, work charged, result.
fn gzip_stream(
    data: &[u8],
    budget: usize,
    mut work: Work,
    sink: &mut Sink,
) -> (usize, Paid, Result<(), InflateError>) {
    let mut out = Output::new(sink, Check::crc32());
    let mut used = 0;
    let result = gzip_into(data, budget, &mut work, &mut out, &mut used);
    out.flush_all();
    (used, work.paid_report(&out), result)
}

/// Length of the RFC 1952 header that opens `data`. `BadHeader` if it is not
/// one [`gzip_decompress`] accepts, `Truncated` if `data` ends inside it.
fn gzip_header_len(data: &[u8]) -> Result<usize, InflateError> {
    const FHCRC: u8 = 1 << 1;
    const FEXTRA: u8 = 1 << 2;
    const FNAME: u8 = 1 << 3;
    const FCOMMENT: u8 = 1 << 4;
    /// Bits 5-7 are reserved and must be zero (RFC 1952 §2.3.1.2).
    const RESERVED: u8 = 0b1110_0000;

    if *data.first().ok_or(InflateError::Truncated)? != 0x1f
        || *data.get(1).ok_or(InflateError::Truncated)? != 0x8b
    {
        return Err(InflateError::BadHeader);
    }
    if *data.get(2).ok_or(InflateError::Truncated)? != 8 {
        return Err(InflateError::BadHeader); // CM must be deflate
    }
    let flg = *data.get(3).ok_or(InflateError::Truncated)?;
    if flg & RESERVED != 0 {
        return Err(InflateError::BadHeader);
    }
    // Bytes 4..10 are MTIME/XFL/OS, none of which affect decoding.
    let mut off = 10usize;

    if flg & FEXTRA != 0 {
        let lo = *data.get(off).ok_or(InflateError::Truncated)? as usize;
        let hi = *data.get(off + 1).ok_or(InflateError::Truncated)? as usize;
        let xlen = lo | (hi << 8);
        off = off
            .checked_add(2)
            .and_then(|o| o.checked_add(xlen))
            .ok_or(InflateError::Malformed)?;
    }
    // FNAME/FCOMMENT are NUL-terminated; a missing terminator is `Truncated`.
    for flag in [FNAME, FCOMMENT] {
        if flg & flag != 0 {
            let rest = data.get(off..).ok_or(InflateError::Truncated)?;
            let nul = rest
                .iter()
                .position(|&b| b == 0)
                .ok_or(InflateError::Truncated)?;
            off = off
                .checked_add(nul)
                .and_then(|o| o.checked_add(1))
                .ok_or(InflateError::Malformed)?;
        }
    }
    if flg & FHCRC != 0 {
        // 16-bit header CRC; skipped, since the payload CRC below covers us.
        off = off.checked_add(2).ok_or(InflateError::Malformed)?;
    }
    if off > data.len() {
        return Err(InflateError::Truncated);
    }
    Ok(off)
}

/// Decode a gzip stream into `out`, recording in `consumed` how much of `data`
/// was read. On error `out` holds whatever was written.
fn gzip_into(
    data: &[u8],
    budget: usize,
    work: &mut Work,
    out: &mut Output,
    consumed: &mut usize,
) -> Result<(), InflateError> {
    let off = gzip_header_len(data)?;
    // gzip_header_len guarantees `off <= data.len()`.
    let body = data.get(off..).unwrap_or_default();
    let mut r = BitReader::new(body);
    let result = inflate_blocks(&mut r, budget, work, out);
    let used = r.bytes_consumed();
    *consumed = off.saturating_add(used);
    result?;

    let end = used.checked_add(8).ok_or(InflateError::Malformed)?;
    let trailer = body.get(used..end).ok_or(InflateError::Truncated)?;
    let crc: [u8; 4] = trailer
        .get(..4)
        .ok_or(InflateError::Truncated)?
        .try_into()
        .map_err(|_| InflateError::Truncated)?;
    let isize_bytes: [u8; 4] = trailer
        .get(4..8)
        .ok_or(InflateError::Truncated)?
        .try_into()
        .map_err(|_| InflateError::Truncated)?;

    if out.checksum() != u32::from_le_bytes(crc) {
        return Err(InflateError::ChecksumMismatch);
    }
    // ISIZE is the output length mod 2^32; a mismatch means the stream and
    // its trailer disagree about what was encoded.
    if (out.len() as u64 & 0xFFFF_FFFF) as u32 != u32::from_le_bytes(isize_bytes) {
        return Err(InflateError::ChecksumMismatch);
    }
    Ok(())
}

/// Decode a DEFLATE stream into `out` (empty on entry), returning how many
/// bytes of `data` were consumed. On error `out` holds whatever was written.
fn inflate_into(
    data: &[u8],
    budget: usize,
    work: &mut Work,
    out: &mut Output,
) -> Result<usize, InflateError> {
    let mut r = BitReader::new(data);
    inflate_blocks(&mut r, budget, work, out)?;
    Ok(r.bytes_consumed())
}

/// The DEFLATE block loop over `r` under `work`; see [`inflate_into`].
fn inflate_blocks(
    r: &mut BitReader,
    budget: usize,
    work: &mut Work,
    out: &mut Output,
) -> Result<(), InflateError> {
    loop {
        work.check(r, out)?;
        let final_block = r.bits(1)? == 1;
        let btype = r.bits(2)?;
        let charge = if btype == 2 {
            DYNAMIC_BLOCK_WORK
        } else {
            BLOCK_WORK
        };
        work.charge_block(r, out, charge)?;
        let limit = work.output_limit(budget);
        let result = block(r, out, limit, btype);
        // A block stops at `limit` with `BudgetExceeded`; below `budget` it is the paid cap.
        if result == Err(InflateError::BudgetExceeded) && limit < budget {
            work.paid_stop = true;
        }
        result?;
        if final_block {
            break;
        }
    }

    Ok(())
}

/// One block of type `btype`, its output capped at `limit`.
fn block(
    r: &mut BitReader,
    out: &mut Output,
    limit: usize,
    btype: u32,
) -> Result<(), InflateError> {
    match btype {
        0 => stored_block(r, out, limit),
        1 => {
            let (lit, dist) = fixed_tables()?;
            compressed_block(r, out, limit, lit, dist)
        }
        2 => {
            let (lit, dist) = dynamic_tables(r)?;
            compressed_block(r, out, limit, &lit, &dist)
        }
        // BTYPE=11 is reserved.
        _ => Err(InflateError::Malformed),
    }
}

/// An uncompressed block: byte-aligned, with a length and its ones-complement.
fn stored_block(r: &mut BitReader, out: &mut Output, budget: usize) -> Result<(), InflateError> {
    let len = r.take_u16_le()?;
    let nlen = r.take_u16_le()?;
    if len != !nlen {
        return Err(InflateError::Malformed);
    }
    let len = len as usize;
    // Copy what fits and is present, then report why the rest is missing.
    let room = budget.saturating_sub(out.len());
    let want = len.min(room);
    let bytes = r.take_up_to(want);
    out.extend(bytes);
    if len > room {
        return Err(InflateError::BudgetExceeded);
    }
    if bytes.len() < want {
        return Err(InflateError::Truncated);
    }
    Ok(())
}

/// A Huffman-coded block, fixed or dynamic. Runs until the end-of-block
/// symbol (256); every iteration consumes at least one bit, so a stream that
/// never reaches 256 returns `Truncated` rather than looping.
fn compressed_block(
    r: &mut BitReader,
    out: &mut Output,
    budget: usize,
    lit: &Huffman,
    dist: &Huffman,
) -> Result<(), InflateError> {
    loop {
        let sym = lit.decode(r)?;
        match sym {
            0..=255 => {
                if out.len() >= budget {
                    return Err(InflateError::BudgetExceeded);
                }
                out.push(sym as u8);
            }
            256 => return Ok(()),
            _ => {
                let li = (sym as usize)
                    .checked_sub(257)
                    .ok_or(InflateError::Malformed)?;
                // Symbols 286/287 decode but have no length assigned.
                let base = *LENGTH_BASE.get(li).ok_or(InflateError::Malformed)?;
                let extra = *LENGTH_EXTRA.get(li).ok_or(InflateError::Malformed)?;
                let len = base as usize + r.bits(extra as u32)? as usize;

                let di = dist.decode(r)? as usize;
                let dbase = *DIST_BASE.get(di).ok_or(InflateError::Malformed)?;
                let dextra = *DIST_EXTRA.get(di).ok_or(InflateError::Malformed)?;
                let distance = dbase as usize + r.bits(dextra as u32)? as usize;

                // Distance before the start of output => out-of-bounds attempt.
                if distance == 0 || distance > out.len() {
                    return Err(InflateError::Malformed);
                }
                let room = budget.saturating_sub(out.len());
                let n = len.min(room);

                out.copy_back(distance, n)?;
                if len > room {
                    return Err(InflateError::BudgetExceeded);
                }
            }
        }
    }
}

/// The fixed literal/length and distance tables of RFC 1951 §3.2.6, built
/// once per process.
fn fixed_tables() -> Result<&'static (Huffman, Huffman), InflateError> {
    static FIXED: OnceLock<Option<(Huffman, Huffman)>> = OnceLock::new();
    FIXED
        .get_or_init(|| build_fixed_tables().ok())
        .as_ref()
        .ok_or(InflateError::Malformed)
}

/// Times `build_fixed_tables` has run; tests check it stays at one.
#[cfg(test)]
static FIXED_BUILDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn build_fixed_tables() -> Result<(Huffman, Huffman), InflateError> {
    #[cfg(test)]
    FIXED_BUILDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut lit = [0u8; 288];
    for (i, l) in lit.iter_mut().enumerate() {
        *l = if i < 144 {
            8
        } else if i < 256 {
            9
        } else if i < 280 {
            7
        } else {
            8
        };
    }
    // All 32 distance codes are 5 bits. Symbols 30 and 31 decode but have no
    // base distance, so `compressed_block` rejects them.
    let dist = [5u8; 32];
    Ok((
        Huffman::new(&lit, LoneCode::Allowed)?,
        Huffman::new(&dist, LoneCode::Allowed)?,
    ))
}

/// Read a dynamic block's code-length table and build its two Huffman trees.
fn dynamic_tables(r: &mut BitReader) -> Result<(Huffman, Huffman), InflateError> {
    let hlit = r.bits(5)? as usize + 257;
    let hdist = r.bits(5)? as usize + 1;
    let hclen = r.bits(4)? as usize + 4;
    // Same ceilings zlib enforces; both are reachable from the bit widths
    // above but never appear in a valid stream.
    if hlit > 286 || hdist > 30 {
        return Err(InflateError::Malformed);
    }

    let mut clens = [0u8; 19];
    for i in 0..hclen {
        let idx = *CLEN_ORDER.get(i).ok_or(InflateError::Malformed)?;
        let v = r.bits(3)? as u8;
        *clens.get_mut(idx).ok_or(InflateError::Malformed)? = v;
    }
    let clh = Huffman::new(&clens, LoneCode::Rejected)?;

    let total = hlit.checked_add(hdist).ok_or(InflateError::Malformed)?;
    let mut lengths = vec![0u8; total];
    let mut i = 0usize;
    while i < total {
        let sym = clh.decode(r)?;
        match sym {
            0..=15 => {
                *lengths.get_mut(i).ok_or(InflateError::Malformed)? = sym as u8;
                i += 1;
            }
            // 16: repeat the previous length 3-6 times.
            16 => {
                if i == 0 {
                    return Err(InflateError::Malformed); // nothing to repeat
                }
                let prev = *lengths.get(i - 1).ok_or(InflateError::Malformed)?;
                let rep = 3 + r.bits(2)? as usize;
                if i + rep > total {
                    return Err(InflateError::Malformed);
                }
                for _ in 0..rep {
                    *lengths.get_mut(i).ok_or(InflateError::Malformed)? = prev;
                    i += 1;
                }
            }
            // 17/18: runs of zero lengths, 3-10 and 11-138 respectively.
            17 | 18 => {
                let rep = if sym == 17 {
                    3 + r.bits(3)? as usize
                } else {
                    11 + r.bits(7)? as usize
                };
                if i + rep > total {
                    return Err(InflateError::Malformed);
                }
                i += rep; // `lengths` is already zeroed
            }
            _ => return Err(InflateError::Malformed),
        }
    }

    let lit_lengths = lengths.get(..hlit).ok_or(InflateError::Malformed)?;
    // A block with no end-of-block code can never finish.
    if lit_lengths.get(256).copied().unwrap_or(0) == 0 {
        return Err(InflateError::Malformed);
    }
    let lit = Huffman::new(lit_lengths, LoneCode::Allowed)?;
    let dist = Huffman::new(
        lengths.get(hlit..).ok_or(InflateError::Malformed)?,
        LoneCode::Allowed,
    )?;
    Ok((lit, dist))
}

/// Canonical Huffman table: per-length code counts plus symbols in code order.
/// Bit-at-a-time decode — slower than a lookup table, but nothing to mis-size
/// on hostile input, and TOCs are kilobytes.
struct Huffman {
    counts: [u16; MAX_BITS + 1],
    /// Longest assigned code length; 0 for an empty table.
    max_len: usize,
    symbols: Vec<u16>,
}

/// Whether an incomplete set that is a lone 1-bit code is accepted: zlib allows
/// it for literal/length and distance tables, not for the code-length code.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LoneCode {
    Allowed,
    Rejected,
}

impl Huffman {
    /// Build a table from per-symbol code lengths. Rejects over-subscribed
    /// sets and, as zlib does, incomplete ones except a lone 1-bit code in a
    /// literal/length or distance table (`lone`); an empty set is accepted.
    fn new(lengths: &[u8], lone: LoneCode) -> Result<Self, InflateError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &l in lengths {
            let l = l as usize;
            if l > MAX_BITS {
                return Err(InflateError::Malformed);
            }
            *counts.get_mut(l).ok_or(InflateError::Malformed)? += 1;
        }

        let mut left: i32 = 1;
        for len in 1..=MAX_BITS {
            left <<= 1;
            left -= *counts.get(len).ok_or(InflateError::Malformed)? as i32;
            if left < 0 {
                return Err(InflateError::Malformed);
            }
        }
        let total: usize = counts.iter().skip(1).map(|&c| c as usize).sum();
        let lone_one_bit = lone == LoneCode::Allowed && total == 1 && counts.get(1) == Some(&1);
        if left > 0 && total > 0 && !lone_one_bit {
            return Err(InflateError::Malformed);
        }

        let mut offsets = [0u16; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            let next = offsets
                .get(len)
                .ok_or(InflateError::Malformed)?
                .checked_add(*counts.get(len).ok_or(InflateError::Malformed)?)
                .ok_or(InflateError::Malformed)?;
            *offsets.get_mut(len + 1).ok_or(InflateError::Malformed)? = next;
        }

        let mut symbols = vec![0u16; total];
        for (sym, &l) in lengths.iter().enumerate() {
            if l == 0 {
                continue;
            }
            let slot = offsets.get_mut(l as usize).ok_or(InflateError::Malformed)?;
            let idx = *slot as usize;
            *symbols.get_mut(idx).ok_or(InflateError::Malformed)? =
                u16::try_from(sym).map_err(|_| InflateError::Malformed)?;
            *slot += 1;
        }

        let max_len = (1..=MAX_BITS)
            .rev()
            .find(|&l| counts.get(l).is_some_and(|&c| c > 0))
            .unwrap_or(0);
        Ok(Huffman {
            counts,
            max_len,
            symbols,
        })
    }

    /// Decode one symbol, consuming at most the table's longest code length; a
    /// code the table doesn't assign is `Malformed`.
    fn decode(&self, r: &mut BitReader) -> Result<u16, InflateError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=self.max_len {
            code |= r.bits(1)? as i32;
            let count = *self.counts.get(len).ok_or(InflateError::Malformed)? as i32;
            if code - first < count {
                let idx =
                    usize::try_from(index + (code - first)).map_err(|_| InflateError::Malformed)?;
                return self
                    .symbols
                    .get(idx)
                    .copied()
                    .ok_or(InflateError::Malformed);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflateError::Malformed)
    }
}

/// Bytes kept for back-references: DEFLATE's largest distance (RFC 1951 §3.2.5).
const WINDOW: usize = 32 * 1024;

/// Bytes held past [`WINDOW`] before they are handed to the sink.
const FLUSH_CHUNK: usize = 64 * 1024;

/// The trailer checksum a stream's output is checked against.
enum Check {
    None,
    Crc32(u32),
    /// Adler-32's two running sums.
    Adler32(u32, u32),
}

impl Check {
    fn crc32() -> Self {
        Check::Crc32(CRC32_INIT)
    }

    fn adler32() -> Self {
        Check::Adler32(1, 0)
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Check::None => {}
            Check::Crc32(crc) => *crc = crc32_update(*crc, data),
            Check::Adler32(a, b) => (*a, *b) = adler32_update((*a, *b), data),
        }
    }

    fn value(&self) -> u32 {
        match *self {
            Check::None => 0,
            Check::Crc32(crc) => !crc,
            Check::Adler32(a, b) => (b << 16) | a,
        }
    }
}

/// A stream's output: the last [`WINDOW`] bytes or more for back-references,
/// with older bytes checksummed and handed to the sink. Callers must call
/// [`Output::flush_all`] when the decode ends, on error too.
struct Output<'s, 'k> {
    window: Vec<u8>,
    /// Bytes already handed to `sink`.
    flushed: usize,
    sink: &'s mut Sink<'k>,
    check: Check,
}

impl<'s, 'k> Output<'s, 'k> {
    fn new(sink: &'s mut Sink<'k>, check: Check) -> Self {
        Output {
            window: Vec::new(),
            flushed: 0,
            sink,
            check,
        }
    }

    /// Bytes written so far.
    fn len(&self) -> usize {
        self.flushed.saturating_add(self.window.len())
    }

    fn push(&mut self, b: u8) {
        self.window.push(b);
        self.flush_old();
    }

    fn extend(&mut self, bytes: &[u8]) {
        self.window.extend_from_slice(bytes);
        self.flush_old();
    }

    /// Appends `n` bytes copied from `distance` back, one at a time, since the
    /// copy may read bytes it just wrote. `distance` must be in `1..=len()`.
    fn copy_back(&mut self, distance: usize, n: usize) -> Result<(), InflateError> {
        for _ in 0..n {
            let at = self
                .window
                .len()
                .checked_sub(distance)
                .ok_or(InflateError::Malformed)?;
            let b = *self.window.get(at).ok_or(InflateError::Malformed)?;
            self.push(b);
        }
        Ok(())
    }

    /// Hands all but the last [`WINDOW`] bytes to the sink once enough build up.
    fn flush_old(&mut self) {
        if self.window.len() >= WINDOW + FLUSH_CHUNK {
            self.flush_to(self.window.len() - WINDOW);
        }
    }

    fn flush_to(&mut self, n: usize) {
        let n = n.min(self.window.len());
        if n == 0 {
            return;
        }
        let (old, _) = self.window.split_at(n);
        self.check.update(old);
        (self.sink)(old);
        self.flushed = self.flushed.saturating_add(n);
        self.window.drain(..n);
    }

    fn flush_all(&mut self) {
        self.flush_to(self.window.len());
    }

    /// The checksum of everything written; flushes it all first.
    fn checksum(&mut self) -> u32 {
        self.flush_all();
        self.check.value()
    }
}

/// LSB-first bit reader. Running out of input is `Truncated` — never a panic,
/// never a silent zero-fill.
struct BitReader<'a> {
    data: &'a [u8],
    /// Index of the next byte to pull into the bit buffer.
    pos: usize,
    buf: u32,
    /// Valid bits in `buf`; never exceeds 23.
    cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            buf: 0,
            cnt: 0,
        }
    }

    fn bits(&mut self, n: u32) -> Result<u32, InflateError> {
        if n == 0 {
            return Ok(0);
        }
        if n > 16 {
            return Err(InflateError::Malformed);
        }
        while self.cnt < n {
            let b = *self.data.get(self.pos).ok_or(InflateError::Truncated)?;
            self.pos += 1;
            self.buf |= (b as u32) << self.cnt;
            self.cnt += 8;
        }
        let mask = (1u32 << n) - 1;
        let v = self.buf & mask;
        self.buf >>= n;
        self.cnt -= n;
        Ok(v)
    }

    /// Discard bits up to the next byte boundary.
    fn align(&mut self) {
        let drop = self.cnt % 8;
        self.buf >>= drop;
        self.cnt -= drop;
    }

    /// Byte offset of the next unread byte. Only meaningful once aligned.
    fn byte_pos(&self) -> usize {
        self.pos - (self.cnt as usize / 8)
    }

    /// Take `n` whole bytes, aligning first and dropping any buffered bits.
    fn take_bytes(&mut self, n: usize) -> Result<&'a [u8], InflateError> {
        self.align();
        let start = self.byte_pos();
        let end = start.checked_add(n).ok_or(InflateError::Malformed)?;
        let s = self.data.get(start..end).ok_or(InflateError::Truncated)?;
        self.pos = end;
        self.buf = 0;
        self.cnt = 0;
        Ok(s)
    }

    /// Take up to `n` whole bytes (fewer if the input ends), aligning first
    /// and dropping any buffered bits.
    fn take_up_to(&mut self, n: usize) -> &'a [u8] {
        self.align();
        let start = self.byte_pos();
        let rest = self.data.get(start..).unwrap_or_default();
        let s = rest.get(..n.min(rest.len())).unwrap_or_default();
        self.pos = start.saturating_add(s.len());
        self.buf = 0;
        self.cnt = 0;
        s
    }

    fn take_u16_le(&mut self) -> Result<u16, InflateError> {
        let b: [u8; 2] = self
            .take_bytes(2)?
            .try_into()
            .map_err(|_| InflateError::Truncated)?;
        Ok(u16::from_le_bytes(b))
    }

    /// Total bytes consumed, rounded up to a byte boundary.
    fn bytes_consumed(&mut self) -> usize {
        self.align();
        self.byte_pos()
    }
}

/// CRC-32 (reflected IEEE polynomial, RFC 1952 §8).
#[cfg(test)]
pub(crate) fn crc32(data: &[u8]) -> u32 {
    !crc32_update(CRC32_INIT, data)
}

/// CRC-32 of `data` continued from `crc`, the CRC of the bytes before it
/// (0 for none), as zlib's `crc32()` chains.
pub(crate) fn crc32_extend(crc: u32, data: &[u8]) -> u32 {
    !crc32_update(!crc, data)
}

/// The CRC-32 register before any input.
const CRC32_INIT: u32 = 0xFFFF_FFFF;

/// The register after shifting each byte value through it bit by bit.
const CRC32_TABLE: [u32; 256] = crc32_table();

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// Feeds `data` through a running CRC-32 register (not yet inverted).
fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        let index = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[index];
    }
    crc
}

/// Adler-32 (RFC 1950 §9).
#[cfg(test)]
pub(crate) fn adler32(data: &[u8]) -> u32 {
    let (a, b) = adler32_update((1, 0), data);
    (b << 16) | a
}

/// Feeds `data` into Adler-32's running sums `(a, b)`, each kept below the
/// modulus. Chunked at 5552 bytes, the longest run before they can overflow.
fn adler32_update((mut a, mut b): (u32, u32), data: &[u8]) -> (u32, u32) {
    const MOD: u32 = 65521;
    const NMAX: usize = 5552;
    for chunk in data.chunks(NMAX) {
        for &byte in chunk {
            a += byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (a, b)
}

/// Bits in one empty dynamic block built by [`empty_dynamic_blocks`].
#[cfg(test)]
const EMPTY_DYNAMIC_BITS: usize = 588;
/// Bits in one empty fixed block: BFINAL, BTYPE, 7-bit end-of-block.
#[cfg(test)]
const EMPTY_FIXED_BITS: usize = 10;

/// Sets bit `i` (LSB-first) of `v`, which must be long enough.
#[cfg(test)]
fn set_bit(v: &mut [u8], i: usize) {
    v[i / 8] |= 1 << (i % 8);
}

/// `n` empty dynamic blocks (end-of-block only); the last is BFINAL.
#[cfg(test)]
pub(crate) fn empty_dynamic_blocks(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; (n * EMPTY_DYNAMIC_BITS).div_ceil(8)];
    for blk in 0..n {
        let mut p = blk * EMPTY_DYNAMIC_BITS;
        if blk + 1 == n {
            set_bit(&mut v, p); // BFINAL
        }
        p += 1;
        set_bit(&mut v, p + 1); // BTYPE = 2 (bits 0,1)
        p += 2;
        p += 5; // HLIT = 0: 257 lit/len lengths
        p += 5; // HDIST = 0: 1 distance length
                // HCLEN = 14: 18 code-length-code entries.
        for b in 1..3 {
            set_bit(&mut v, p + b); // 14 = 0b1110
        }
        set_bit(&mut v, p + 3);
        p += 4;
        // Code-length code: symbols 0..=3 get length 2 (3-bit fields, LSB-first).
        for sym in CLEN_ORDER.iter().take(18) {
            if *sym <= 3 {
                set_bit(&mut v, p + 1);
            }
            p += 3;
        }
        // 257 lit/len lengths, then 1 distance length; each symbol is a
        // 2-bit Huffman code, MSB-first. Lit/len 256 has length 1 (symbol 1 =
        // code 01); every other symbol has length 0 (symbol 0 = code 00).
        for sym in 0..258 {
            if sym == 256 {
                set_bit(&mut v, p + 1);
            }
            p += 2;
        }
        // End-of-block: the lone 1-bit code 0.
        p += 1;
        debug_assert_eq!(p - blk * EMPTY_DYNAMIC_BITS, EMPTY_DYNAMIC_BITS);
    }
    v
}

/// `n` empty fixed blocks (end-of-block only); the last is BFINAL.
#[cfg(test)]
fn empty_fixed_blocks(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; (n * EMPTY_FIXED_BITS).div_ceil(8)];
    for blk in 0..n {
        let p = blk * EMPTY_FIXED_BITS;
        if blk + 1 == n {
            set_bit(&mut v, p);
        }
        set_bit(&mut v, p + 1); // BTYPE = 1
    }
    v
}

#[cfg(test)]
mod tests;
