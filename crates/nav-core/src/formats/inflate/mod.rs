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

use crate::formats::decode::DecodeError;

mod bits;
pub(crate) mod checksum;
mod gzip;
mod huffman;
mod output;
#[cfg(test)]
pub(crate) mod tests_support;
mod zlib;

use bits::BitReader;
use gzip::gzip_stream;
use huffman::{dynamic_tables, fixed_tables, Huffman};
use output::{Check, Output};
use zlib::zlib_stream;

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
    /// [`Work::paid_cap`] refused output or a block charge, binding or not.
    paid_refused: bool,
}

/// A metered decode's work past input read (`output` plus block charges), the
/// bytes it wrote, and whether its `max_paid` ceiling alone stopped it (the
/// output budget and work cap would have let it go on).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Paid {
    pub(crate) work: usize,
    pub(crate) output: usize,
    pub(crate) capped: bool,
    /// `max_paid` refused something, even where the output budget would
    /// stop the next non-empty block anyway (so `capped` stays clear).
    pub(crate) refused: bool,
}

impl Work {
    fn of_budget(budget: usize) -> Self {
        Work {
            budget,
            cap: work_cap(budget),
            paid_cap: None,
            blocks: 0,
            paid_stop: false,
            paid_refused: false,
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
            self.paid_refused = !over_cap;
            return Err(InflateError::BudgetExceeded);
        }
        Ok(())
    }

    fn paid_report(&self, out: &Output) -> Paid {
        debug_assert!(!self.paid_stop || self.paid_refused);
        Paid {
            work: self.paid(out),
            output: out.len(),
            capped: self.paid_stop,
            refused: self.paid_refused,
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
            work.paid_refused = true;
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

#[cfg(test)]
mod tests;
