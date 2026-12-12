//! Bounded bzip2 decoder. Needed to read `.pkg` heap entries (notably the
//! `Distribution` file of packages built with the "Packages" tool) that xar
//! stores as bzip2 (§3, §5.2, §6.2).
//!
//! Hand-written per §3 (no third-party code on the parse path). Contract:
//! never panics, every table index is bounds-checked or bounded by a format
//! constant, working memory is bounded by the format's own maxima (one
//! block of at most 900 000 `u32`s), and the output `budget` is checked
//! *before* every write — including inside an RLE1 repeat — so a bomb is
//! refused rather than materialized. [`DecodeError::BudgetExceeded`] is a
//! §6.2 policy stop, not evidence of malice.
//!
//! Deliberate non-feature: only the first stream is decoded; bytes after
//! its trailer are ignored, as libxar does.

use crate::formats::decode::DecodeError;

/// Starting output capacity; the buffer grows toward `budget` as bytes are
/// produced, so a large budget is not allocated up front.
const INITIAL_OUTPUT_CAPACITY: usize = 64 * 1024;

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const END_MAGIC: u64 = 0x1772_4538_5090;

/// Longest Huffman code the format permits.
const MAX_CODE_LEN: usize = 20;
/// RUNA, RUNB, up to 255 MTF values, end-of-block.
const MAX_ALPHA: usize = 258;
/// libbz2's `BZ2_rNums`: the obsolete block randomisation schedule.
const RNUMS: [u16; 512] = [
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949,
    214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436, 278, 496, 867, 210, 399, 680,
    480, 51, 878, 465, 811, 169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807,
    591, 733, 623, 150, 238, 59, 379, 684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476,
    693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874,
    474, 882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604, 958, 533,
    221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485, 911, 276, 98, 553, 163,
    354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469, 68,
    770, 919, 190, 373, 294, 822, 808, 206, 184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715,
    67, 618, 276, 204, 918, 873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940,
    652, 934, 970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820,
    908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623, 680, 81, 927, 626,
    789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250, 170, 774, 972, 275, 999, 639, 495,
    78, 352, 126, 857, 956, 358, 619, 580, 124, 737, 594, 701, 612, 669, 112, 134, 694, 363, 992,
    809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511,
    655, 814, 334, 249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
    926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700, 946, 670, 656,
    610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879,
    194, 572, 640, 724, 926, 56, 204, 700, 707, 151, 457, 449, 797, 195, 791, 558, 945, 679, 297,
    59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329,
    343, 97, 430, 751, 497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430,
    305, 170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827, 150, 790,
    288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462, 293,
    465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758, 745, 193, 768, 550, 608, 933, 378, 286,
    215, 979, 792, 961, 61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645,
    210, 389, 550, 919, 135, 780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713,
    857, 265, 203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
];

/// Selectors beyond this many are read and discarded (libbz2 1.0.8 does too).
const MAX_SELECTORS: usize = 18002;
/// Symbols decoded per Huffman group before the next selector applies.
const GROUP_SIZE: u32 = 50;
/// Run-length weight at which RUNA/RUNB accumulation is refused.
const MAX_RUN_WEIGHT: usize = 2 * 1024 * 1024;

/// `BZh` plus a block-size digit 1-9: a bzip2 stream header.
pub(crate) fn has_bzip2_magic(data: &[u8]) -> bool {
    matches!(data, [b'B', b'Z', b'h', b'1'..=b'9', ..])
}

/// The block size in bytes (level digit x 100,000) of a stream header, or
/// `None` if `data` does not start with one.
pub(crate) fn block_size(data: &[u8]) -> Option<usize> {
    match data {
        [b'B', b'Z', b'h', d @ b'1'..=b'9', ..] => Some(usize::from(d - b'0') * 100_000),
        _ => None,
    }
}

/// Decode one bzip2 stream, producing at most `budget` bytes. Bytes after
/// the first stream are ignored, as libxar does.
pub fn bzip2_decompress(data: &[u8], budget: usize) -> Result<Vec<u8>, DecodeError> {
    let (out, result) = bzip2_decompress_partial(data, budget);
    result.map(|()| out)
}

/// Like [`bzip2_decompress`], but on error also returns every byte written
/// before the failure (at most `budget`). Bytes after the last verified
/// block are unverified: they may be a prefix of the failing block, or all of
/// a block whose CRC mismatched. A bad header yields an empty `Vec`.
pub fn bzip2_decompress_partial(data: &[u8], budget: usize) -> (Vec<u8>, Result<(), DecodeError>) {
    let mut out = Vec::with_capacity(budget.min(INITIAL_OUTPUT_CAPACITY));
    let result = decode_stream(data, budget, &mut out);
    (out, result)
}

/// [`bzip2_decompress_partial`], also returning the input read: through the
/// end-of-stream trailer, or to where it stopped.
pub(crate) fn bzip2_decompress_consumed(
    data: &[u8],
    budget: usize,
) -> (Vec<u8>, usize, Result<(), DecodeError>) {
    let mut out = Vec::with_capacity(budget.min(INITIAL_OUTPUT_CAPACITY));
    let mut r = BitReader::new(data);
    let result = decode_from(&mut r, budget, &mut out);
    (out, r.bytes_consumed(), result)
}

/// Decode the stream into `out`. On error `out` holds whatever was written.
fn decode_stream(data: &[u8], budget: usize, out: &mut Vec<u8>) -> Result<(), DecodeError> {
    decode_from(&mut BitReader::new(data), budget, out)
}

/// [`decode_stream`] over `r`, which is left where the decode stopped.
fn decode_from(r: &mut BitReader, budget: usize, out: &mut Vec<u8>) -> Result<(), DecodeError> {
    for expected in *b"BZh" {
        if r.bits(8)? != u32::from(expected) {
            return Err(DecodeError::BadHeader);
        }
    }
    let level = r.bits(8)?;
    if !(u32::from(b'1')..=u32::from(b'9')).contains(&level) {
        return Err(DecodeError::BadHeader);
    }
    let max_block = (level - u32::from(b'0')) as usize * 100_000;

    let mut tt: Vec<u32> = Vec::new();
    let mut combined: u32 = 0;

    loop {
        let magic = (u64::from(r.bits(24)?) << 24) | u64::from(r.bits(24)?);
        match magic {
            BLOCK_MAGIC => {
                let crc = decode_block(r, max_block, &mut tt, out, budget)?;
                combined = combined.rotate_left(1) ^ crc;
            }
            END_MAGIC => {
                if r.bits(32)? != combined {
                    return Err(DecodeError::ChecksumMismatch);
                }
                return Ok(());
            }
            _ => return Err(DecodeError::Malformed),
        }
    }
}

/// Decode one block (after its magic), appending to `out`. Returns the
/// block CRC, already verified against the decoded bytes.
fn decode_block(
    r: &mut BitReader,
    max_block: usize,
    tt: &mut Vec<u32>,
    out: &mut Vec<u8>,
    budget: usize,
) -> Result<u32, DecodeError> {
    let stored_crc = r.bits(32)?;
    // Obsolete, but libbz2 (hence Installer) still decodes it.
    let randomised = r.bits(1)? == 1;
    let orig_ptr = r.bits(24)? as usize;

    // Symbol map: which byte values occur, in increasing order.
    let mut seq_to_unseq = [0u8; 256];
    let mut n_in_use = 0usize;
    let ranges = r.bits(16)?;
    for i in 0..16u32 {
        if (ranges >> (15 - i)) & 1 == 0 {
            continue;
        }
        let used = r.bits(16)?;
        for j in 0..16u32 {
            if (used >> (15 - j)) & 1 == 1 {
                // At most 256 values are in use, so the slot lookup cannot miss.
                if let Some(slot) = seq_to_unseq.get_mut(n_in_use) {
                    *slot = (i * 16 + j) as u8;
                }
                n_in_use += 1;
            }
        }
    }
    if n_in_use == 0 {
        return Err(DecodeError::Malformed);
    }
    let alpha = n_in_use + 2;
    let eob = (n_in_use + 1) as u16;

    let n_groups = r.bits(3)? as usize;
    if !(2..=6).contains(&n_groups) {
        return Err(DecodeError::Malformed);
    }
    let n_selectors = r.bits(15)? as usize;
    if n_selectors == 0 {
        return Err(DecodeError::Malformed);
    }

    // Selectors: unary-coded MTF indices. Every bit read must exist, so the
    // loop is bounded by the input.
    let mut selectors: Vec<u8> = Vec::with_capacity(n_selectors.min(MAX_SELECTORS));
    let mut order = [0u8, 1, 2, 3, 4, 5];
    for i in 0..n_selectors {
        let mut j = 0usize;
        while r.bits(1)? == 1 {
            j += 1;
            if j >= n_groups {
                return Err(DecodeError::Malformed);
            }
        }
        if i < MAX_SELECTORS {
            let sel = *order.get(j).ok_or(DecodeError::Malformed)?;
            order.copy_within(0..j, 1);
            if let Some(front) = order.first_mut() {
                *front = sel;
            }
            selectors.push(sel);
        }
    }

    // Delta-coded code lengths, one set per group.
    let mut tables: Vec<Huffman> = Vec::with_capacity(n_groups);
    for _ in 0..n_groups {
        let mut lengths = [0u8; MAX_ALPHA];
        let mut curr = r.bits(5)?;
        for slot in lengths.iter_mut().take(alpha) {
            loop {
                if !(1..=MAX_CODE_LEN as u32).contains(&curr) {
                    return Err(DecodeError::Malformed);
                }
                if r.bits(1)? == 0 {
                    break;
                }
                if r.bits(1)? == 0 {
                    curr += 1;
                } else {
                    curr -= 1;
                }
            }
            *slot = curr as u8;
        }
        tables.push(Huffman::new(
            lengths.get(..alpha).ok_or(DecodeError::Malformed)?,
        )?);
    }

    // MTF + RUNA/RUNB decode into the pre-BWT array. Every iteration
    // consumes at least one input bit.
    tt.clear();
    let mut counts = [0u32; 256];
    let mut mtf = seq_to_unseq;
    let mut next_selector = 0usize;
    let mut left_in_group = 0u32;
    let mut table: Option<&Huffman> = None;
    let mut run = 0usize;
    let mut weight = 1usize;
    loop {
        if left_in_group == 0 {
            let sel = *selectors.get(next_selector).ok_or(DecodeError::Malformed)?;
            next_selector += 1;
            table = Some(tables.get(sel as usize).ok_or(DecodeError::Malformed)?);
            left_in_group = GROUP_SIZE;
        }
        left_in_group -= 1;
        let sym = table.ok_or(DecodeError::Malformed)?.decode(r)?;

        if sym <= 1 {
            if weight >= MAX_RUN_WEIGHT {
                return Err(DecodeError::Malformed);
            }
            run += (sym as usize + 1) * weight;
            weight <<= 1;
            // A run longer than a block can never be flushed.
            if run > max_block {
                return Err(DecodeError::Malformed);
            }
            continue;
        }

        if run > 0 {
            if tt.len() + run > max_block {
                return Err(DecodeError::Malformed);
            }
            let byte = mtf[0];
            counts[byte as usize] += run as u32;
            tt.resize(tt.len() + run, u32::from(byte));
            run = 0;
        }
        weight = 1;

        if sym == eob {
            break;
        }
        if tt.len() >= max_block {
            return Err(DecodeError::Malformed);
        }
        // `sym` is in 2..=n_in_use here, so the MTF index is below n_in_use.
        let idx = sym as usize - 1;
        let byte = *mtf.get(idx).ok_or(DecodeError::Malformed)?;
        mtf.copy_within(0..idx, 1);
        mtf[0] = byte;
        counts[byte as usize] += 1;
        tt.push(u32::from(byte));
    }

    // libbz2 also rejects an empty block: `origPtr >= nblock` holds for 0.
    let n = tt.len();
    if orig_ptr >= n {
        return Err(DecodeError::Malformed);
    }

    // Inverse BWT: link each position to its successor in the high 24 bits.
    // Counts sum to `n`, so every `cftab` slot used is below `n`.
    let mut cftab = [0usize; 257];
    for i in 0..256 {
        cftab[i + 1] = cftab[i] + counts[i] as usize;
    }
    for i in 0..n {
        let byte = (*tt.get(i).ok_or(DecodeError::Malformed)? & 0xff) as usize;
        let dst = cftab[byte];
        cftab[byte] += 1;
        *tt.get_mut(dst).ok_or(DecodeError::Malformed)? |= (i as u32) << 8;
    }

    // Walk the permutation and undo the initial run-length encoding: four
    // equal bytes are followed by a count of further repeats.
    let start = out.len();
    let mut t_pos = (*tt.get(orig_ptr).ok_or(DecodeError::Malformed)? >> 8) as usize;
    let mut last = 0u8;
    let mut same = 0u8;
    let mut rand_to_go = 0u16;
    let mut rand_pos = 0usize;
    for _ in 0..n {
        let entry = *tt.get(t_pos).ok_or(DecodeError::Malformed)?;
        let mut ch = (entry & 0xff) as u8;
        if randomised {
            // Applies to every walked byte, including RLE1 count bytes.
            if rand_to_go == 0 {
                rand_to_go = *RNUMS.get(rand_pos).ok_or(DecodeError::Malformed)?;
                rand_pos = (rand_pos + 1) % RNUMS.len();
            }
            rand_to_go -= 1;
            ch ^= u8::from(rand_to_go == 1);
        }
        t_pos = (entry >> 8) as usize;

        if same == 4 {
            put_run(out, last, ch as usize, budget)?;
            same = 0;
            continue;
        }
        if same > 0 && ch == last {
            same += 1;
        } else {
            last = ch;
            same = 1;
        }
        put_byte(out, ch, budget)?;
    }
    // A block never ends between four equal bytes and their count.
    if same == 4 {
        return Err(DecodeError::Malformed);
    }

    if crc32_msb(out.get(start..).ok_or(DecodeError::Malformed)?) != stored_crc {
        return Err(DecodeError::ChecksumMismatch);
    }
    Ok(stored_crc)
}

/// Append one byte, refusing to pass `budget`.
fn put_byte(out: &mut Vec<u8>, byte: u8, budget: usize) -> Result<(), DecodeError> {
    if out.len() >= budget {
        return Err(DecodeError::BudgetExceeded);
    }
    reserve(out, 1, budget);
    out.push(byte);
    Ok(())
}

/// Append `n` copies of `byte`. Writes only what fits under `budget` and
/// returns `BudgetExceeded` if that is fewer than `n`.
fn put_run(out: &mut Vec<u8>, byte: u8, n: usize, budget: usize) -> Result<(), DecodeError> {
    let room = budget.saturating_sub(out.len());
    let take = n.min(room);
    reserve(out, take, budget);
    out.resize(out.len() + take, byte);
    if take < n {
        return Err(DecodeError::BudgetExceeded);
    }
    Ok(())
}

/// Make room for `n` more bytes, doubling but never past `budget`.
/// Precondition: `out.len() + n <= budget`.
fn reserve(out: &mut Vec<u8>, n: usize, budget: usize) {
    let len = out.len();
    if out.capacity() - len >= n {
        return;
    }
    let grow = len
        .max(INITIAL_OUTPUT_CAPACITY)
        .max(n)
        .min(budget.saturating_sub(len));
    out.reserve_exact(grow);
}

/// Canonical Huffman decoder in libbz2's `limit`/`base`/`perm` form.
/// Incomplete and over-subscribed length sets are accepted as libbz2 does;
/// a code that matches no length is `Malformed`.
struct Huffman {
    min_len: u32,
    alpha: usize,
    limit: [i64; MAX_CODE_LEN + 3],
    base: [i64; MAX_CODE_LEN + 3],
    perm: [u16; MAX_ALPHA],
}

impl Huffman {
    /// `lengths` holds one code length per symbol, each in `1..=20`.
    fn new(lengths: &[u8]) -> Result<Self, DecodeError> {
        if lengths.is_empty() || lengths.len() > MAX_ALPHA {
            return Err(DecodeError::Malformed);
        }
        if lengths
            .iter()
            .any(|&l| !(1..=MAX_CODE_LEN as u8).contains(&l))
        {
            return Err(DecodeError::Malformed);
        }
        let min_len = lengths.iter().copied().min().unwrap_or(1) as usize;
        let max_len = lengths.iter().copied().max().unwrap_or(1) as usize;

        let mut perm = [0u16; MAX_ALPHA];
        let mut pp = 0usize;
        for len in min_len..=max_len {
            for (sym, &l) in lengths.iter().enumerate() {
                if l as usize == len {
                    perm[pp] = sym as u16;
                    pp += 1;
                }
            }
        }

        let mut base = [0i64; MAX_CODE_LEN + 3];
        for &l in lengths {
            base[l as usize + 1] += 1;
        }
        for i in 1..base.len() {
            base[i] += base[i - 1];
        }

        let mut limit = [0i64; MAX_CODE_LEN + 3];
        let mut vec = 0i64;
        for i in min_len..=max_len {
            vec += base[i + 1] - base[i];
            limit[i] = vec - 1;
            vec <<= 1;
        }
        for i in min_len + 1..=max_len {
            base[i] = ((limit[i - 1] + 1) << 1) - base[i];
        }

        Ok(Huffman {
            min_len: min_len as u32,
            alpha: lengths.len(),
            limit,
            base,
            perm,
        })
    }

    /// Decode one symbol, reading at most 20 bits.
    fn decode(&self, r: &mut BitReader) -> Result<u16, DecodeError> {
        let mut n = self.min_len as usize;
        let mut v = i64::from(r.bits(self.min_len)?);
        loop {
            if n > MAX_CODE_LEN {
                return Err(DecodeError::Malformed);
            }
            if v <= self.limit[n] {
                break;
            }
            n += 1;
            v = (v << 1) | i64::from(r.bits(1)?);
        }
        let idx = v - self.base[n];
        if idx < 0 || idx >= self.alpha as i64 {
            return Err(DecodeError::Malformed);
        }
        self.perm
            .get(idx as usize)
            .copied()
            .ok_or(DecodeError::Malformed)
    }
}

/// MSB-first bit reader. Running out of input is `Truncated` — never a
/// panic, never a silent zero-fill.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    /// Low `cnt` bits are unread; higher bits are stale.
    buf: u64,
    /// Valid bits in `buf`; below 40.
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

    /// Whole bytes read; the last one may be partly unread.
    fn bytes_consumed(&self) -> usize {
        self.pos - (self.cnt / 8) as usize
    }

    /// Read `n` bits (`n <= 32`) as an unsigned value.
    fn bits(&mut self, n: u32) -> Result<u32, DecodeError> {
        if n > 32 {
            return Err(DecodeError::Malformed);
        }
        while self.cnt < n {
            let b = *self.data.get(self.pos).ok_or(DecodeError::Truncated)?;
            self.pos += 1;
            self.buf = (self.buf << 8) | u64::from(b);
            self.cnt += 8;
        }
        self.cnt -= n;
        Ok(((self.buf >> self.cnt) & ((1u64 << n) - 1)) as u32)
    }
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04C1_1DB7
            } else {
                c << 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// bzip2's CRC-32: MSB-first (non-reflected), polynomial 0x04C11DB7, not
/// the gzip CRC.
fn crc32_msb(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = (crc << 8) ^ CRC_TABLE[usize::from((crc >> 24) as u8 ^ b)];
    }
    !crc
}

/// Test helper: `stream` without its end-of-stream trailer (end magic, CRC
/// and padding), keeping every block bit. Panics if no trailer is found.
#[cfg(test)]
pub(crate) fn cut_trailer(stream: &[u8]) -> &[u8] {
    let total_bits = stream.len() * 8;
    for pad in 0..8 {
        let end_off = total_bits - 80 - pad;
        let mut v = 0u64;
        for bit in end_off..end_off + 48 {
            v = (v << 1) | u64::from((stream[bit / 8] >> (7 - bit % 8)) & 1);
        }
        if v == END_MAGIC {
            return &stream[..end_off.div_ceil(8)];
        }
    }
    panic!("no end-of-stream trailer");
}

#[cfg(test)]
mod tests;
