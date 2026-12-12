use std::sync::OnceLock;

use super::bits::BitReader;
use super::InflateError;

/// Longest Huffman code permitted by RFC 1951 §3.2.7.
const MAX_BITS: usize = 15;

/// The order code-length code lengths arrive in for a dynamic block
/// (RFC 1951 §3.2.7).
pub(super) const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// The fixed literal/length and distance tables of RFC 1951 §3.2.6, built
/// once per process.
pub(super) fn fixed_tables() -> Result<&'static (Huffman, Huffman), InflateError> {
    static FIXED: OnceLock<Option<(Huffman, Huffman)>> = OnceLock::new();
    FIXED
        .get_or_init(|| build_fixed_tables().ok())
        .as_ref()
        .ok_or(InflateError::Malformed)
}

/// Times `build_fixed_tables` has run; tests check it stays at one.
#[cfg(test)]
pub(super) static FIXED_BUILDS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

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
pub(super) fn dynamic_tables(r: &mut BitReader) -> Result<(Huffman, Huffman), InflateError> {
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
pub(super) struct Huffman {
    counts: [u16; MAX_BITS + 1],
    /// Longest assigned code length; 0 for an empty table.
    max_len: usize,
    symbols: Vec<u16>,
}

/// Whether an incomplete set that is a lone 1-bit code is accepted: zlib allows
/// it for literal/length and distance tables, not for the code-length code.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LoneCode {
    Allowed,
    Rejected,
}

impl Huffman {
    /// Build a table from per-symbol code lengths. Rejects over-subscribed
    /// sets and, as zlib does, incomplete ones except a lone 1-bit code in a
    /// literal/length or distance table (`lone`); an empty set is accepted.
    pub(super) fn new(lengths: &[u8], lone: LoneCode) -> Result<Self, InflateError> {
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
    pub(super) fn decode(&self, r: &mut BitReader) -> Result<u16, InflateError> {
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
