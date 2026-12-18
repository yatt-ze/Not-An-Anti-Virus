use super::huffman::CLEN_ORDER;

/// Bits in one empty dynamic block built by [`empty_dynamic_blocks`].
#[cfg(test)]
pub(super) const EMPTY_DYNAMIC_BITS: usize = 588;

/// Bits in one empty fixed block: BFINAL, BTYPE, 7-bit end-of-block.
#[cfg(test)]
pub(super) const EMPTY_FIXED_BITS: usize = 10;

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
pub(super) fn empty_fixed_blocks(n: usize) -> Vec<u8> {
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
