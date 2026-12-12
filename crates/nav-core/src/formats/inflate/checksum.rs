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
pub(super) const CRC32_INIT: u32 = 0xFFFF_FFFF;

/// The register after shifting each byte value through it bit by bit.
pub(super) const CRC32_TABLE: [u32; 256] = crc32_table();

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
pub(super) fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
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
pub(super) fn adler32_update((mut a, mut b): (u32, u32), data: &[u8]) -> (u32, u32) {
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
