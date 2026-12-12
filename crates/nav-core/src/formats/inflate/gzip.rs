use super::bits::BitReader;
use super::output::{Check, Output};
use super::{inflate_blocks, InflateError, Paid, Sink, Work};

/// A gzip decode under `work` into `sink`: input consumed, work charged, result.
pub(super) fn gzip_stream(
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
/// one [`gzip_decompress`](super::gzip_decompress) accepts, `Truncated` if `data` ends inside it.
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
