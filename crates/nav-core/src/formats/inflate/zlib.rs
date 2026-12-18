use super::bits::BitReader;
use super::output::{Check, Output};
use super::{has_zlib_header, inflate_blocks, InflateError, Paid, Sink, Work};

/// A zlib decode under `work` into `sink`: input consumed, work charged, result.
pub(super) fn zlib_stream(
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
