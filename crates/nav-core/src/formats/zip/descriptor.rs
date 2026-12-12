use super::{le_u32, le_u64, sig_at, CENTRAL_SIG, DESCRIPTOR_SIG, LOCAL_SIG};

/// Where the next header is after a data descriptor at `at`: signature
/// optional, sizes 4 or 8 bytes. Prefers the width `zip64` gives, unless
/// only the other lands on a header.
pub(super) fn skip_descriptor(data: &[u8], at: usize, zip64: bool) -> usize {
    let base = if sig_at(data, at, DESCRIPTOR_SIG) {
        at.saturating_add(4)
    } else {
        at
    };
    let after = |wide: bool| base.saturating_add(if wide { 20 } else { 12 });
    let is_header = |p: usize| sig_at(data, p, LOCAL_SIG) || sig_at(data, p, CENTRAL_SIG);
    if !is_header(after(zip64)) && is_header(after(!zip64)) {
        after(!zip64)
    } else {
        after(zip64)
    }
}

/// The CRC in a data descriptor at `at`, signature optional.
pub(super) fn descriptor_crc(data: &[u8], at: usize) -> Option<u32> {
    if sig_at(data, at, DESCRIPTOR_SIG) {
        le_u32(data, at.checked_add(4)?)
    } else {
        le_u32(data, at)
    }
}

/// A stored member with a data descriptor and no central entry: the first
/// signed descriptor whose compressed size is its distance from `start`,
/// as a streaming reader finds it. Returns that size and the CRC, and the
/// bytes searched, at most `limit`.
pub(super) fn find_stored_end(
    data: &[u8],
    start: usize,
    zip64: bool,
    limit: usize,
) -> (Option<(u64, u32)>, usize) {
    let Some(rest) = data.get(start..) else {
        return (None, 0);
    };
    let rest = &rest[..rest.len().min(limit)];
    let found = rest
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == DESCRIPTOR_SIG)
        .find_map(|(n, _)| {
            let at = start + n;
            let size = if zip64 {
                le_u64(data, at + 8)?
            } else {
                u64::from(le_u32(data, at + 8)?)
            };
            (size == n as u64).then(|| (n, size, le_u32(data, at + 4).unwrap_or(0)))
        });
    match found {
        Some((n, size, crc)) => (Some((size, crc)), n + 4),
        None => (None, rest.len()),
    }
}
