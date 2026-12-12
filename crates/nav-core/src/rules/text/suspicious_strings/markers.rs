use super::shell::is_word;
use super::MARKERS;

/// Whether `next`, the byte after a bounded marker (`None`: end of window),
/// ends it as a token rather than a prefix of a longer word (`| sh` in
/// `| shasum`). A negative class, since content may be binary. A match
/// running off a non-final window is judged again in the next window's
/// overlap, so it counts only when `is_last`.
pub(super) fn ends_token(next: Option<&u8>, is_last: bool) -> bool {
    match next {
        None => is_last,
        Some(&b) => !is_word(b),
    }
}

/// The intent pattern found by plain substring search, with the markers.
pub(super) const TCC_NEEDLE: &[u8] = b"TCC.db";

/// Bytes that start some `MARKERS` needle or [`TCC_NEEDLE`].
pub(super) const NEEDLE_STARTS: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < MARKERS.len() {
        t[MARKERS[i].needle.as_bytes()[0] as usize] = true;
        i += 1;
    }
    t[TCC_NEEDLE[0] as usize] = true;
    t
};

// `find_needles` matches raw bytes, which equals the decoded text only for ASCII needles.
const _: () = {
    let mut i = 0;
    while i < MARKERS.len() {
        assert!(MARKERS[i].needle.is_ascii());
        i += 1;
    }
    assert!(TCC_NEEDLE.is_ascii());
};

/// Longest `MARKERS` needle, in bytes.
pub(super) const fn max_marker_len() -> usize {
    let mut max = 0usize;
    let mut i = 0usize;
    while i < MARKERS.len() {
        let len = MARKERS[i].needle.len();
        if len > max {
            max = len;
        }
        i += 1;
    }
    max
}
