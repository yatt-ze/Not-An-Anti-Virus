use super::*;

/// Scans `text` as two overlapping windows split at `cut`.
fn split_hit(text: &[u8], cut: usize) -> bool {
    let mut hits = KillHits::default();
    scan(&text[..cut], true, false, &mut hits);
    scan(
        &text[cut.saturating_sub(MAX_MATCH)..],
        false,
        true,
        &mut hits,
    );
    hits.found
}

/// A match straddling a window edge is found; a near miss cut at the
/// edge is not.
#[test]
fn across_windows() {
    let text = b"xx killall Terminal";
    for cut in 1..text.len() {
        assert!(split_hit(text, cut), "cut {cut}");
    }
    for text in [&b"xx killall TerminalHelper"[..], b"mykillall Terminal x"] {
        for cut in 1..text.len() {
            assert!(!split_hit(text, cut), "cut {cut}");
        }
    }
}
