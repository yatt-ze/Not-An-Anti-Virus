//! `suspicious-strings` matcher (§5.2): name markers (`dlopen`, `osascript`,
//! Keychain APIs) and multi-token intent patterns (curl-pipe-to-shell, TCC
//! database paths), found by a cheap cross-platform scan.

use std::ops::Range;

use super::Hits;

pub(crate) mod line;
mod markers;
mod shell;

#[cfg(doc)]
use line::LINE_TRIGGERS;
use line::{for_each_line, has_trigger, scan_line};
use markers::{ends_token, max_marker_len, NEEDLE_STARTS, TCC_NEEDLE};

/// A bare name that only corroborates intent patterns.
pub(crate) struct Marker {
    pub(crate) needle: &'static str,
    pub(crate) note: &'static str,
    /// Require a non-word byte (or end of input) after the needle — see
    /// `ends_token`. Used for markers that would otherwise match as a
    /// prefix of an unrelated word (`| sh` inside `| shasum`).
    pub(crate) bounded: bool,
}

pub(crate) const MARKERS: &[Marker] = &[
    Marker {
        needle: "NSAppleScript",
        note: "references NSAppleScript (AppleScript execution API)",
        bounded: false,
    },
    Marker {
        needle: "osascript",
        note: "references osascript (AppleScript/JXA interpreter)",
        bounded: false,
    },
    Marker {
        needle: "dlopen",
        note: "references dlopen (dynamic library loading)",
        bounded: false,
    },
    Marker {
        needle: "SecKeychain",
        note: "references Keychain Services APIs",
        bounded: false,
    },
    Marker {
        needle: "curl ",
        note: "references curl (URL transfer tool)",
        bounded: false,
    },
    Marker {
        needle: "| sh",
        note: "pipes output into sh",
        bounded: true,
    },
    Marker {
        needle: "| bash",
        note: "pipes output into bash",
        bounded: true,
    },
];

/// Sets `hits` for every `MARKERS` needle and [`TCC_NEEDLE`] in `bytes`, in
/// one pass. The needles are ASCII and lossy decoding never adds, drops or
/// moves an ASCII byte, so this matches a search of the decoded text.
pub(crate) fn find_needles(bytes: &[u8], is_last: bool, hits: &mut Hits) {
    for i in 0..bytes.len() {
        if !NEEDLE_STARTS[bytes[i] as usize] {
            continue;
        }
        let rest = &bytes[i..];
        for (j, marker) in MARKERS.iter().enumerate() {
            let needle = marker.needle.as_bytes();
            if !hits.markers[j]
                && rest.starts_with(needle)
                && (!marker.bounded || ends_token(rest.get(needle.len()), is_last))
            {
                hits.markers[j] = true;
            }
        }
        if rest.starts_with(TCC_NEEDLE) {
            hits.patterns[TCC_DATABASE] = true;
        }
    }
}

pub(crate) const MAX_MARKER_LEN: usize = max_marker_len();

/// A pattern must complete within this many bytes, first token to last.
pub(crate) const PATTERN_SPAN: usize = 4096;

/// Extra bytes of left context a streamed window keeps so a pattern's
/// command-position check never sees a window edge.
pub(crate) const CONTEXT_LOOKBACK: usize = 64;

/// A multi-token intent (§5.2) that scores independently of the name markers.
pub(crate) struct IntentPattern {
    pub(crate) note: &'static str,
    pub(crate) comment_note: &'static str,
    pub(crate) doc_note: &'static str,
}

pub(crate) const DOWNLOAD_TO_SHELL: usize = 0;
pub(crate) const DECODE_TO_SHELL: usize = 1;
pub(crate) const OSASCRIPT_DOWNLOAD: usize = 2;
pub(crate) const TCC_DATABASE: usize = 3;
pub(crate) const LOCAL_UPLOAD: usize = 4;

pub(crate) const PATTERNS: &[IntentPattern] = &[
    IntentPattern {
        note: "download piped to a shell",
        comment_note: "download piped to a shell, in a comment",
        doc_note: "download piped to a shell, in documentation",
    },
    IntentPattern {
        note: "decoded payload piped to a shell",
        comment_note: "decoded payload piped to a shell, in a comment",
        doc_note: "decoded payload piped to a shell, in documentation",
    },
    IntentPattern {
        note: "osascript runs a download",
        comment_note: "osascript runs a download, in a comment",
        doc_note: "osascript runs a download, in documentation",
    },
    IntentPattern {
        note: "references the TCC permissions database directly",
        comment_note: "references the TCC permissions database directly",
        doc_note: "references the TCC permissions database directly",
    },
    IntentPattern {
        note: "curl uploads a local file",
        comment_note: "curl uploads a local file, in a comment",
        doc_note: "curl uploads a local file, in documentation",
    },
];

/// Runs [`scan_line`] over each line of `bytes` (see [`for_each_line`]).
/// Only lines holding a [`LINE_TRIGGERS`] word are lossy-decoded and scanned;
/// decoding splits cleanly at ASCII bytes, so this equals decoding the whole
/// window first. Comment-line matches go to `hits.comment_patterns`; the
/// early exit looks at full-weight `hits.patterns` only.
pub(crate) fn scan_patterns(bytes: &[u8], is_first: bool, is_last: bool, hits: &mut Hits) {
    let Hits {
        patterns,
        comment_patterns,
        comment_carry,
        ..
    } = hits;
    if patterns.iter().all(|&h| h) {
        return;
    }
    for_each_line(
        bytes,
        is_first,
        is_last,
        comment_carry,
        |line, cut_start, cut_end, comment| {
            if has_trigger(line) {
                let target = if comment {
                    &mut *comment_patterns
                } else {
                    &mut *patterns
                };
                // Decoded, not raw: U+FFFD's width feeds the span limits.
                scan_line(
                    String::from_utf8_lossy(line).as_bytes(),
                    cut_start,
                    cut_end,
                    target,
                );
            }
            !patterns.iter().all(|&h| h)
        },
    );
}

/// Most bytes [`scan_cut_lines`] reads on each side of a span edge.
const CUT_LINE_MAX: usize = 4096;

/// Adds the patterns a line crossing an edge of `spans` in `raw` matches only
/// whole: masked member data can finish a shell line its name starts, or start
/// one the next bytes finish (§6.2, #464). NULs are dropped, as bash and zsh do.
/// Charges the bytes scanned to `budget`; returns false if it ran out.
pub(crate) fn scan_cut_lines(
    raw: &[u8],
    spans: &[Range<usize>],
    budget: &mut usize,
    hits: &mut Hits,
) -> bool {
    let edges = spans.iter().flat_map(|s| [s.start, s.end]);
    for edge in edges.filter(|&e| e > 0 && e < raw.len()) {
        let from = edge.saturating_sub(CUT_LINE_MAX);
        let to = (edge + CUT_LINE_MAX).min(raw.len());
        let nl = |b: &u8| *b == b'\n';
        let start = raw[from..edge]
            .iter()
            .rposition(nl)
            .map_or(from, |i| from + i + 1);
        let end = raw[edge..to].iter().position(nl).map_or(to, |i| edge + i);
        let Some(left) = budget.checked_sub(2 * (end - start)) else {
            return false;
        };
        *budget = left;
        let [line, head, tail] = [start..end, start..edge, edge..end].map(|r| {
            let text: Vec<u8> = raw[r].iter().copied().filter(|&b| b != 0).collect();
            let mut found = Hits::new();
            scan_patterns(&text, true, true, &mut found);
            found
        });
        let seen = |h: &Hits, i: usize| h.patterns[i] || h.comment_patterns[i];
        for i in (0..PATTERNS.len()).filter(|&i| !seen(&head, i) && !seen(&tail, i)) {
            hits.patterns[i] |= line.patterns[i];
            hits.comment_patterns[i] |= line.comment_patterns[i];
        }
    }
    true
}

#[cfg(test)]
mod tests;
