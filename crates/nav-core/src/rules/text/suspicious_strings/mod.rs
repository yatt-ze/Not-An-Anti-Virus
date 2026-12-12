//! Suspicious string/import scanning (§5.2): `dlopen`, `NSAppleScript`/
//! `osascript`, TCC database paths, Keychain APIs, curl-pipe-to-shell. A cheap
//! cross-platform substring scan, streamed past the 8 MiB prefix through the
//! scan's own file handle when truncation and file size allow it.

use std::ops::Range;

use crate::engine::context::ScanContext;
use crate::formats::textclass::{classify_text, TextClass};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::text_scan::{can_stream, is_documentation, scan_hits, Hits};
use crate::rules::{Rule, RuleOutcome};

pub(super) mod line;
mod markers;
pub(super) mod shell;

#[cfg(doc)]
use line::LINE_TRIGGERS;
use line::{for_each_line, has_trigger, scan_line, shell_runs_as_text};
use markers::{ends_token, max_marker_len, NEEDLE_STARTS, TCC_NEEDLE};

/// Score per matched name marker in a script/text file.
pub(super) const NAME_WEIGHT: i32 = 2;

/// Cap on the combined name-marker score: names corroborate, and cannot reach
/// Notify alone (§5.2).
pub(super) const NAME_FLOOR_CAP: i32 = 5;

/// Cap on the combined intent-pattern score in a Mach-O: commands embedded
/// in a compiled program are data it may print or run, so they corroborate
/// and cannot reach Notify alone (§5.2, #191).
pub(super) const MACHO_PATTERN_CAP: i32 = crate::engine::scan::MEDIUM_SCORE_THRESHOLD - 1;

/// Cap on the combined score of patterns matched only on shell comment lines,
/// or anywhere in documentation: with every name marker they stay below
/// Notify (§5.2, #318, #325).
pub(super) const COMMENT_PATTERN_CAP: i32 =
    crate::engine::scan::MEDIUM_SCORE_THRESHOLD - 1 - NAME_FLOOR_CAP;

/// A bare name that only corroborates intent patterns.
pub(crate) struct Marker {
    pub(super) needle: &'static str,
    pub(super) note: &'static str,
    /// Require a non-word byte (or end of input) after the needle — see
    /// `ends_token`. Used for markers that would otherwise match as a
    /// prefix of an unrelated word (`| sh` inside `| shasum`).
    pub(super) bounded: bool,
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
    pub(super) weight: i32,
    pub(super) note: &'static str,
    pub(super) comment_note: &'static str,
    pub(super) doc_note: &'static str,
}

pub(super) const DOWNLOAD_TO_SHELL: usize = 0;
pub(super) const DECODE_TO_SHELL: usize = 1;
pub(super) const OSASCRIPT_DOWNLOAD: usize = 2;
pub(super) const TCC_DATABASE: usize = 3;
pub(super) const LOCAL_UPLOAD: usize = 4;

pub(crate) const PATTERNS: &[IntentPattern] = &[
    IntentPattern {
        weight: 15,
        note: "download piped to a shell",
        comment_note: "download piped to a shell, in a comment",
        doc_note: "download piped to a shell, in documentation",
    },
    IntentPattern {
        weight: 15,
        note: "decoded payload piped to a shell",
        comment_note: "decoded payload piped to a shell, in a comment",
        doc_note: "decoded payload piped to a shell, in documentation",
    },
    IntentPattern {
        weight: 15,
        note: "osascript runs a download",
        comment_note: "osascript runs a download, in a comment",
        doc_note: "osascript runs a download, in documentation",
    },
    IntentPattern {
        weight: 10,
        note: "references the TCC permissions database directly",
        comment_note: "references the TCC permissions database directly",
        doc_note: "references the TCC permissions database directly",
    },
    IntentPattern {
        weight: 10,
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

/// Total weight and notes (patterns first, then counted names) for `hits`.
/// Patterns matched only on comment lines, or anywhere in a documentation
/// file, add at most [`COMMENT_PATTERN_CAP`].
/// Patterns in a Mach-O are capped; names count only in script/text.
fn score(hits: &Hits, ctx: &ScanContext) -> (i32, Vec<&'static str>) {
    let doc = is_documentation(ctx);
    let mut weight = 0;
    let mut notes: Vec<&'static str> = Vec::new();
    for (p, _) in PATTERNS
        .iter()
        .zip(hits.patterns.iter())
        .filter(|(_, &hit)| hit && !doc)
    {
        weight += p.weight;
        notes.push(p.note);
    }
    let mut comment_weight = 0;
    for (p, (_, &full)) in PATTERNS
        .iter()
        .zip(hits.comment_patterns.iter().zip(hits.patterns.iter()))
        .filter(|(_, (&c, &full))| (c && !full) || (doc && full))
    {
        comment_weight += p.weight;
        notes.push(if full { p.doc_note } else { p.comment_note });
    }
    weight += comment_weight.min(COMMENT_PATTERN_CAP);
    // A parsed slice, not bare magic: magic + junk + a newline still runs as a script.
    let macho_script =
        !ctx.macho().images.is_empty() && ctx.content.as_deref().is_some_and(shell_runs_as_text);
    if weight > MACHO_PATTERN_CAP && !ctx.macho().images.is_empty() && !macho_script {
        weight = MACHO_PATTERN_CAP;
    }
    // Binaries name APIs legitimately; only script/text counts names.
    let names_count = hits.markers.iter().any(|&h| h)
        && ctx.content.as_deref().is_some_and(|content| {
            matches!(classify_text(content, &ctx.path), TextClass::Text { .. })
        });
    if names_count {
        let names: Vec<&'static str> = MARKERS
            .iter()
            .zip(hits.markers.iter())
            .filter(|(_, &hit)| hit)
            .map(|(m, _)| m.note)
            .collect();
        weight += (names.len() as i32 * NAME_WEIGHT).min(NAME_FLOOR_CAP);
        notes.extend(names);
    }
    (weight, notes)
}

pub struct SuspiciousStringsRule;

impl Default for SuspiciousStringsRule {
    fn default() -> Self {
        SuspiciousStringsRule
    }
}

impl Rule for SuspiciousStringsRule {
    fn id(&self) -> &'static str {
        "suspicious-strings"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    /// Scores intent patterns and name markers. Skips SIP-protected files
    /// (§5.2, #482).
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let (hits, ok) = scan_hits(ctx).ok_or(RuleOutcome::NotApplicable)?;
        if !ok {
            ctx.mark_incomplete(self.id());
        }
        // A stream that failed partway still reported real hits from before
        // the failure — keep those rather than discard them; a failure with
        // nothing that scores is NotApplicable, not clean (a name in a binary
        // scores 0 but could have hidden a pattern).
        if !ok && score(hits, ctx).0 == 0 {
            return Err(RuleOutcome::NotApplicable);
        }

        let (weight, notes) = score(hits, ctx);
        if weight == 0 || crate::rules::helpers::sip::sip_protected(ctx) {
            return Ok(None);
        }

        let description = format!("matched {} indicator(s): {}", notes.len(), notes.join("; "));

        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight,
            description,
            category: self.category(),
        }))
    }

    /// Streams the whole file through the scan's own handle (§11.7) when it's
    /// within the streaming cap and the stream didn't fail partway —
    /// otherwise unread bytes past the 8 MiB prefix may hide a marker.
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        can_stream(ctx) && !ctx.marked_incomplete(self.id())
    }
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
