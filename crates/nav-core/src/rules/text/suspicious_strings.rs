//! `suspicious-strings` (§5.2): `dlopen`, `NSAppleScript`/`osascript`, TCC
//! database paths, Keychain APIs, curl-pipe-to-shell. A cheap cross-platform
//! substring scan, streamed past the 8 MiB prefix through the scan's own
//! file handle when truncation and file size allow it.

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::formats::textclass::{classify_text, TextClass};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::text_scan::suspicious_strings::line::shell_runs_as_text;
use crate::rules::helpers::text_scan::suspicious_strings::{
    DECODE_TO_SHELL, DOWNLOAD_TO_SHELL, LOCAL_UPLOAD, MARKERS, OSASCRIPT_DOWNLOAD, PATTERNS,
    TCC_DATABASE,
};
use crate::rules::helpers::text_scan::{can_stream, is_documentation, scan_hits, Hits};

/// Score per matched name marker in a script/text file.
pub(super) const NAME_WEIGHT: i32 = 2;

/// Cap on the combined name-marker score: names corroborate, and cannot reach
/// Notify alone (§5.2).
pub(super) const NAME_FLOOR_CAP: i32 = 5;

/// Cap on the combined intent-pattern score in a Mach-O: commands embedded
/// in a compiled program are data it may print or run, so they corroborate
/// and cannot reach Notify alone (§5.2, #191).
pub(super) const MACHO_PATTERN_CAP: i32 = crate::model::MEDIUM_SCORE_THRESHOLD - 1;

/// Cap on the combined score of patterns matched only on shell comment lines,
/// or anywhere in documentation: with every name marker they stay below
/// Notify (§5.2, #318, #325).
pub(super) const COMMENT_PATTERN_CAP: i32 =
    crate::model::MEDIUM_SCORE_THRESHOLD - 1 - NAME_FLOOR_CAP;

/// Score per intent pattern, indexed like `PATTERNS`.
const PATTERN_WEIGHTS: [i32; PATTERNS.len()] = {
    let mut w = [0; PATTERNS.len()];
    w[DOWNLOAD_TO_SHELL] = 15;
    w[DECODE_TO_SHELL] = 15;
    w[OSASCRIPT_DOWNLOAD] = 15;
    w[TCC_DATABASE] = 10;
    w[LOCAL_UPLOAD] = 10;
    let mut i = 0;
    while i < w.len() {
        assert!(w[i] > 0, "every intent pattern needs a weight");
        i += 1;
    }
    w
};

/// Total weight and notes (patterns first, then counted names) for `hits`.
/// Patterns matched only on comment lines, or anywhere in a documentation
/// file, add at most [`COMMENT_PATTERN_CAP`].
/// Patterns in a Mach-O are capped; names count only in script/text.
fn score(hits: &Hits, ctx: &ScanContext) -> (i32, Vec<&'static str>) {
    let doc = is_documentation(ctx);
    let mut weight = 0;
    let mut notes: Vec<&'static str> = Vec::new();
    for (i, p) in PATTERNS.iter().enumerate() {
        if hits.patterns[i] && !doc {
            weight += PATTERN_WEIGHTS[i];
            notes.push(p.note);
        }
    }
    let mut comment_weight = 0;
    for (i, p) in PATTERNS.iter().enumerate() {
        let (comment, full) = (hits.comment_patterns[i], hits.patterns[i]);
        if (comment && !full) || (doc && full) {
            comment_weight += PATTERN_WEIGHTS[i];
            notes.push(if full { p.doc_note } else { p.comment_note });
        }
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
