//! The rule API: the [`Rule`] trait and running a ruleset over one context
//! into a `ScanResult` (§2.1, §5).

use std::collections::HashSet;
use std::time::SystemTime;

use crate::engine::context::{MemberLabel, ScanContext};
use crate::model::{
    CoverageGap, EvidenceConfidence, MatchedSignal, Recommendation, ScanCompleteness, ScanResult,
    SignalCategory, HIGH_SCORE_THRESHOLD, MEDIUM_SCORE_THRESHOLD,
};

pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// What a rule reports: never a bare bool, so "didn't fire" and "couldn't be
/// evaluated" stay apart (§10, §11.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOutcome {
    /// The rule fired: `true` if it contributed a signal, `false` if it ran
    /// cleanly and found nothing.
    Evaluated(bool),
    /// The rule couldn't be evaluated here (macOS-only check on Linux,
    /// unreadable file, …). Must degrade `ScanCompleteness`, not silently pass.
    NotApplicable,
}

pub trait Rule: Send + Sync {
    /// Stable id, used in output and by the false-positive harness.
    fn id(&self) -> &'static str;

    fn category(&self) -> SignalCategory;

    /// Evaluate against the given context. Implementations return
    /// `Ok(Some(signal))` when the rule matched, `Ok(None)` when it ran but
    /// found nothing, and `Err(RuleOutcome::NotApplicable)` when the rule
    /// itself couldn't run here. A rule that matched but could not cover
    /// everything returns `Ok(Some(signal))` and calls
    /// `ctx.mark_incomplete(self.id())`; with nothing matched it returns
    /// `Err(NotApplicable)` as before.
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome>;

    /// True only when this rule's result for `ctx` doesn't depend on bytes
    /// past `ctx.content` — it doesn't read content, or it read what it
    /// needed itself (`read_at`/`for_each_window`). A failed read must
    /// return `NotApplicable` or be recorded with
    /// `ScanContext::mark_incomplete` so this returns `false`; it is
    /// called after `evaluate`. Only consulted when `ctx` is truncated; the
    /// default keeps "truncated ⇒ Partial" (§5.5).
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        false
    }
}

/// Scan bytes extracted from inside a container, without writing them anywhere.
/// See [`ScanContext::from_member`].
pub fn scan_embedded_bytes(
    label: MemberLabel,
    content: Vec<u8>,
    truncated: bool,
    rules: &[Box<dyn Rule>],
) -> ScanResult {
    scan_context(&ScanContext::from_member(label, content, truncated), rules)
}

/// Run a ruleset against an already-built context. The single place a
/// `ScanResult` is assembled, whatever the bytes came from.
pub fn scan_context(ctx: &ScanContext, rules: &[Box<dyn Rule>]) -> ScanResult {
    let mut signals: Vec<MatchedSignal> = Vec::new();
    let mut not_applicable_count = 0usize;
    let mut evaluated_count = 0usize;
    let mut marked_evaluated_count = 0usize;
    let mut truncation_uncovered = false;
    let mut not_applicable_rules: Vec<&'static str> = Vec::new();

    for rule in rules {
        let outcome = rule.evaluate(ctx);
        // Counted for confidence only when the rule also returned `Ok`; one
        // that marked itself and returned NotApplicable is already counted.
        if outcome.is_ok() && ctx.marked_incomplete(rule.id()) {
            marked_evaluated_count += 1;
        }
        match outcome {
            Ok(Some(signal)) => {
                evaluated_count += 1;
                signals.push(signal);
                if ctx.truncated && !rule.covers_truncation(ctx) {
                    truncation_uncovered = true;
                }
            }
            Ok(None) => {
                evaluated_count += 1;
                if ctx.truncated && !rule.covers_truncation(ctx) {
                    truncation_uncovered = true;
                }
            }
            Err(RuleOutcome::NotApplicable) => {
                not_applicable_count += 1;
                // A rule that also marked itself is reported once, as incomplete.
                if !ctx.marked_incomplete(rule.id()) {
                    not_applicable_rules.push(rule.id());
                }
            }
            Err(RuleOutcome::Evaluated(_)) => {
                // Rules never return this from `evaluate`; handle defensively.
                evaluated_count += 1;
                if ctx.truncated && !rule.covers_truncation(ctx) {
                    truncation_uncovered = true;
                }
            }
        }
    }

    // Truncation degrades completeness unless every rule that ran covers it
    // (§5.5) — a rule that didn't opt in via `covers_truncation` may have
    // missed something in the unread bytes.
    let coverage_gaps = if !ctx.readable() {
        vec![CoverageGap::Unreadable]
    } else {
        let mut gaps: Vec<CoverageGap> = not_applicable_rules
            .into_iter()
            .map(|rule| CoverageGap::RuleNotApplicable { rule: rule.into() })
            .collect();
        gaps.extend(
            ctx.incomplete_rules()
                .into_iter()
                .map(|rule| CoverageGap::RuleIncomplete { rule: rule.into() }),
        );
        if truncation_uncovered || (ctx.truncated && evaluated_count == 0) {
            gaps.push(CoverageGap::Truncated);
        }
        if ctx.allowance_hit() {
            gaps.push(CoverageGap::ByteBudget);
        }
        gaps
    };
    let completeness = if !ctx.readable() {
        ScanCompleteness::Indeterminate
    } else if coverage_gaps.is_empty() {
        ScanCompleteness::Complete
    } else {
        ScanCompleteness::Partial
    };

    let (score, recommendation) = score_signals(&signals);

    // A rule that evaluated but was marked incomplete counts like one that
    // couldn't run.
    let confidence = confidence_for(
        &completeness,
        evaluated_count,
        not_applicable_count.saturating_add(marked_evaluated_count),
    );

    ScanResult {
        path: ctx.path.clone(),
        score,
        confidence,
        completeness,
        coverage_gaps,
        signals,
        recommendation,
        engine_version: ENGINE_VERSION.to_string(),
        evaluated_at: SystemTime::now(),
    }
}

/// Score and recommendation for a set of signals: the one place both are
/// derived, so a signal added after the scan scores like one found during it.
pub(crate) fn score_signals(signals: &[MatchedSignal]) -> (i32, Recommendation) {
    let score: i32 = signals.iter().map(|s| s.weight).sum();
    let categories: HashSet<SignalCategory> = signals
        .iter()
        .filter(|s| s.category != SignalCategory::Informational)
        .map(|s| s.category)
        .collect();
    (score, classify(score, categories.len()))
}

/// The §5.1 scoring invariant: a high-severity recommendation needs signals
/// from >= 2 non-informational categories. A high score from one category is
/// capped at "medium".
fn classify(score: i32, distinct_categories: usize) -> Recommendation {
    if score >= HIGH_SCORE_THRESHOLD {
        if distinct_categories >= 2 {
            Recommendation::NotifyAndSuggestQuarantine
        } else {
            Recommendation::Notify
        }
    } else if score >= MEDIUM_SCORE_THRESHOLD {
        Recommendation::Notify
    } else {
        Recommendation::NoAction
    }
}

fn confidence_for(
    completeness: &ScanCompleteness,
    evaluated_count: usize,
    not_applicable_count: usize,
) -> EvidenceConfidence {
    match completeness {
        ScanCompleteness::Indeterminate => EvidenceConfidence::Low,
        ScanCompleteness::Partial => {
            // Some rules didn't run (macOS-only checks off-platform, an FDA
            // gap — §10), but the ones that did had real evidence.
            if evaluated_count >= not_applicable_count {
                EvidenceConfidence::Medium
            } else {
                EvidenceConfidence::Low
            }
        }
        ScanCompleteness::Complete => EvidenceConfidence::High,
    }
}

#[cfg(test)]
mod tests;
