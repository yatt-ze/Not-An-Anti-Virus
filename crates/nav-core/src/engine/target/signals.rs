//! Applying the bundle-level findings to the members they attach to.

use std::path::Path;

use crate::engine::bundle_signals::{self, Finding, Member, MemberFacts};
use crate::engine::evaluate::score_signals;
use crate::model::{CoverageGap, EvidenceConfidence, ScanCompleteness, ScanResult};

/// Append the §5.8 bundle-level findings to the members they attach to and
/// rescore those members. A finding that could not be checked becomes a
/// coverage gap, so the member is no longer `Complete`.
pub(super) fn apply_bundle_signals(
    results: &mut [ScanResult],
    facts: Vec<MemberFacts>,
    root: &Path,
    main: Option<&Path>,
) {
    let members: Vec<Member> = results
        .iter()
        .zip(facts)
        .map(|(r, facts)| Member {
            rel: r.path.strip_prefix(root).unwrap_or(&r.path).to_path_buf(),
            facts,
        })
        .collect();
    let main_idx = main.and_then(|m| results.iter().position(|r| r.path == m));
    for (i, finding) in bundle_signals::findings(&members, main_idx) {
        let result = &mut results[i];
        match finding {
            Finding::Signal(signal) => {
                if result.signals.iter().any(|s| s.id == signal.id) {
                    continue;
                }
                result.signals.push(signal);
                (result.score, result.recommendation) = score_signals(&result.signals);
            }
            Finding::NotApplicable(rule) => add_rule_gap(result, rule),
        }
    }
}

/// Record `rule` as not applicable on `result` (once) and lower it from `Complete`.
pub(super) fn add_rule_gap(result: &mut ScanResult, rule: &str) {
    let gap = CoverageGap::RuleNotApplicable { rule: rule.into() };
    if !result.coverage_gaps.contains(&gap) {
        result.coverage_gaps.push(gap);
    }
    if result.completeness == ScanCompleteness::Complete {
        result.completeness = ScanCompleteness::Partial;
        result.confidence = EvidenceConfidence::Medium;
    }
}

/// An unread Info.plist leaves the main executable a guess, so the signer
/// rule couldn't judge it (§11.8). The gap goes on the Info.plist's result,
/// else the guessed main's, else the first member's (a symlinked plist is
/// never scanned).
pub(super) fn flag_guessed_main(results: &mut [ScanResult], root: &Path, main: Option<&Path>) {
    let plist = root.join("Contents/Info.plist");
    let hit = results
        .iter()
        .position(|r| r.path == plist)
        .or_else(|| main.and_then(|m| results.iter().position(|r| r.path == m)))
        .or((!results.is_empty()).then_some(0));
    if let Some(i) = hit {
        add_rule_gap(&mut results[i], bundle_signals::MISMATCH_ID);
    }
}
