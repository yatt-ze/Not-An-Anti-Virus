use super::*;
use nav_core::model::{EvidenceConfidence, MatchedSignal, SignalCategory};
use std::time::SystemTime;

fn sig(id: &str, weight: i32) -> MatchedSignal {
    MatchedSignal {
        id: id.into(),
        weight,
        description: format!("desc {weight}"),
        category: SignalCategory::Informational,
    }
}

fn res(
    path: &str,
    score: i32,
    rec: Recommendation,
    comp: ScanCompleteness,
    signals: &[(&str, i32)],
) -> ScanResult {
    ScanResult {
        path: path.into(),
        score,
        confidence: EvidenceConfidence::Low,
        completeness: comp,
        coverage_gaps: vec![],
        signals: signals.iter().map(|(i, w)| sig(i, *w)).collect(),
        recommendation: rec,
        engine_version: "e".into(),
        evaluated_at: SystemTime::UNIX_EPOCH,
    }
}

fn clean(path: &str, score: i32) -> ScanResult {
    res(
        path,
        score,
        Recommendation::NoAction,
        ScanCompleteness::Complete,
        &[],
    )
}

#[test]
fn unchanged_ignores_metadata() {
    let a = clean("/a", 1);
    let mut b = clean("/a", 1);
    b.engine_version = "other".into();
    b.evaluated_at = SystemTime::now();
    let r = diff(&[a], &[b]);
    assert!(r.changes.is_empty());
    assert_eq!(r.regressions(), 0);
    assert_eq!(r.exit_code(), ExitCode::SUCCESS);
}

#[test]
fn score_change_is_listed_but_not_a_regression() {
    let r = diff(&[clean("/a", 1)], &[clean("/a", 4)]);
    assert_eq!(r.changes.len(), 1);
    assert_eq!(r.regressions(), 0);
    assert_eq!(r.exit_code(), ExitCode::SUCCESS);
}

#[test]
fn worse_recommendation_is_a_regression() {
    let n = res(
        "/a",
        12,
        Recommendation::Notify,
        ScanCompleteness::Complete,
        &[],
    );
    let r = diff(&[clean("/a", 1)], &[n]);
    assert_eq!(r.regressions(), 1);
    assert_eq!(r.exit_code(), ExitCode::from(REGRESSION_EXIT));
    assert_eq!(r.rec_counts[1], (0, 1));
}

#[test]
fn improved_recommendation_is_not_a_regression() {
    let b = res(
        "/a",
        12,
        Recommendation::Notify,
        ScanCompleteness::Complete,
        &[],
    );
    let r = diff(&[b], &[clean("/a", 1)]);
    assert_eq!(r.changes.len(), 1);
    assert_eq!(r.regressions(), 0);
}

#[test]
fn new_only_notify_is_a_regression_but_new_only_clean_is_not() {
    let n = res(
        "/n",
        12,
        Recommendation::Notify,
        ScanCompleteness::Complete,
        &[],
    );
    let r = diff(&[], &[n, clean("/c", 0)]);
    assert_eq!(r.only_new, 2);
    assert_eq!(r.changes.len(), 1);
    assert_eq!(r.regressions(), 1);
    assert!(render(&r, false).contains("(absent)"));
}

#[test]
fn only_in_base_fails_the_gate() {
    let r = diff(
        &[clean("/gone", 0), clean("/kept", 0)],
        &[clean("/kept", 0)],
    );
    assert_eq!(r.only_base, vec![PathBuf::from("/gone")]);
    assert_eq!(r.regressions(), 0);
    assert_eq!(r.exit_code(), ExitCode::from(REGRESSION_EXIT));
    assert!(render(&r, false).contains("missing from new: 1"));
}

#[test]
fn completeness_change_is_detected_and_ranked_worse() {
    let n = res(
        "/a",
        1,
        Recommendation::NoAction,
        ScanCompleteness::Partial,
        &[],
    );
    let r = diff(&[clean("/a", 1)], &[n]);
    assert_eq!(r.changes.len(), 1);
    assert!(r.changes[0].comp_worse);
    assert_eq!(r.regressions(), 1);
    assert!(!r.passed());
    assert_eq!(r.comp_counts[1], (0, 1));
}

#[test]
fn empty_base_fails_the_gate() {
    let r = diff(&[], &[]);
    assert!(!r.passed());
    assert!(render(&r, false).contains("no files"));
}

#[test]
fn signal_set_change_with_same_score() {
    let mk = |sigs: &[(&str, i32)]| {
        res(
            "/a",
            5,
            Recommendation::NoAction,
            ScanCompleteness::Complete,
            sigs,
        )
    };
    let r = diff(&[mk(&[("x", 2), ("y", 3)])], &[mk(&[("x", 3), ("z", 2)])]);
    assert_eq!(r.changes.len(), 1);
    assert_eq!(r.rule_rows, vec![("y".into(), 1, 0), ("z".into(), 0, 1)]);
    // Order of signals must not matter.
    let r = diff(&[mk(&[("x", 2), ("y", 3)])], &[mk(&[("y", 3), ("x", 2)])]);
    assert!(r.changes.is_empty());
}

#[test]
fn duplicate_paths_keep_last_and_warn() {
    let r = diff(&[clean("/a", 1), clean("/a", 2)], &[clean("/a", 2)]);
    assert_eq!(r.base_files, 1);
    assert_eq!(r.duplicates_base, 1);
    assert!(r.changes.is_empty());
    assert!(render(&r, false).contains("duplicate"));
}

#[test]
fn changes_sorted_worst_first_and_capped() {
    let notify = res(
        "/z",
        12,
        Recommendation::Notify,
        ScanCompleteness::Complete,
        &[],
    );
    let base: Vec<_> = (0..300).map(|i| clean(&format!("/f{i:03}"), 0)).collect();
    let mut new: Vec<_> = (0..300).map(|i| clean(&format!("/f{i:03}"), 1)).collect();
    new.push(notify);
    let r = diff(&base, &new);
    assert_eq!(r.changes[0].path, PathBuf::from("/z"));
    let capped = render(&r, false);
    assert!(capped.contains("more (use --all)"));
    assert!(!render(&r, true).contains("more (use --all)"));
}
