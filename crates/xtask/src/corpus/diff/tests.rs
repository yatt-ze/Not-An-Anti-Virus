use super::*;
use crate::corpus::parse::TargetCoverage;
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
    assert!(render(&r, false).contains("no file rows"));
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

fn partial(path: &str) -> ScanResult {
    res(
        path,
        0,
        Recommendation::NoAction,
        ScanCompleteness::Partial,
        &[],
    )
}

/// Diffs `base` against `new`, then with the duplicated side's rows reversed,
/// asserting the same rendered report; returns the first.
fn both_orders(base: &[ScanResult], new: &[ScanResult], dups_in_new: bool) -> DiffReport {
    let flip = |rows: &[ScanResult]| rows.iter().rev().cloned().collect::<Vec<_>>();
    let (a, b) = if dups_in_new {
        (diff(base, new), diff(base, &flip(new)))
    } else {
        (diff(base, new), diff(&flip(base), new))
    };
    assert_eq!(render(&a, true), render(&b, true));
    a
}

#[test]
fn identical_duplicates_collapse() {
    let r = diff(&[clean("/a", 1), clean("/a", 1)], &[clean("/a", 1)]);
    assert_eq!(r.base_files, 1);
    assert_eq!(r.duplicates_base, 1);
    assert!(r.conflicts_base.is_empty());
    assert!(r.passed());
    assert!(render(&r, false).contains("warning: 1 duplicate row(s) in base"));
}

#[test]
fn completeness_conflict_fails() {
    let base = [clean("/a", 0)];
    let r = both_orders(&base, &[clean("/a", 0), partial("/a")], true);
    assert_eq!(r.conflicts_new, vec![PathBuf::from("/a")]);
    assert_eq!(r.exit_code(), ExitCode::from(REGRESSION_EXIT));
    assert!(render(&r, false).contains("FAIL: 1 path(s) with conflicting rows in new"));
    let r = both_orders(&[clean("/a", 0), partial("/a")], &base, false);
    assert_eq!(r.conflicts_base, vec![PathBuf::from("/a")]);
    assert!(!r.passed());
}

#[test]
fn score_conflict_fails() {
    let r = both_orders(&[clean("/a", 1), clean("/a", 2)], &[clean("/a", 2)], false);
    assert_eq!(r.regressions(), 0);
    assert_eq!(r.conflicts_base, vec![PathBuf::from("/a")]);
    assert_eq!(r.exit_code(), ExitCode::from(REGRESSION_EXIT));
}

#[test]
fn signal_conflict_fails() {
    let mk = |id: &str| {
        res(
            "/a",
            2,
            Recommendation::NoAction,
            ScanCompleteness::Complete,
            &[(id, 2)],
        )
    };
    let r = both_orders(&[mk("x")], &[mk("x"), mk("y")], true);
    assert_eq!(r.conflicts_new, vec![PathBuf::from("/a")]);
    assert!(!r.passed());
}

#[test]
fn mixed_group_stable() {
    let (a, b) = (clean("/a", 0), partial("/a"));
    let orders = [
        [a.clone(), a.clone(), b.clone()],
        [a.clone(), b.clone(), a.clone()],
        [b.clone(), a.clone(), a.clone()],
    ];
    let texts: Vec<_> = orders
        .iter()
        .map(|rows| {
            let r = diff(&[clean("/a", 0)], rows);
            assert_eq!(r.duplicates_new, 2);
            assert_eq!(r.conflicts_new, vec![PathBuf::from("/a")]);
            assert_eq!(r.changes[0].new.completeness, ScanCompleteness::Partial);
            render(&r, true)
        })
        .collect();
    assert!(texts.iter().all(|t| *t == texts[0]));
    assert!(texts[0].contains("warning: 2 duplicate row(s) in new"));
    let r = diff(&[clean("/a", 0)], &[a, b]);
    assert!(render(&r, false).contains("warning: 1 duplicate row(s) in new"));
}

#[test]
fn path_spelling_stable() {
    let r = both_orders(
        &[clean("/a/./b", 0), partial("/a/b")],
        &[clean("/a/b", 0)],
        false,
    );
    assert_eq!(r.conflicts_base, vec![PathBuf::from("/a/./b")]);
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

fn tc(target: &str, complete: Option<bool>) -> TargetCoverage {
    TargetCoverage {
        target: target.into(),
        complete,
        ..Default::default()
    }
}

fn depth(target: &str) -> TargetCoverage {
    TargetCoverage {
        budget_limits: vec!["max-depth".into()],
        ..tc(target, Some(false))
    }
}

fn scan_of(rows: &[ScanResult], targets: &[TargetCoverage]) -> Scan {
    Scan {
        results: rows.to_vec(),
        targets: targets.to_vec(),
    }
}

fn gate(base: &[TargetCoverage], new: &[TargetCoverage]) -> DiffReport {
    let rows = [clean("/a", 0)];
    diff_scans(&scan_of(&rows, base), &scan_of(&rows, new))
}

#[test]
fn coverage_loss_fails() {
    let r = gate(&[tc("/d", Some(true))], &[depth("/d")]);
    assert!(r.changes.is_empty());
    assert_eq!((r.targets_compared, r.coverage_lost.len()), (1, 1));
    assert!(!r.passed());
    assert_eq!(r.exit_code(), ExitCode::from(REGRESSION_EXIT));
    let text = render(&r, false);
    assert!(
        text.contains("targets: 1 compared, 1 lost coverage"),
        "{text}"
    );
    assert!(
        text.contains("complete -> partial  /d  (max-depth)"),
        "{text}"
    );
}

#[test]
fn partial_stays_partial() {
    let mut new = depth("/d");
    new.unreadable = 4;
    let r = gate(&[tc("/d", Some(false))], &[new]);
    assert_eq!(r.targets_compared, 1);
    assert!(r.coverage_lost.is_empty());
    assert!(r.passed());
}

#[test]
fn coverage_regained() {
    let r = gate(&[depth("/d")], &[tc("/d", Some(true))]);
    assert_eq!(r.coverage_regained, 1);
    assert!(r.passed());
    assert!(render(&r, false).contains("1 regained"));
}

#[test]
fn one_target_of_two_lost() {
    let base = [tc("/a", Some(true)), tc("/b", Some(true))];
    let r = gate(&base, &[tc("/a", Some(true)), depth("/b")]);
    assert_eq!(r.targets_compared, 2);
    assert_eq!(r.coverage_lost.len(), 1);
    assert_eq!(r.coverage_lost[0].target, "/b");
}

#[test]
fn duplicate_summaries_merge() {
    let base = [tc("/d", Some(true)), tc("/d", Some(true))];
    let r = gate(&base, &[tc("/d", Some(true)), depth("/d")]);
    assert_eq!(r.targets_compared, 1);
    assert_eq!(r.coverage_lost.len(), 1);
    assert_eq!(r.coverage_lost[0].causes, ["max-depth"]);
}

/// A summary-only target (no file rows) is compared; the populated target
/// keeps `base_files > 0`.
#[test]
fn zero_file_target() {
    let base = [tc("/pop", Some(true)), tc("/empty", Some(true))];
    let new = [tc("/pop", Some(true)), depth("/empty")];
    let r = gate(&base, &new);
    assert_eq!(r.base_files, 1);
    assert_eq!((r.targets_compared, r.coverage_lost.len()), (2, 1));
    assert_eq!(r.coverage_lost[0].target, "/empty");
    assert!(!r.passed());
}

#[test]
fn context_is_not_a_cause() {
    let ctx = |mut t: TargetCoverage| {
        t.skipped_resources = 2;
        t.links_and_special_not_followed = 1;
        t
    };
    let r = gate(&[ctx(tc("/d", Some(true)))], &[ctx(tc("/d", Some(true)))]);
    assert!(r.passed());
    let r = gate(&[ctx(tc("/d", Some(true)))], &[ctx(depth("/d"))]);
    assert_eq!(r.coverage_lost.len(), 1);
    let text = render(&r, false);
    assert!(
        text.contains(
            "(max-depth; context: 2 skipped resources; 1 link or special file not followed)"
        ),
        "{text}"
    );
}

#[test]
fn v1_limit_is_a_reason() {
    let mut new = tc("/d", Some(false));
    new.budget_limits = vec!["max-files".into()];
    let r = gate(&[tc("/d", Some(true))], &[new]);
    assert_eq!(r.coverage_lost.len(), 1);
    assert!(render(&r, false).contains("(max-files)"));
}

#[test]
fn missing_summaries_not_compared() {
    let r = gate(&[tc("/d", Some(false))], &[]);
    assert_eq!((r.targets_compared, r.targets_not_compared), (0, 1));
    assert!(r.passed());
    let r = gate(&[], &[depth("/d")]);
    assert_eq!((r.targets_compared, r.targets_not_compared), (0, 1));
    let r = gate(&[tc("/d", None)], &[depth("/d")]);
    assert_eq!((r.targets_compared, r.targets_not_compared), (0, 1));
    assert!(r.passed());
    let r = gate(&[], &[]);
    assert_eq!(r.targets_not_compared, 0);
    assert!(r.passed());
    assert!(render(&r, false).contains("targets: no coverage data (no target summaries)"));
}

/// Complete in base, no summary or no known coverage in new: lost.
#[test]
fn coverage_gone_fails() {
    for new in [vec![], vec![tc("/d", None)]] {
        let r = gate(&[tc("/d", Some(true))], &new);
        assert_eq!(r.coverage_lost.len(), 1);
        assert_eq!(r.coverage_lost[0].causes, ["no coverage in new"]);
        assert!(!r.passed());
        assert!(render(&r, false).contains("(no coverage in new)"));
    }
}

#[test]
fn counts_saturate() {
    let big = |n| TargetCoverage {
        unreadable: n,
        ..depth("/d")
    };
    let r = gate(&[tc("/d", Some(true))], &[big(usize::MAX), big(5)]);
    assert_eq!(r.coverage_lost.len(), 1);
    assert!(render(&r, false).contains(&format!("{} unreadable", usize::MAX)));
}

/// An empty base still fails, with its own wording, and the report still
/// names a target that lost coverage.
#[test]
fn empty_base_lists_loss() {
    let base = scan_of(&[], &[tc("/d", Some(true))]);
    let new = scan_of(&[clean("/a", 0)], &[depth("/d")]);
    let r = diff_scans(&base, &new);
    assert!(!r.passed());
    let text = render(&r, false);
    assert!(
        text.contains("FAIL: the base scan has no file rows"),
        "{text}"
    );
    assert!(!text.contains("nothing was compared"), "{text}");
    assert!(text.contains("complete -> partial  /d"), "{text}");
}

/// A targetless v1 summary (accepted by the chunk check) is skipped, not an
/// error: legacy rows still compare, and a complete base target still fails
/// when new only has that legacy summary.
#[test]
fn legacy_summary_skipped() {
    use crate::corpus::parse::parse_scan;
    let row = r#"{"schema_version":1,"path":"/d/a","score":0,"confidence":"low","completeness":"complete","signals":[],"recommendation":"no-action","engine_version":"x","evaluated_at":0}"#;
    let v1 = r#"{"schema_version":1,"kind":"directory","files":1}"#;
    let legacy = parse_scan(format!("{row}\n{v1}\n").as_bytes()).unwrap();
    assert!(legacy.targets.is_empty());
    assert!(diff_scans(&legacy, &legacy).passed());

    let row2 = row.replace("\"schema_version\":1", "\"schema_version\":2");
    let v2 = r#"{"schema_version":2,"target":"/d","kind":"directory","files":1,"coverage_complete":true}"#;
    let base = parse_scan(format!("{row2}\n{v2}\n").as_bytes()).unwrap();
    let r = diff_scans(&base, &legacy);
    assert_eq!(r.coverage_lost.len(), 1);
    assert!(!r.passed());
}
