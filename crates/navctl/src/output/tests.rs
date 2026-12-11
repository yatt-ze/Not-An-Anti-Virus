use super::json::*;
use super::*;
use nav_core::{
    EvidenceConfidence, Recommendation, ScanCompleteness, ScanResult, SCAN_JSON_SCHEMA_VERSION,
};
use std::path::PathBuf;
use std::time::SystemTime;

fn sample_result() -> ScanResult {
    ScanResult {
        path: PathBuf::from("/tmp/sample"),
        score: 0,
        confidence: EvidenceConfidence::Low,
        completeness: ScanCompleteness::Complete,
        coverage_gaps: Vec::new(),
        signals: Vec::new(),
        recommendation: Recommendation::NoAction,
        engine_version: "test".to_string(),
        evaluated_at: SystemTime::UNIX_EPOCH,
    }
}

#[test]
fn with_schema_version_adds_field_alongside_existing_ones() {
    let value = with_schema_version(&sample_result()).unwrap();
    assert_eq!(value["schema_version"], SCAN_JSON_SCHEMA_VERSION);
    // Original fields still present — schema_version is additive.
    assert_eq!(value["score"], 0);
}

#[test]
fn multi_json_carries_schema_version() {
    let scan = TargetScan {
        root: PathBuf::from("/tmp"),
        kind: TargetKind::Directory,
        primary: None,
        skipped: Vec::new(),
        unreadable: Vec::new(),
        not_walked: Default::default(),
        results: vec![sample_result()],
        budget: nav_core::BudgetOutcome::Within,
        bytes_used: 0,
    };
    let value = multi_json(&scan, None, None).unwrap();
    assert_eq!(value["schema_version"], SCAN_JSON_SCHEMA_VERSION);
}

/// The scan summary has `files` and `kind` but no `results`.
#[test]
fn scan_summary_counts_files() {
    let mut scan = empty_scan(Vec::new());
    scan.results = vec![sample_result(), sample_result()];
    let value = scan_summary_json(&scan, None, None).unwrap();
    assert_eq!(value["files"], 2);
    assert_eq!(value["kind"], "directory");
    assert_eq!(value["schema_version"], SCAN_JSON_SCHEMA_VERSION);
    assert!(value.get("results").is_none());
}

/// A budget-exhausted target is never a clean exit, even when every file it
/// managed to scan was individually complete and clean — "couldn't finish"
/// is not "clean" at the target level (§8, §11.8/§11.12).
#[test]
fn partial_coverage_makes_the_target_exit_indeterminate() {
    let mk = |budget| TargetScan {
        root: PathBuf::from("/tmp"),
        kind: TargetKind::Directory,
        primary: None,
        skipped: Vec::new(),
        unreadable: Vec::new(),
        not_walked: Default::default(),
        results: vec![sample_result()], // complete + NoAction
        budget,
        bytes_used: 0,
    };
    assert_eq!(
        exit::for_target(&mk(BudgetOutcome::Within)),
        exit::CLEAN,
        "a fully covered clean target exits clean"
    );
    assert_eq!(
        exit::for_target(&mk(BudgetOutcome::Exhausted(BudgetLimit::Files.into()))),
        exit::INDETERMINATE,
        "a target cut short by the budget is indeterminate, not clean"
    );
}

fn empty_scan(unreadable: Vec<PathBuf>) -> TargetScan {
    TargetScan {
        root: PathBuf::from("/tmp"),
        kind: TargetKind::Directory,
        primary: None,
        skipped: Vec::new(),
        unreadable,
        not_walked: Default::default(),
        results: Vec::new(),
        budget: nav_core::BudgetOutcome::Within,
        bytes_used: 0,
    }
}

/// `multi_json` must stay safe on an empty-results scan — it backs the
/// `rules test --json` branch for a target whose only content is
/// unreadable subdirectories, which never reaches `print_rules_test_multi`
/// (whose `worst().expect(..)` would panic on empty `results`).
#[test]
fn multi_json_on_empty_results_reports_incomplete_coverage() {
    let scan = empty_scan(vec![PathBuf::from("/tmp/locked")]);
    let value = multi_json(&scan, None, None).unwrap();
    assert_eq!(value["results"], serde_json::json!([]));
    assert_eq!(value["coverage_complete"], false);
    assert_eq!(value["unreadable"], serde_json::json!(["/tmp/locked"]));
}

/// Non-UTF-8 paths in every path-bearing field give valid JSON.
#[cfg(unix)]
#[test]
fn multi_json_serializes_non_utf8_paths_lossily() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad = |s: &[u8]| PathBuf::from(OsStr::from_bytes(s));
    let mut result = sample_result();
    result.path = bad(b"/tmp/r\xff");
    let scan = TargetScan {
        root: bad(b"/tmp/root\xff"),
        kind: TargetKind::Bundle,
        primary: Some(bad(b"/tmp/root\xff/p\xfe")),
        skipped: vec![bad(b"/tmp/s\xfe")],
        unreadable: vec![bad(b"/tmp/u\xff\xfe")],
        not_walked: Default::default(),
        results: vec![result],
        budget: nav_core::BudgetOutcome::Within,
        bytes_used: 0,
    };
    let text =
        serde_json::to_string_pretty(&multi_json(&scan, None, None).expect("serializes")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["target"], "/tmp/root\u{FFFD}");
    assert_eq!(v["primary"], "/tmp/root\u{FFFD}/p\u{FFFD}");
    assert_eq!(
        v["skipped_resources"],
        serde_json::json!(["/tmp/s\u{FFFD}"])
    );
    assert_eq!(
        v["unreadable"],
        serde_json::json!(["/tmp/u\u{FFFD}\u{FFFD}"])
    );
    assert_eq!(v["results"][0]["path"], "/tmp/r\u{FFFD}");
}
#[test]
fn budget_lists_limits() {
    let mut scan = empty_scan(Vec::new());
    scan.budget = BudgetOutcome::Exhausted([BudgetLimit::TotalBytes, BudgetLimit::Files].into());
    let warning = budget_warning(&scan, &scan.root).unwrap();
    assert!(
        warning.contains("(max-files, max-total-bytes)"),
        "{warning}"
    );
}
