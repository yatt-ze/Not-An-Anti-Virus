use super::*;
use nav_core::model::{EvidenceConfidence, Recommendation, ScanCompleteness, ScanResult};
use std::path::PathBuf;
use std::time::SystemTime;

fn file(path: &str, rec: Recommendation) -> ScanResult {
    ScanResult {
        path: path.into(),
        score: 0,
        confidence: EvidenceConfidence::Low,
        completeness: ScanCompleteness::Complete,
        coverage_gaps: vec![],
        signals: vec![],
        recommendation: rec,
        engine_version: "e".into(),
        evaluated_at: SystemTime::UNIX_EPOCH,
    }
}

fn summary(failed: &[&str]) -> Summary {
    Summary {
        files: 1,
        failed: failed.len(),
        failed_paths: failed.iter().map(PathBuf::from).collect(),
        with_stderr: 0,
    }
}

/// A failed chunk on both builds fails the gate even when the surviving
/// rows diff clean.
#[test]
fn failed_chunk_fails() {
    let rows = [file("/a", Recommendation::NoAction)];
    let report = diff::diff(&rows, &rows);
    assert!(report.passed());
    let (text, code) = finish(&report, &[summary(&["/big"]), summary(&["/big"])]);
    assert_eq!(code, ExitCode::from(2));
    assert!(text.contains("navctl (base) failed on /big\n"), "{text}");
    assert!(text.contains("navctl (new) failed on /big\n"), "{text}");
}

/// Clean summaries do not rescue a failing diff.
#[test]
fn bad_diff_fails() {
    let clean = [summary(&[]), summary(&[])];
    let base = [file("/a", Recommendation::NoAction)];
    let worse = [file("/a", Recommendation::Notify)];
    assert_eq!(
        finish(&diff::diff(&base, &worse), &clean).1,
        ExitCode::from(2)
    );
    assert_eq!(finish(&diff::diff(&base, &[]), &clean).1, ExitCode::from(2));
}

#[test]
fn clean_passes() {
    let rows = [file("/a", Recommendation::NoAction)];
    let (text, code) = finish(&diff::diff(&rows, &rows), &[summary(&[]), summary(&[])]);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(!text.contains("failed on"), "{text}");
}

/// A coverage loss alone fails the gate, with the rows identical.
#[test]
fn coverage_loss_fails() {
    let rows = vec![file("/a", Recommendation::NoAction)];
    let target = |complete| parse::TargetCoverage {
        target: "/d".into(),
        complete: Some(complete),
        ..Default::default()
    };
    let base = parse::Scan {
        results: rows.clone(),
        targets: vec![target(true)],
    };
    let new = parse::Scan {
        results: rows,
        targets: vec![target(false)],
    };
    let report = diff::diff_scans(&base, &new);
    let (text, code) = finish(&report, &[summary(&[]), summary(&[])]);
    assert_eq!(code, ExitCode::from(2));
    assert!(text.contains("complete -> partial  /d"), "{text}");
}

/// A missing root fails before the output dir (here inside it) is made.
#[test]
fn missing_root_first() {
    let tmp = crate::test_util::TempDir::new("compare-missing");
    std::fs::create_dir(tmp.path().join("ok")).unwrap();
    std::fs::write(tmp.path().join("ok/f"), "x").unwrap();
    let missing = tmp.path().join("missing");
    let args = CompareArgs {
        base: "origin/main".into(),
        out_dir: Some(missing.join("out")),
        tuning: super::super::Tuning {
            jobs: None,
            split_at: 10,
            roots: vec![tmp.path().join("ok"), missing.clone()],
        },
    };
    let err = run(args).unwrap_err();
    assert!(
        err.to_string().contains(&missing.display().to_string()),
        "{err}"
    );
    assert!(!missing.exists());
}
