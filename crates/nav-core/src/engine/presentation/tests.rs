use super::*;
use crate::engine::target::{BudgetLimit, BudgetOutcome, TargetKind, TargetScan};
use crate::model::{
    CoverageGap, EvidenceConfidence, MatchedSignal, Recommendation, ScanCompleteness, ScanResult,
};
use crate::rules::UNINSPECTED_CONTAINER_ID;
use std::path::PathBuf;
use std::time::SystemTime;

#[test]
fn terminal_safe_replaces_controls_and_bidi() {
    let bad = [
        '\x1b', '\r', '\n', '\t', '\x7f', '\u{9b}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
        '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ];
    for c in bad {
        let s = format!("a{c}b");
        assert_eq!(terminal_safe(&s), "a\u{FFFD}b", "U+{:04X}", c as u32);
    }
}

#[test]
fn terminal_safe_keeps_ordinary_text_borrowed() {
    for s in [
        "café",
        "日本語のテキスト",
        "plain ascii /tmp/x",
        "a\u{200E}b",
    ] {
        assert!(matches!(terminal_safe(s), std::borrow::Cow::Borrowed(_)));
        assert_eq!(terminal_safe(s), s);
    }
}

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

/// A real finding reports its severity even when the result is partial.
#[test]
fn for_result_partial_high_risk_is_high_risk() {
    let result = ScanResult {
        completeness: ScanCompleteness::Partial,
        recommendation: Recommendation::NotifyAndSuggestQuarantine,
        ..sample_result()
    };
    assert_eq!(for_result(&result), HIGH_RISK);
}

/// A real finding reports its severity even when the result is partial.
#[test]
fn for_result_partial_notify_is_suspicious() {
    let result = ScanResult {
        completeness: ScanCompleteness::Partial,
        recommendation: Recommendation::Notify,
        ..sample_result()
    };
    assert_eq!(for_result(&result), SUSPICIOUS);
}

/// A partial "nothing found" result is indeterminate, not clean.
#[test]
fn for_result_partial_no_action_is_indeterminate() {
    let result = ScanResult {
        completeness: ScanCompleteness::Partial,
        recommendation: Recommendation::NoAction,
        ..sample_result()
    };
    assert_eq!(for_result(&result), INDETERMINATE);
}

/// An indeterminate "nothing found" result is indeterminate, not clean.
#[test]
fn for_result_indeterminate_no_action_is_indeterminate() {
    let result = ScanResult {
        completeness: ScanCompleteness::Indeterminate,
        recommendation: Recommendation::NoAction,
        ..sample_result()
    };
    assert_eq!(for_result(&result), INDETERMINATE);
}

/// A complete result maps each recommendation to its exit code directly.
#[test]
fn for_result_complete_maps_each_recommendation() {
    let no_action = ScanResult {
        recommendation: Recommendation::NoAction,
        ..sample_result()
    };
    let notify = ScanResult {
        recommendation: Recommendation::Notify,
        ..sample_result()
    };
    let quarantine = ScanResult {
        recommendation: Recommendation::NotifyAndSuggestQuarantine,
        ..sample_result()
    };
    assert_eq!(for_result(&no_action), CLEAN);
    assert_eq!(for_result(&notify), SUSPICIOUS);
    assert_eq!(for_result(&quarantine), HIGH_RISK);
}

#[test]
fn with_schema_version_adds_field_alongside_existing_ones() {
    let value = with_schema_version(&sample_result()).unwrap();
    assert_eq!(value["schema_version"], SCAN_JSON_SCHEMA_VERSION);
    // Original fields still present — schema_version is additive.
    assert_eq!(value["score"], 0);
}

#[test]
fn scan_result_json_parses_and_carries_schema_version() {
    let json = scan_result_json(&sample_result()).unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["schema_version"], SCAN_JSON_SCHEMA_VERSION);
    assert_eq!(value["score"], 0);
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
        for_target(&mk(BudgetOutcome::Within)),
        CLEAN,
        "a fully covered clean target exits clean"
    );
    assert_eq!(
        for_target(&mk(BudgetOutcome::Exhausted(BudgetLimit::Files.into()))),
        INDETERMINATE,
        "a target cut short by the budget is indeterminate, not clean"
    );
}

/// An unreadable subdirectory makes a target partial the same way a
/// budget ceiling does, even when every scored file was clean
/// (§11.8/§11.12).
#[test]
fn unreadable_subdirectory_makes_the_target_exit_indeterminate() {
    let scan = TargetScan {
        root: PathBuf::from("/tmp"),
        kind: TargetKind::Directory,
        primary: None,
        skipped: Vec::new(),
        unreadable: vec![PathBuf::from("/tmp/locked")],
        not_walked: Default::default(),
        results: vec![sample_result()], // complete + NoAction
        budget: BudgetOutcome::Within,
        bytes_used: 0,
    };
    assert!(!scan.coverage_complete());
    assert_eq!(for_target(&scan), INDETERMINATE);
}

/// #34: a high-risk file's exit code isn't masked by an unrelated
/// partial file in the same target.
#[test]
fn issue_34_high_risk_outranks_a_partial_sibling() {
    let high_risk = ScanResult {
        recommendation: Recommendation::NotifyAndSuggestQuarantine,
        ..sample_result()
    };
    let partial_no_action = ScanResult {
        completeness: ScanCompleteness::Partial,
        ..sample_result()
    };
    let scan = TargetScan {
        root: PathBuf::from("/tmp"),
        kind: TargetKind::Directory,
        primary: None,
        skipped: Vec::new(),
        unreadable: Vec::new(),
        not_walked: Default::default(),
        results: vec![high_risk, partial_no_action],
        budget: BudgetOutcome::Within,
        bytes_used: 0,
    };
    assert!(scan.coverage_complete());
    assert_eq!(for_target(&scan), HIGH_RISK);
}

/// A `Notify` finding outranks an unrelated partial sibling the same way.
#[test]
fn suspicious_outranks_a_partial_sibling() {
    let notify = ScanResult {
        recommendation: Recommendation::Notify,
        ..sample_result()
    };
    let partial_no_action = ScanResult {
        completeness: ScanCompleteness::Partial,
        ..sample_result()
    };
    let scan = TargetScan {
        root: PathBuf::from("/tmp"),
        kind: TargetKind::Directory,
        primary: None,
        skipped: Vec::new(),
        unreadable: Vec::new(),
        not_walked: Default::default(),
        results: vec![notify, partial_no_action],
        budget: BudgetOutcome::Within,
        bytes_used: 0,
    };
    assert_eq!(for_target(&scan), SUSPICIOUS);
}

/// Two clean-or-nothing files, one partial, is indeterminate — there's no
/// real finding to outrank the incompleteness.
#[test]
fn no_finding_and_a_partial_sibling_is_indeterminate() {
    let partial_no_action = ScanResult {
        completeness: ScanCompleteness::Partial,
        ..sample_result()
    };
    let scan = TargetScan {
        root: PathBuf::from("/tmp"),
        kind: TargetKind::Directory,
        primary: None,
        skipped: Vec::new(),
        unreadable: Vec::new(),
        not_walked: Default::default(),
        results: vec![sample_result(), partial_no_action],
        budget: BudgetOutcome::Within,
        bytes_used: 0,
    };
    assert_eq!(for_target(&scan), INDETERMINATE);
}

/// A budget-exhausted target with a complete high-risk file still exits
/// high-risk — the finding outranks "couldn't finish."
#[test]
fn budget_exhausted_with_a_high_risk_file_is_high_risk() {
    let high_risk = ScanResult {
        recommendation: Recommendation::NotifyAndSuggestQuarantine,
        ..sample_result()
    };
    let scan = TargetScan {
        root: PathBuf::from("/tmp"),
        kind: TargetKind::Directory,
        primary: None,
        skipped: Vec::new(),
        unreadable: Vec::new(),
        not_walked: Default::default(),
        results: vec![high_risk],
        budget: BudgetOutcome::Exhausted(BudgetLimit::Files.into()),
        bytes_used: 0,
    };
    assert_eq!(for_target(&scan), HIGH_RISK);
}

/// An unreadable subdirectory alongside a complete `Notify` file still
/// exits suspicious — the finding outranks "couldn't finish."
#[test]
fn unreadable_subdirectory_with_a_notify_file_is_suspicious() {
    let notify = ScanResult {
        recommendation: Recommendation::Notify,
        ..sample_result()
    };
    let scan = TargetScan {
        root: PathBuf::from("/tmp"),
        kind: TargetKind::Directory,
        primary: None,
        skipped: Vec::new(),
        unreadable: vec![PathBuf::from("/tmp/locked")],
        not_walked: Default::default(),
        results: vec![notify],
        budget: BudgetOutcome::Within,
        bytes_used: 0,
    };
    assert!(!scan.coverage_complete());
    assert_eq!(for_target(&scan), SUSPICIOUS);
}

/// A non-UTF-8 path serializes lossily instead of failing; a UTF-8 path
/// is emitted unchanged.
#[test]
fn non_utf8_path_serializes_lossily() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let mut r = sample_result();
    r.path = PathBuf::from(OsStr::from_bytes(b"/tmp/\xff\xfe"));
    let value = with_schema_version(&r).expect("serializes");
    let text = serde_json::to_string(&value).unwrap();
    let back: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(back["path"], "/tmp/\u{FFFD}\u{FFFD}");
    assert!(scan_result_json(&r).is_ok());
    assert_eq!(
        with_schema_version(&sample_result()).unwrap()["path"],
        "/tmp/sample"
    );
}

fn signal(id: &str, weight: i32, description: &str) -> MatchedSignal {
    MatchedSignal {
        id: id.to_string(),
        weight,
        description: description.to_string(),
        category: crate::model::SignalCategory::StaticSuspicion,
    }
}

fn what(id: &str, description: &str) -> String {
    short_reason(&signal(id, 10, description)).what
}

/// Real description shapes from the rules, shortened to their first clause.
#[test]
fn short_reason_real_shapes() {
    let cases = [
        (
            "suspicious-strings",
            "matched 3 indicator(s): download piped to a shell; references curl (URL transfer tool); pipes output into sh",
            "download piped to a shell",
        ),
        (
            "suspicious-strings",
            "matched 1 indicator(s): download piped to a shell, in a comment",
            "download piped to a shell, in a comment",
        ),
        (
            "installer-script-suspicious",
            "install script ./preinstall: matched 2 indicator(s): download piped to a shell; references curl (URL transfer tool)",
            "install script ./preinstall: download piped to a shell",
        ),
        (
            "installer-script-suspicious",
            "install script ./postinstall (later gzip member, not run by Installer): matched 2 indicator(s): a; b",
            "install script ./postinstall (later gzip member, not run by Installer): a",
        ),
        (
            "installer-script-suspicious",
            "distribution script: system.run launches an interpreter (bash); distribution script: matched 2 indicator(s): x; y",
            "distribution script: system.run launches an interpreter (bash)",
        ),
        (
            "zip-member-suspicious",
            "payload.zip!setup.sh: matched 5 indicator(s): download piped to a shell; references osascript",
            "payload.zip!setup.sh: download piped to a shell",
        ),
        (
            "macho-loader-anomaly",
            "loads from a writable/transient location: /tmp/evil-rpath; requests suspicious entitlement(s): x",
            "loads from a writable/transient location: /tmp/evil-rpath",
        ),
        (
            "adhoc-signed-binary",
            "binary carries a hand-applied ad-hoc signature (no identity)",
            "binary carries a hand-applied ad-hoc signature (no identity)",
        ),
        (
            "high-entropy-content",
            "base64-encoded high-entropy payload in a script/text file (entropy: 7.9 bits/byte over 2223 decoded bytes) — possible packed/encrypted stage",
            "base64-encoded high-entropy payload in a script/text file (entropy: 7.9 bits/byte over 2223 decoded bytes) — possible packed/encrypted stage",
        ),
    ];
    for (id, description, want) in cases {
        assert_eq!(what(id, description), want, "{description}");
        assert_eq!(short_reason(&signal(id, 10, description)).next, None);
    }
}

#[test]
fn parentheses_keep_their_semicolons() {
    let d = "high-entropy payload in segment __PACK (window entropy: 8.00 bits/byte over 64 KiB; segment 81920 bytes)";
    assert_eq!(what("high-entropy-content", d), d);
    assert_eq!(
        reason_clauses("a (b; c); d"),
        vec!["a (b; c)".to_string(), "d".to_string()]
    );
}

#[test]
fn matched_needs_count() {
    assert_eq!(what("x", "matched files: a; b"), "matched files: a");
    assert_eq!(
        what("x", "matched 3 indicator(s):"),
        "matched 3 indicator(s):"
    );
}

#[test]
fn clauses_keep_every_indicator() {
    assert_eq!(
        reason_clauses("matched 2 indicator(s): a; b"),
        vec!["a".to_string(), "b".to_string()]
    );
    assert_eq!(reason_clauses(""), vec![String::new()]);
}

#[test]
fn container_next_step() {
    let id = UNINSPECTED_CONTAINER_ID;
    let r = short_reason(&signal(
        id,
        0,
        "ZIP-format file not fully inspected (setup.sh: encrypted member not inspected) — extract it and scan the files",
    ));
    assert_eq!(
        r.what,
        "ZIP-format file not fully inspected (setup.sh: encrypted member not inspected)"
    );
    assert_eq!(r.next.as_deref(), Some("Extract it and scan the files."));
    let r = short_reason(&signal(
        id,
        0,
        "disk image (UDIF) not inspected — mount it read-only and scan the volume",
    ));
    assert_eq!(r.what, "disk image (UDIF) not inspected");
    assert_eq!(
        r.next.as_deref(),
        Some("Mount it read-only and scan the volume.")
    );
    let r = short_reason(&signal(
        id,
        0,
        "ZIP-format file (archive or document) over the read limit, not inspected — extract it and scan the files",
    ));
    assert_eq!(
        r.what,
        "ZIP-format file (archive or document) over the read limit, not inspected"
    );
}

#[test]
fn gap_notes_plain() {
    let gaps = vec![
        CoverageGap::Unreadable,
        CoverageGap::Truncated,
        CoverageGap::RuleNotApplicable { rule: "a".into() },
        CoverageGap::RuleNotApplicable { rule: "b".into() },
        CoverageGap::RuleIncomplete { rule: "c".into() },
        CoverageGap::NotMounted {
            reason: "--no-mount".into(),
        },
        CoverageGap::ByteBudget,
    ];
    let r = ScanResult {
        coverage_gaps: gaps,
        ..sample_result()
    };
    assert_eq!(
        gap_notes(&r),
        vec![
            "couldn't be read".to_string(),
            "only the first 8 MiB was read".to_string(),
            "disk image not mounted: --no-mount".to_string(),
            "the target byte budget ran out before this file was fully scanned (raise --max-total-bytes)".to_string(),
            "check couldn't run: a, b".to_string(),
            "check didn't finish: c".to_string(),
        ]
    );
}

/// The zero-weight container signal is the one explanation of its gap.
#[test]
fn gap_prints_once() {
    let r = ScanResult {
        coverage_gaps: vec![CoverageGap::RuleIncomplete {
            rule: UNINSPECTED_CONTAINER_ID.into(),
        }],
        signals: vec![signal(UNINSPECTED_CONTAINER_ID, 0, "x")],
        ..sample_result()
    };
    assert!(gap_notes(&r).is_empty());
    let scoring = ScanResult {
        coverage_gaps: vec![CoverageGap::RuleIncomplete {
            rule: "installer-script-suspicious".into(),
        }],
        signals: vec![signal("installer-script-suspicious", 17, "x")],
        ..sample_result()
    };
    assert!(gap_notes(&scoring).is_empty());
}
