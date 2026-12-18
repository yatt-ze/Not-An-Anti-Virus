use super::*;

fn result_with(completeness: ScanCompleteness) -> ScanResult {
    ScanResult {
        path: PathBuf::from("/tmp/example"),
        score: 78,
        confidence: EvidenceConfidence::Medium,
        completeness,
        coverage_gaps: Vec::new(),
        signals: Vec::new(),
        recommendation: Recommendation::NotifyAndSuggestQuarantine,
        engine_version: "test".to_string(),
        evaluated_at: SystemTime::UNIX_EPOCH,
    }
}

#[test]
fn only_complete_scans_are_actionable() {
    assert!(result_with(ScanCompleteness::Complete).is_actionable());
    assert!(!result_with(ScanCompleteness::Partial).is_actionable());
    assert!(!result_with(ScanCompleteness::Indeterminate).is_actionable());
}

#[test]
fn a_result_serialized_before_coverage_gaps_still_parses() {
    let json = r#"{"completeness":"complete","confidence":"high","engine_version":"0.4.0","evaluated_at":1794054322,"path":"/tmp/notes.txt","recommendation":"no-action","schema_version":1,"score":0,"signals":[]}"#;
    let result: ScanResult = serde_json::from_str(json).unwrap();
    assert!(result.coverage_gaps.is_empty());
}

#[test]
fn labels_match_json() {
    for c in ScanCompleteness::ALL {
        assert_eq!(serde_json::to_value(c).unwrap(), c.label());
    }
    for r in Recommendation::ALL {
        assert_eq!(serde_json::to_value(r).unwrap(), r.label());
    }
}

#[test]
fn all_lists_every_value() {
    // A new variant fails this match: add it to ALL as well.
    let index = |r: Recommendation| match r {
        Recommendation::NoAction => 0,
        Recommendation::Notify => 1,
        Recommendation::NotifyAndSuggestQuarantine => 2,
    };
    for (i, r) in Recommendation::ALL.into_iter().enumerate() {
        assert_eq!(index(r), i);
    }
    let index = |c: ScanCompleteness| match c {
        ScanCompleteness::Complete => 0,
        ScanCompleteness::Partial => 1,
        ScanCompleteness::Indeterminate => 2,
    };
    for (i, c) in ScanCompleteness::ALL.into_iter().enumerate() {
        assert_eq!(index(c), i);
    }
}

/// An `evaluated_at` past `SystemTime`'s range is an error, not a panic.
#[test]
fn huge_timestamp_rejected() {
    let json = r#"{"completeness":"complete","confidence":"high","engine_version":"0.4.0","evaluated_at":18446744073709551615,"path":"/a","recommendation":"no-action","schema_version":1,"score":0,"signals":[]}"#;
    let err = serde_json::from_str::<ScanResult>(json).unwrap_err();
    assert!(
        err.to_string().contains("evaluated_at out of range"),
        "{err}"
    );
}
