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
