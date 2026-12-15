use super::*;

const LINE: &str = r#"{"schema_version":1,"path":"/a","score":3,"confidence":"low","completeness":"complete","signals":[],"recommendation":"no-action","engine_version":"x","evaluated_at":0}"#;

#[test]
fn skips_non_json_lines() {
    let input = format!("warning: something\n\n{LINE}\n  \nnote\n{LINE}\n");
    let rs = parse_jsonl(input.as_bytes()).unwrap();
    assert_eq!(rs.len(), 2);
    assert_eq!(rs[0].score, 3);
}

#[test]
fn skips_target_summary() {
    let summary = r#"{"schema_version":1,"target":"/d","kind":"directory","files":1}"#;
    let rs = parse_jsonl(format!("{LINE}\n{summary}\n").as_bytes()).unwrap();
    assert_eq!(rs.len(), 1);
    assert!(matches!(parse_line(summary), Ok((1, Line::Summary(_)))));
    assert!(matches!(parse_line(LINE), Ok((1, Line::Row(_)))));
}

#[test]
fn accepts_every_known_version() {
    for v in 1..=SCAN_JSON_SCHEMA_VERSION {
        let line = LINE.replace("\"schema_version\":1", &format!("\"schema_version\":{v}"));
        assert_eq!(parse_jsonl(line.as_bytes()).unwrap().len(), 1, "{v}");
    }
}

#[test]
fn rejects_newer_schema_version() {
    let newer = format!("\"schema_version\":{}", SCAN_JSON_SCHEMA_VERSION + 1);
    let bad = LINE.replace("\"schema_version\":1", &newer);
    let err = format!("{:#}", parse_jsonl(bad.as_bytes()).unwrap_err());
    assert!(err.contains("schema_version"), "{err}");
}

#[test]
fn rejects_missing_schema_version() {
    let bad = LINE.replace("\"schema_version\":1,", "");
    assert!(parse_jsonl(bad.as_bytes()).is_err());
}

#[test]
fn scan_keeps_summaries() {
    let summary = r#"{"schema_version":2,"target":"/d","kind":"directory","coverage_complete":false,"budget_limits":["max-depth"],"unreadable":["/d/x","/d/y"],"subdirs_not_entered":3,"images_not_mounted":[{"path":"/d/a.dmg"}]}"#;
    let scan = parse_scan(format!("{LINE}\n{summary}\n").as_bytes()).unwrap();
    assert_eq!(scan.results.len(), 1);
    let [t] = &scan.targets[..] else { panic!() };
    assert_eq!(t.target, "/d");
    assert_eq!(t.complete, Some(false));
    assert_eq!(t.budget_limits, ["max-depth"]);
    assert_eq!((t.unreadable, t.subdirs_not_entered), (2, 3));
    assert_eq!((t.images_not_mounted, t.mount_gaps), (1, 0));
}

#[test]
fn v1_summary_reads_singular_limit() {
    let v1 = r#"{"schema_version":1,"target":"/d","kind":"directory","coverage_complete":false,"budget_limit":"max-files"}"#;
    let t = &parse_scan(v1.as_bytes()).unwrap().targets[0];
    assert_eq!(t.budget_limits, ["max-files"]);
    let old = r#"{"schema_version":1,"target":"/d","kind":"directory","budget_limit":"max-files"}"#;
    let t = &parse_scan(old.as_bytes()).unwrap().targets[0];
    assert_eq!(t.complete, None);
    assert!(t.budget_limits.is_empty());
}

/// A v2 summary needs a boolean `coverage_complete`; v1 may omit it.
#[test]
fn v2_needs_coverage_flag() {
    for bad in [
        r#""x":1"#,
        r#""coverage_complete":null"#,
        r#""coverage_complete":"yes""#,
    ] {
        let s = format!(r#"{{"schema_version":2,"target":"/d","kind":"directory",{bad}}}"#);
        let err = format!("{:#}", parse_scan(s.as_bytes()).unwrap_err());
        assert!(
            err.contains("line 1") && err.contains("coverage_complete"),
            "{err}"
        );
    }
}

/// A count of `u64::MAX` in JSON reads without panicking (the largest count
/// on 64-bit; 0 where `usize` is narrower).
#[test]
fn max_count_read() {
    let s = r#"{"schema_version":2,"target":"/d","kind":"directory","coverage_complete":false,"subdirs_not_entered":18446744073709551615}"#;
    let t = &parse_scan(s.as_bytes()).unwrap().targets[0];
    assert_eq!(
        t.subdirs_not_entered,
        usize::try_from(u64::MAX).unwrap_or(0)
    );
}

/// `parse_jsonl` still skips a malformed summary; `parse_scan` rejects it.
#[test]
fn bad_summary_target() {
    let bad = r#"{"schema_version":2,"target":7,"kind":"directory","coverage_complete":true}"#;
    let input = format!("{LINE}\n{bad}\n");
    assert_eq!(parse_jsonl(input.as_bytes()).unwrap().len(), 1);
    let err = format!("{:#}", parse_scan(input.as_bytes()).unwrap_err());
    assert!(err.contains("line 2"), "{err}");
    assert!(err.contains("no string `target`"), "{err}");
}
