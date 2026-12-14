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
