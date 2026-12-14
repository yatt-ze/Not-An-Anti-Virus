use super::*;
use crate::test_util::TempDir;

fn failed(paths: &[&str]) -> Summary {
    Summary {
        files: 0,
        failed: paths.len(),
        failed_paths: paths.iter().map(PathBuf::from).collect(),
        with_stderr: 0,
    }
}

#[test]
fn lines_label_by_position() {
    let text = failure_lines(&[failed(&["/a", "/b"]), failed(&["/c"])]);
    assert_eq!(
        text,
        "navctl (base) failed on /a\nnavctl (base) failed on /b\nnavctl (new) failed on /c\n"
    );
    assert_eq!(failure_lines(&[failed(&[]), failed(&[])]), "");
}

#[test]
fn clean_needs_every_build() {
    assert!(all_clean(&[failed(&[]), failed(&[])]));
    assert!(!all_clean(&[failed(&[]), failed(&["/a"])]));
    assert!(!all_clean(&[failed(&["/a"]), failed(&[])]));
}

const ROW: &str = r#"{"schema_version":1,"path":"/a","score":0}"#;
const SUMMARY_1: &str = r#"{"schema_version":1,"kind":"directory","files":1}"#;

fn outcome(code: Option<i32>, stdout: &str) -> Outcome {
    chunk_outcome(code, stdout.as_bytes())
}

fn ok(files: usize) -> Outcome {
    Outcome {
        files,
        failure: None,
    }
}

#[test]
fn exit_codes_judged() {
    assert!(outcome(Some(4), ROW).failure.is_some());
    assert!(outcome(None, ROW).failure.is_some());
    assert_eq!(outcome(Some(0), ROW), ok(1));
    assert_eq!(outcome(Some(2), &format!("{ROW}\n{SUMMARY_1}\n")), ok(1));
}

#[test]
fn no_json_fails() {
    assert!(outcome(Some(1), "").failure.is_some());
    assert!(outcome(Some(1), "error: boom\n").failure.is_some());
}

#[test]
fn malformed_json_fails() {
    assert!(outcome(Some(1), "{broken\n").failure.is_some());
    assert!(outcome(Some(0), &format!("{ROW}\n{{broken\n"))
        .failure
        .is_some());
    assert!(outcome(Some(0), &format!("{ROW}\n  {{broken\n"))
        .failure
        .is_some());
}

#[test]
fn summary_count_checked() {
    let empty = r#"{"schema_version":1,"kind":"directory","files":0}"#;
    assert_eq!(outcome(Some(3), empty), ok(0));
    let why = outcome(Some(0), SUMMARY_1).failure.unwrap();
    assert_eq!(why, "summary counts 1 files, output has 0");
    assert!(outcome(Some(0), &format!("{ROW}\n{ROW}\n{SUMMARY_1}"))
        .failure
        .is_some());
}

#[test]
fn missing_summary_accepted() {
    assert_eq!(outcome(Some(0), &format!("{ROW}\n{ROW}\n")), ok(2));
    let old = r#"{"schema_version":1,"kind":"directory"}"#;
    assert_eq!(outcome(Some(0), &format!("{ROW}\n{old}\n")), ok(1));
}

#[cfg(unix)]
mod stub {
    use super::*;
    use crate::corpus::{diff, parse};
    use std::os::unix::fs::PermissionsExt;
    use std::process::ExitCode;

    /// A `scan --json` stub: answers `--help` without budget flags and acts
    /// on the chunk's file name. `ok*`: a row. `bad*`: exit 4 when
    /// `fail_bad`, else a row. `silent*`: exit 1, no output. `broken*`:
    /// `{broken`, exit 1. `empty*`: summary only, stderr note, exit 3.
    /// `part*`: a row, a cut-off line, exit 4.
    fn stub(dir: &Path, name: &str, fail_bad: bool) -> PathBuf {
        let bad = if fail_bad { "exit 4" } else { "row; exit 0" };
        let script = format!(
            r#"#!/bin/sh
if [ "$2" = --help ]; then echo usage; exit 0; fi
for last; do :; done
row() {{
  printf '%s\n' '{{"schema_version":1,"path":"'"$last"'","score":0,"confidence":"low","completeness":"complete","signals":[],"recommendation":"no-action","engine_version":"x","evaluated_at":0}}'
}}
case "$(basename "$last")" in
  ok*) row; exit 0;;
  bad*) {bad};;
  silent*) exit 1;;
  broken*) echo '{{broken'; exit 1;;
  empty*)
    echo '{{"schema_version":1,"kind":"directory","files":0}}'
    echo 'note: empty directory' >&2
    exit 3;;
  part*) row; printf '{{"schema_version":1,"pa'; exit 4;;
esac
"#
        );
        let path = dir.join(name);
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn plan(names: &[&str]) -> Plan {
        Plan {
            chunks: names
                .iter()
                .map(|n| Chunk {
                    path: PathBuf::from("/corpus").join(n),
                    recursive: false,
                })
                .collect(),
            ..Plan::default()
        }
    }

    /// Runs base and new stubs over `names`.
    fn run_pair(base_fails: bool, new_fails: bool, names: &[&str]) -> Vec<Summary> {
        let dir = TempDir::new("scan-stub");
        let base = stub(dir.path(), "base", base_fails);
        let new = stub(dir.path(), "new", new_fails);
        let out_base = dir.path().join("base.jsonl");
        let out_new = dir.path().join("new.jsonl");
        let targets = [
            Target {
                navctl: &base,
                out: &out_base,
            },
            Target {
                navctl: &new,
                out: &out_new,
            },
        ];
        run(&targets, &plan(names), Some(1)).unwrap()
    }

    #[test]
    fn exit_four_base_only() {
        let s = run_pair(true, false, &["ok1", "bad1"]);
        assert_eq!(s[0].failed_paths, [PathBuf::from("/corpus/bad1")]);
        assert!(s[1].failed_paths.is_empty());
        assert!(!all_clean(&s));
        assert_eq!(failure_lines(&s), "navctl (base) failed on /corpus/bad1\n");
    }

    #[test]
    fn exit_four_new_only() {
        let s = run_pair(false, true, &["bad1"]);
        assert!(s[0].failed_paths.is_empty());
        assert_eq!(s[1].failed_paths, [PathBuf::from("/corpus/bad1")]);
        assert_eq!(failure_lines(&s), "navctl (new) failed on /corpus/bad1\n");
    }

    #[test]
    fn exit_four_both() {
        let s = run_pair(true, true, &["bad1", "ok1"]);
        assert_eq!(s[0].failed, 1);
        assert_eq!(s[1].failed, 1);
        assert_eq!(
            failure_lines(&s),
            "navctl (base) failed on /corpus/bad1\nnavctl (new) failed on /corpus/bad1\n"
        );
    }

    #[test]
    fn silent_exit_one() {
        let s = run_pair(false, false, &["silent1", "ok1"]);
        for side in &s {
            assert_eq!(side.failed_paths, [PathBuf::from("/corpus/silent1")]);
            assert_eq!(side.files, 1);
        }
    }

    #[test]
    fn broken_json() {
        let s = run_pair(false, false, &["broken1"]);
        assert_eq!(s[0].failed, 1);
        assert_eq!(s[1].failed, 1);
        assert_eq!(s[0].files, 0);
    }

    /// A failed chunk's complete rows and cut-off line stay out of `<out>`;
    /// the healthy chunk's row survives and the gate fails.
    #[test]
    fn failed_output_isolated() {
        let dir = TempDir::new("scan-isolate");
        let navctl = stub(dir.path(), "navctl", true);
        let (base_out, new_out) = (dir.path().join("b.jsonl"), dir.path().join("n.jsonl"));
        let targets = [
            Target {
                navctl: &navctl,
                out: &base_out,
            },
            Target {
                navctl: &navctl,
                out: &new_out,
            },
        ];
        let s = run(&targets, &plan(&["ok1", "part1"]), Some(1)).unwrap();
        let (base, new) = (
            parse::load(&base_out).unwrap(),
            parse::load(&new_out).unwrap(),
        );
        for rows in [&base, &new] {
            let paths: Vec<_> = rows.iter().map(|r| r.path.clone()).collect();
            assert_eq!(paths, [PathBuf::from("/corpus/ok1")]);
        }
        for out in [&base_out, &new_out] {
            let err = std::fs::read_to_string(format!("{}.err", out.display())).unwrap();
            assert!(
                err.contains("path: /corpus/part1\nexit: 4\nwhy: exit code"),
                "{err}"
            );
        }
        let (text, code) = crate::corpus::compare::finish(&diff::diff(&base, &new), &s);
        assert_eq!(code, ExitCode::from(2));
        assert!(
            text.contains("navctl (base) failed on /corpus/part1\n"),
            "{text}"
        );
        assert!(
            text.contains("navctl (new) failed on /corpus/part1\n"),
            "{text}"
        );
    }

    #[test]
    fn empty_directory() {
        let s = run_pair(false, false, &["empty1"]);
        for side in &s {
            assert_eq!((side.files, side.failed, side.with_stderr), (0, 0, 1));
        }
        assert!(all_clean(&s));
    }
}
