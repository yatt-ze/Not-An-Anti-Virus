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

#[cfg(unix)]
mod stub {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A `scan --json` stub: answers `--help` without budget flags, prints a
    /// valid row for chunks named `ok*`, and for `bad*` chunks exits 4 when
    /// `fail_bad` (otherwise prints a row).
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
}
