use super::*;
use crate::test_util::TempDir;
use nav_core::SCAN_JSON_SCHEMA_VERSION;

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

const ROW: &str = r#"{"schema_version":1,"path":"/a","score":0,"confidence":"low","completeness":"complete","signals":[],"recommendation":"no-action","engine_version":"x","evaluated_at":0}"#;
const SUMMARY_1: &str = r#"{"schema_version":1,"kind":"directory","files":1}"#;

fn outcome(code: Option<i32>, stdout: &str) -> Outcome {
    chunk_outcome(code, Path::new("/a"), false, stdout.as_bytes())
}

/// [`outcome`] for a directory or bundle target.
fn folder_outcome(stdout: &str) -> Outcome {
    chunk_outcome(Some(0), Path::new("/a"), true, stdout.as_bytes())
}

/// [`ROW`] at schema version 2.
fn row_v2() -> String {
    ROW.replace("\"schema_version\":1", "\"schema_version\":2")
}

fn why(o: Outcome) -> String {
    o.failure.unwrap_or_default()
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

const SUMMARY_2: &str =
    r#"{"schema_version":2,"target":"/a","kind":"directory","coverage_complete":true,"files":1}"#;

#[test]
fn v2_folder_needs_summary() {
    let rows = format!("{}\n{}\n", row_v2(), row_v2());
    assert_eq!(why(folder_outcome(&rows)), "no target summary");
    assert_eq!(why(outcome(Some(0), &rows)), "no target summary");
    let v1 = format!("{ROW}\n{ROW}\n");
    assert_eq!(folder_outcome(&v1), ok(2));
}

#[test]
fn v2_file_row_ok() {
    assert_eq!(outcome(Some(0), &row_v2()), ok(1));
    assert!(folder_outcome(&row_v2()).failure.is_some());
}

#[test]
fn v2_summary_ok() {
    let s = format!("{}\n{SUMMARY_2}\n", row_v2());
    assert_eq!(folder_outcome(&s), ok(1));
    let empty =
        r#"{"schema_version":2,"target":"/a","kind":"bundle","coverage_complete":true,"files":0}"#;
    assert_eq!(folder_outcome(empty), ok(0));
}

#[test]
fn v2_summary_strict() {
    let row = row_v2();
    let no_files =
        r#"{"schema_version":2,"target":"/a","kind":"directory","coverage_complete":true}"#;
    assert!(why(folder_outcome(&format!("{row}\n{no_files}"))).contains("no files"));
    let volume =
        r#"{"schema_version":2,"target":"/a","kind":"volume","coverage_complete":true,"files":1}"#;
    let bad = why(folder_outcome(&format!("{row}\n{volume}")));
    assert_eq!(bad, "invalid target summary");
    let text = r#"{"schema_version":2,"target":"/a","kind":"directory","coverage_complete":true,"files":"1"}"#;
    assert!(why(folder_outcome(&format!("{row}\n{text}"))).contains("summary counts \"1\" files"));
}

/// A v2 summary must carry a boolean `coverage_complete` and the chunk's
/// own `target` (#591, #613).
#[test]
fn v2_summary_coverage_target() {
    let row = row_v2();
    for bad in [
        r#""x":1"#,
        r#""coverage_complete":null"#,
        r#""coverage_complete":"yes""#,
    ] {
        let s =
            format!(r#"{{"schema_version":2,"target":"/a","kind":"directory",{bad},"files":1}}"#);
        let why = why(folder_outcome(&format!("{row}\n{s}")));
        assert_eq!(why, "invalid target summary", "{bad}");
    }
    let other = SUMMARY_2.replace("\"/a\"", "\"/other\"");
    let why = why(folder_outcome(&format!("{row}\n{other}")));
    assert_eq!(why, "summary names target /other, not the chunk");
    let none = SUMMARY_2.replace(r#""target":"/a","#, "");
    assert!(folder_outcome(&format!("{row}\n{none}")).failure.is_some());
}

#[test]
fn output_after_summary() {
    let after = format!("{SUMMARY_1}\n{ROW}\n");
    assert!(why(outcome(Some(0), &after)).contains("after"));
}

#[test]
fn bad_rows_fail() {
    let thin = r#"{"schema_version":2,"path":"/a"}"#;
    assert!(why(outcome(Some(0), thin)).contains("not a ScanResult"));
    let newer = format!("\"schema_version\":{}", SCAN_JSON_SCHEMA_VERSION + 1);
    let row = ROW.replace("\"schema_version\":1", &newer);
    assert!(why(outcome(Some(0), &row)).contains("schema_version"));
}

#[test]
fn member_row_needs_summary() {
    let member = row_v2().replace("\"/a\"", "\"/a!x\"");
    assert_eq!(why(outcome(Some(0), &member)), "no target summary");
    let summary = r#"{"schema_version":2,"target":"/a","kind":"disk-image","coverage_complete":true,"files":1}"#;
    assert_eq!(outcome(Some(0), &format!("{member}\n{summary}")), ok(1));
}

#[test]
fn mixed_versions_fail() {
    let mixed = format!("{}\n{ROW}\n", row_v2());
    assert!(why(outcome(Some(0), &mixed)).contains("schema_version 1 after 2"));
}

#[test]
fn bad_utf8_fails() {
    let mut bytes = format!("{ROW}\n").into_bytes();
    bytes.extend(b"{\"a\":\"\xff\"}\n");
    assert!(chunk_outcome(Some(0), Path::new("/a"), false, &bytes)
        .failure
        .is_some());
    // Invalid bytes on a line that is not an object still abort the reader.
    let mut bytes = format!("{ROW}\n").into_bytes();
    bytes.extend(b"note \xff\n");
    let why = chunk_outcome(Some(0), Path::new("/a"), false, &bytes).failure;
    assert_eq!(why.as_deref(), Some("output is not UTF-8"));
}

#[test]
fn unicode_space_object() {
    let broken = format!("{ROW}\n\u{3000}{{broken\n");
    assert!(outcome(Some(0), &broken).failure.is_some());
    let nbsp = format!("{ROW}\n\u{a0}{{broken\n");
    assert!(outcome(Some(0), &nbsp).failure.is_some());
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
    /// `part*`: a row, a cut-off line, exit 4. `trunc*`, `flat*`, `file*`: a
    /// v2 row and no summary. `thin*`: a v2 object missing `ScanResult`
    /// fields. `newer*`: a row of an unsupported schema version. `utf8*`: a
    /// row, then an invalid byte. `image*`: a v2 `image!m` member row and no
    /// summary. `named*`: a v2 row and summary, naming `/other` (partial) when
    /// `fail_bad`. `huge*`: a row whose timestamp overflows `SystemTime`.
    fn stub(dir: &Path, name: &str, fail_bad: bool) -> PathBuf {
        let bad = if fail_bad { "exit 4" } else { "row; exit 0" };
        let named = if fail_bad { "other" } else { "$last" };
        let complete = !fail_bad;
        let script = format!(
            r#"#!/bin/sh
if [ "$2" = --help ]; then echo usage; exit 0; fi
for last; do :; done
row_v2() {{ row | sed 's/"schema_version":1/"schema_version":2/'; }}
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
  trunc*|flat*|file*) row | sed 's/"schema_version":1/"schema_version":2/'; exit 0;;
  thin*) echo '{{"schema_version":2,"path":"/x"}}'; exit 0;;
  newer*) row | sed 's/"schema_version":1/"schema_version":99/'; exit 0;;
  utf8*) row; printf '\377\n'; exit 0;;
  image*) row | sed -e 's/"schema_version":1/"schema_version":2/' -e 's/","score/!m","score/'; exit 0;;
  named*) row_v2; printf '%s\n' '{{"schema_version":2,"target":"'"{named}"'","kind":"directory","coverage_complete":{complete},"files":1}}'; exit 0;;
  huge*) row | sed 's/"evaluated_at":0/"evaluated_at":18446744073709551615/'; exit 0;;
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

    /// A plan over real paths in `root`: `file*` names are regular files, the
    /// rest directories (`image*`, `huge*` files too); `flat*` ones are not
    /// recursive.
    fn plan_in(root: &Path, names: &[&str]) -> Plan {
        std::fs::create_dir_all(root).unwrap();
        let chunk = |n: &&str| {
            let path = root.join(n);
            if ["file", "image", "huge"].iter().any(|p| n.starts_with(p)) {
                std::fs::write(&path, "x").unwrap();
            } else {
                std::fs::create_dir_all(&path).unwrap();
            }
            Chunk {
                path,
                recursive: !n.starts_with("flat"),
            }
        };
        Plan {
            chunks: names.iter().map(chunk).collect(),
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

    /// `<out>.err` lands beside `out`, not in the directory spelt with U+FFFD.
    #[cfg(target_os = "linux")]
    #[test]
    fn err_bytes_path() {
        use std::os::unix::ffi::OsStrExt;
        let t = TempDir::new("err-bytes");
        let navctl = stub(t.path(), "navctl", false);
        let real = t.path().join(std::ffi::OsStr::from_bytes(b"o\xff"));
        std::fs::create_dir(&real).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let sibling = t.path().join("o\u{FFFD}");
        std::fs::create_dir(&sibling).unwrap();
        for (dir, name) in [(&real, "a.jsonl"), (&link, "b.jsonl")] {
            let err = format!("{name}.err");
            std::fs::write(sibling.join(&err), "keep").unwrap();
            let target = Target {
                navctl: &navctl,
                out: &dir.join(name),
            };
            run(&[target], &plan(&["empty"]), Some(1)).unwrap();
            let written = std::fs::read_to_string(real.join(&err)).unwrap();
            assert!(written.contains("note: empty directory"), "{written}");
            let kept = std::fs::read_to_string(sibling.join(&err)).unwrap();
            assert_eq!(kept, "keep");
        }
    }

    /// Holds `path` open for writing for 100 ms, so on Linux an exec of it
    /// hits ETXTBSY first (#616); returns the thread releasing it.
    fn hold_busy(path: &Path) -> std::thread::JoinHandle<()> {
        let writer = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            drop(writer);
        })
    }

    #[test]
    fn busy_help_retried() {
        let dir = TempDir::new("scan-busy-help");
        // Advertises the budget flags, so a swallowed spawn error (no flags)
        // can't pass for a recovered one.
        let navctl = dir.path().join("navctl");
        std::fs::write(&navctl, "#!/bin/sh\necho '--max-files --max-total-bytes'\n").unwrap();
        std::fs::set_permissions(&navctl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let release = hold_busy(&navctl);
        let args = unlimited_budget_args(&navctl);
        release.join().unwrap();
        assert_eq!(args.unwrap()[0], "--max-files");
    }

    #[test]
    fn busy_chunk_retried() {
        let dir = TempDir::new("scan-busy-chunk");
        let navctl = stub(dir.path(), "navctl", false);
        let out = dir.path().join("out.jsonl");
        let err_path = dir.path().join("out.jsonl.err");
        let sink = Mutex::new(Sink {
            out: BufWriter::new(File::create(&out).unwrap()),
            err: BufWriter::new(File::create(&err_path).unwrap()),
            err_path,
            summary: Summary::default(),
        });
        let chunk = Chunk {
            path: dir.path().join("ok1"),
            recursive: false,
        };
        let release = hold_busy(&navctl);
        let ran = run_chunk(&navctl, &[], false, &chunk, &sink);
        release.join().unwrap();
        ran.unwrap();
        let mut sink = sink.into_inner().unwrap();
        sink.out.flush().unwrap();
        assert_eq!(sink.summary.files, 1);
        assert!(sink.summary.failed_paths.is_empty());
        assert_eq!(std::fs::read_to_string(&out).unwrap().lines().count(), 1);
    }

    /// A summary naming another target fails its chunk even when the rows
    /// agree, so a coverage loss cannot hide behind a mismatched target (#613).
    #[test]
    fn wrong_summary_target() {
        let s = run_pair(false, true, &["named1"]);
        assert!(s[0].failed_paths.is_empty());
        assert_eq!(s[1].failed_paths, [PathBuf::from("/corpus/named1")]);
        let rows = parse::parse_jsonl(ROW.as_bytes()).unwrap();
        assert!(diff::diff(&rows, &rows).passed());
        let (text, code) = crate::corpus::compare::finish(&diff::diff(&rows, &rows), &s);
        assert_eq!(code, ExitCode::from(2));
        assert!(
            text.contains("navctl (new) failed on /corpus/named1\n"),
            "{text}"
        );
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

    /// Runs one stub on both sides over real chunks; returns the root, the
    /// summaries, both outputs and the gate text and code.
    fn run_loss(names: &[&str]) -> (PathBuf, Vec<Summary>, Vec<Vec<PathBuf>>, String, ExitCode) {
        let dir = TempDir::new("scan-loss");
        let navctl = stub(dir.path(), "navctl", false);
        let root = dir.path().join("corpus");
        let (b, n) = (dir.path().join("b.jsonl"), dir.path().join("n.jsonl"));
        let targets = [
            Target {
                navctl: &navctl,
                out: &b,
            },
            Target {
                navctl: &navctl,
                out: &n,
            },
        ];
        let s = run(&targets, &plan_in(&root, names), Some(1)).unwrap();
        let load = |p: &Path| parse::load(p).unwrap();
        let (base, new) = (load(&b), load(&n));
        let paths = |rows: &[nav_core::model::ScanResult]| -> Vec<PathBuf> {
            rows.iter().map(|r| r.path.clone()).collect()
        };
        let kept = vec![paths(&base), paths(&new)];
        let (text, code) = crate::corpus::compare::finish(&diff::diff(&base, &new), &s);
        (root, s, kept, text, code)
    }

    /// Output both builds lost the same way still fails the gate, and stays
    /// out of `<out>`.
    #[test]
    fn same_loss_both_sides() {
        let names = [
            "ok1", "trunc1", "thin1", "flat1", "newer1", "utf8_1", "image1", "huge1",
        ];
        let (root, s, kept, text, code) = run_loss(&names);
        assert_eq!(code, ExitCode::from(2));
        for (side, label) in [("base", 0), ("new", 1)] {
            assert_eq!(kept[label], [root.join("ok1")]);
            assert_eq!(s[label].failed, 7);
            for name in &names[1..] {
                let line = format!("navctl ({side}) failed on {}\n", root.join(name).display());
                assert!(text.contains(&line), "{text}");
            }
        }
    }

    /// A recursive regular file prints one row and no summary: not a loss.
    #[test]
    fn file_chunk_ok() {
        let (root, s, kept, _, code) = run_loss(&["file1"]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(s.iter().all(|x| x.failed == 0 && x.files == 1));
        assert_eq!(kept[0], [root.join("file1")]);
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

/// Calls `retry_etxtbsy` with a closure failing with `errno` `fails` times;
/// returns the result and the number of calls.
fn retried(errno: i32, fails: usize) -> (io::Result<()>, usize) {
    let mut calls = 0;
    let result = retry_etxtbsy(|| {
        calls += 1;
        if calls <= fails {
            Err(io::Error::from_raw_os_error(errno))
        } else {
            Ok(())
        }
    });
    (result, calls)
}

#[test]
fn etxtbsy_is_retried() {
    let (result, calls) = retried(libc::ETXTBSY, 3);
    assert!(result.is_ok());
    assert_eq!(calls, 4);
}

#[test]
fn other_errors_not_retried() {
    let (result, calls) = retried(libc::ENOENT, usize::MAX);
    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ENOENT));
    assert_eq!(calls, 1);
}

#[test]
fn etxtbsy_retry_is_bounded() {
    let (result, calls) = retried(libc::ETXTBSY, usize::MAX);
    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ETXTBSY));
    assert_eq!(calls, 101);
}

fn chunk_plan(unavailable: &[&str], chunks: &[&str]) -> Plan {
    Plan {
        chunks: chunks
            .iter()
            .map(|c| Chunk {
                path: c.into(),
                recursive: true,
            })
            .collect(),
        unavailable: unavailable.iter().map(PathBuf::from).collect(),
        ..Plan::default()
    }
}

#[test]
fn named_root_missing() {
    let err = check_plan(chunk_plan(&["/gone"], &["/ok"]), true).unwrap_err();
    assert!(err.to_string().contains("/gone"), "{err}");
    let err = check_plan(chunk_plan(&["/a", "/b"], &[]), true).unwrap_err();
    assert!(err.to_string().contains("unavailable: /a, /b"), "{err}");
}

#[test]
fn default_root_optional() {
    assert!(check_plan(chunk_plan(&["/gone"], &["/ok"]), false).is_ok());
    let err = check_plan(chunk_plan(&["/gone"], &[]), false).unwrap_err();
    assert!(err.to_string().contains("nothing to scan"), "{err}");
}

#[test]
fn plan_roots_named() {
    let tmp = TempDir::new("plan-roots");
    std::fs::create_dir(tmp.path().join("ok")).unwrap();
    std::fs::write(tmp.path().join("ok/f"), "x").unwrap();
    let missing = tmp.path().join("missing");
    let tuning = Tuning {
        jobs: None,
        split_at: 10,
        roots: vec![tmp.path().join("ok"), missing.clone()],
    };
    let err = plan_roots(&tuning).unwrap_err();
    assert!(
        err.to_string().contains(&missing.display().to_string()),
        "{err}"
    );
}
