//! End-to-end coverage for `navctl scan` on a `.app` bundle (#84), driving
//! the built binary as a subprocess.

use std::process::{Command, Output};

const BUNDLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../nav-core/fixtures/benign/bundles/SampleHelper.app"
);
const BENIGN_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../nav-core/fixtures/benign/docs"
);

fn navctl(args: &[&str], target: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_navctl"))
        .arg("scan")
        .args(args)
        .arg(target)
        .output()
        .expect("navctl scan spawns")
}

fn lines(out: &Output) -> Vec<String> {
    String::from_utf8(out.stdout.clone())
        .expect("utf-8 stdout")
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The number of per-file JSON lines; the last line is the target summary
/// (#51) and its `files` must agree.
fn assert_json_lines(out: &Output) -> usize {
    let ls = lines(out);
    let values: Vec<serde_json::Value> = ls
        .iter()
        .map(|l| serde_json::from_str(l).expect("each line is JSON"))
        .collect();
    let (summary, files) = values.split_last().expect("summary line");
    assert_eq!(summary["kind"], "bundle");
    assert_eq!(summary["files"], files.len());
    files.len()
}

#[test]
fn bundle_headline() {
    let json = navctl(&["--json"], BUNDLE);
    let n = assert_json_lines(&json);
    assert!(n >= 2, "fixture bundle should have several files, got {n}");

    let plain = navctl(&[], BUNDLE);
    let plain_lines = lines(&plain);
    assert!(plain_lines[0].contains(BUNDLE), "{plain_lines:?}");
    assert!(
        plain_lines
            .iter()
            .any(|l| l.trim().starts_with(&format!("App, {n} files"))),
        "{plain_lines:?}"
    );
    assert!(
        !plain_lines.iter().any(|l| l.contains("score=")),
        "{plain_lines:?}"
    );

    let verbose = navctl(&["--verbose"], BUNDLE);
    assert!(lines(&verbose).len() >= plain_lines.len());

    let json_verbose = navctl(&["--json", "--verbose"], BUNDLE);
    assert_eq!(assert_json_lines(&json_verbose), n);

    let code = plain.status.code();
    assert!(code.is_some());
    for out in [&json, &verbose, &json_verbose] {
        assert_eq!(out.status.code(), code);
    }
}

/// #159: a bundle's links that leave it are always noted; the ones that
/// stay inside only with `--verbose`.
#[cfg(unix)]
#[test]
fn bundle_link_notes() {
    use std::os::unix::fs::symlink;
    let base = std::env::temp_dir().join(format!("navctl-links-{}", std::process::id()));
    let app = base.join("Evil.app");
    let res = app.join("Contents/Resources");
    std::fs::create_dir_all(&res).unwrap();
    std::fs::write(base.join("evil.sh"), b"x").unwrap();
    std::fs::write(res.join("a.txt"), b"x").unwrap();
    symlink("a.txt", res.join("inside")).unwrap();
    symlink("../../../evil.sh", res.join("y.sh")).unwrap();
    let target = app.to_str().unwrap();

    let plain = String::from_utf8_lossy(&navctl(&[], target).stdout).into_owned();
    let verbose = String::from_utf8_lossy(&navctl(&["--verbose"], target).stdout).into_owned();
    let _ = std::fs::remove_dir_all(&base);

    assert!(plain.contains("1 symlink points outside "), "{plain}");
    assert!(plain.contains("not followed"), "{plain}");
    assert!(!plain.contains("other symlink"), "{plain}");
    assert!(
        verbose.contains("1 other symlink or special file"),
        "{verbose}"
    );
}

#[test]
fn verbose_lists_clean() {
    let plain = navctl(&[], BENIGN_DIR);
    let verbose = navctl(&["--verbose"], BENIGN_DIR);
    assert!(!plain.stdout.is_empty());
    assert_eq!(plain.status.code(), verbose.status.code());
    assert!(String::from_utf8_lossy(&verbose.stdout).contains("CHANGELOG.md"));
    // Off macOS every file is "not fully checked", which is always listed.
    #[cfg(target_os = "macos")]
    assert!(!String::from_utf8_lossy(&plain.stdout).contains("CHANGELOG.md"));
}
