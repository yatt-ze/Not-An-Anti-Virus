use std::io::Read;

use super::*;
use crate::test_util::{git as tgit, TempDir};

#[test]
fn sha_validation() {
    assert!(validate_sha(&"a".repeat(40)).is_ok());
    assert!(validate_sha(&"A".repeat(40)).is_err());
    assert!(validate_sha("abc").is_err());
    assert!(validate_sha(&format!("{}g", "a".repeat(39))).is_err());
}

#[test]
fn names_and_stale_filter() {
    assert_eq!(vm_name("nav-bench-run-", 5), "nav-bench-run-5");
    let list = "nav-bench-golden\nnav-bench-run-1\n nav-bench-run-5 \nother\n";
    assert_eq!(
        stale_vms(list, "nav-bench-run-", "nav-bench-run-5"),
        ["nav-bench-run-1"]
    );
}

#[test]
fn ok_within_reports_status_and_kills_hangs() {
    assert!(ok_within(&mut Command::new("true"), Duration::from_secs(5)));
    assert!(!ok_within(
        &mut Command::new("false"),
        Duration::from_secs(5)
    ));
    let t = Instant::now();
    let mut sleep = Command::new("sleep");
    sleep.arg("30");
    assert!(!ok_within(&mut sleep, Duration::from_millis(300)));
    assert!(t.elapsed() < Duration::from_secs(10));
}

#[test]
fn exit_mapping() {
    assert_eq!(map_exit(Some(0)), 0);
    assert_eq!(map_exit(Some(2)), 2);
    assert_eq!(map_exit(Some(1)), 1);
    assert_eq!(map_exit(Some(137)), 1);
    assert_eq!(map_exit(None), 1);
}

#[test]
fn reads_small_utf8() {
    assert_eq!(read_text(&b"hello\n"[..], 16).unwrap(), "hello\n");
    assert_eq!(read_text(&b"0123456789abcdef"[..], 16).unwrap().len(), 16);
}

#[test]
fn rejects_oversize() {
    let e = read_text(&b"0123456789abcdefg"[..], 16).unwrap_err();
    assert!(e.to_string().contains("exceeds"), "{e}");
}

#[test]
fn rejects_non_utf8() {
    let e = read_text(&b"ok\xff\xfe"[..], 16).unwrap_err();
    assert!(e.to_string().contains("UTF-8"), "{e:#}");
}

#[test]
fn caps_bytes_read() {
    struct Endless(u64);
    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0 += buf.len() as u64;
            buf.fill(b'a');
            Ok(buf.len())
        }
    }
    let mut r = Endless(0);
    assert!(read_text(&mut r, 100).is_err());
    assert!(r.0 <= 101 + 8192, "read {}", r.0);
}

/// Repo `name` under `t` whose one commit has message `msg`.
fn mk_repo(t: &TempDir, name: &str, msg: &str) -> PathBuf {
    let p = t.path().join(name);
    std::fs::create_dir(&p).unwrap();
    tgit(&p, &["init", "--quiet"]);
    tgit(&p, &["commit", "--quiet", "--allow-empty", "-m", msg]);
    p
}

/// A trailing space in the repository name is kept, so the sibling spelt
/// without it is not used.
#[test]
fn prepare_spaced_repo() {
    let t = TempDir::new("vm-spaced");
    let spaced = mk_repo(&t, "r ", "spaced");
    let sibling = mk_repo(&t, "r", "sibling");
    let want = tgit(&spaced, &["rev-parse", "HEAD"]);
    assert_ne!(want, tgit(&sibling, &["rev-parse", "HEAD"]));
    let out = t.path().join("out");
    let run = prepare_compare(&spaced, "x", "HEAD", "HEAD", Some(&out)).unwrap();
    assert_eq!((&run.new, &run.base), (&want, &want));
    let heads = tgit(
        &spaced,
        &["bundle", "list-heads", run.bundle.to_str().unwrap()],
    );
    assert!(heads.contains(&want), "{heads}");
}

/// [`prepare_spaced_repo`] with the caller's `GIT_DIR` naming another
/// repository. Runs in a child because the environment is process-wide.
#[test]
fn prepare_ignores_git_dir() {
    let t = TempDir::new("vm-gitdir");
    let other = mk_repo(&t, "other", "other");
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "vm::tests::prepare_spaced_repo"])
        .env("GIT_DIR", other.join(".git"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
}
