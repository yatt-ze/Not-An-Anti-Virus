use std::process::Stdio;

use super::*;
use crate::test_util::{git as tgit, TempDir};

#[test]
fn refs_are_per_run() {
    let (n, b) = bundle_refs("xtask-malware-vm", 7);
    assert_eq!(n, "refs/xtask-malware-vm/7/new");
    assert_eq!(b, "refs/xtask-malware-vm/7/base");
}

fn pid_marker(pid: u32) -> String {
    format!("nav-xtask pid={pid}")
}

/// Temp repo `name` under `t` with one commit.
fn mk_repo(t: &TempDir, name: impl AsRef<OsStr>) -> PathBuf {
    let p = t.path().join(name.as_ref());
    std::fs::create_dir_all(&p).unwrap();
    tgit(&p, &["init", "--quiet"]);
    std::fs::write(p.join("f"), "one\n").unwrap();
    tgit(&p, &["add", "f"]);
    tgit(&p, &["commit", "--quiet", "-m", "one"]);
    p
}

/// Adds a detached worktree locked with `reason` at `dir`.
fn mk_marked(repo: &Path, dir: &Path, reason: &str) {
    tgit(
        repo,
        &[
            "worktree",
            "add",
            "--detach",
            "--lock",
            "--reason",
            reason,
            &dir.to_string_lossy(),
            "HEAD",
        ],
    );
}

fn dead_pid() -> u32 {
    let mut c = Command::new("true").spawn().unwrap();
    let pid = c.id();
    c.wait().unwrap();
    pid
}

fn live_child() -> std::process::Child {
    Command::new("sleep")
        .arg("30")
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

fn registered(repo: &Path, dir: &Path) -> bool {
    list_worktrees(repo).unwrap().iter().any(|r| r.path == dir)
}

/// Canonical out dir under `t`.
fn mk_out(t: &TempDir, name: &str) -> PathBuf {
    let p = t.path().join(name);
    std::fs::create_dir_all(&p).unwrap();
    std::fs::canonicalize(p).unwrap()
}

#[test]
fn parse_records() {
    let raw = b"worktree /a\0HEAD aaa\0detached\0locked nav-xtask pid=5\0\0\
        worktree /b\0HEAD bbb\0branch refs/heads/x\0locked\0\0\
        worktree /c\0HEAD ccc\0detached\0\0";
    let recs = parse_worktrees(raw);
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0].path, Path::new("/a"));
    assert_eq!(recs[0].head.as_deref(), Some("aaa"));
    assert!(recs[0].detached);
    assert_eq!(recs[0].lock.as_deref(), Some(&b"nav-xtask pid=5"[..]));
    assert!(!recs[1].detached);
    assert_eq!(recs[1].lock.as_deref(), Some(&b""[..]));
    assert_eq!(recs[2].lock, None);
}

#[test]
fn parse_skips_headless() {
    let recs = parse_worktrees(b"HEAD aaa\0detached\0\0worktree /a\0detached\0\0");
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].path, Path::new("/a"));
}

#[test]
fn parse_odd_paths() {
    let recs = parse_worktrees(b"worktree /a\nb\0\0worktree /\xff\0\0worktree /\xef\xbf\xbd\0\0");
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0].path, Path::new("/a\nb"));
    assert_ne!(recs[1].path, recs[2].path);
}

#[test]
fn owner_pids() {
    assert_eq!(owner_pid(b"nav-xtask pid=12"), Some(12));
    for bad in [
        &b"nav-xtask pid="[..],
        b"nav-xtask pid=x",
        b"nav-xtask pid=+1",
        b"nav-xtask pid=1 ",
        b"other pid=1",
        b"nav-xtask pid=99999999999",
        b"",
    ] {
        assert_eq!(owner_pid(bad), None, "{bad:?}");
    }
}

#[test]
fn report_cases() {
    let t = TempDir::new("report");
    let repo = mk_repo(&t, "repo");
    let out = mk_out(&t, "out");
    let dead = dead_pid();
    mk_marked(&repo, &out.join("dead"), &pid_marker(dead));
    mk_marked(&repo, &out.join("own"), &pid_marker(std::process::id()));
    let mut child = live_child();
    mk_marked(&repo, &out.join("live"), &pid_marker(child.id()));
    tgit(
        &repo,
        &[
            "worktree",
            "add",
            "--lock",
            "--reason",
            &pid_marker(dead),
            "-b",
            "br",
            &out.join("branch").to_string_lossy(),
            "HEAD",
        ],
    );
    tgit(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            &out.join("base-src").to_string_lossy(),
            "HEAD",
        ],
    );
    let gone = mk_out(&t, "elsewhere").join("gone");
    tgit(
        &repo,
        &[
            "worktree",
            "add",
            "--detach",
            &gone.to_string_lossy(),
            "HEAD",
        ],
    );
    std::fs::remove_dir_all(&gone).unwrap();

    let stale = t.path().join("missing-stale-root");
    let notes = abandoned_notes(&repo, &[&stale, &out]).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();

    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains(&format!("{:?}", out.join("dead"))));
    for d in ["dead", "own", "live", "branch", "base-src"] {
        assert!(out.join(d).exists(), "{d}");
        assert!(registered(&repo, &out.join(d)), "{d}");
    }
    assert!(registered(&repo, &gone));
}

#[test]
fn report_quoted_path() {
    let t = TempDir::new("quoted");
    let repo = mk_repo(&t, "repo");
    let out = mk_out(&t, "out");
    let dir = out.join("a \"b\"\nc");
    mk_marked(&repo, &dir, &pid_marker(dead_pid()));
    let notes = abandoned_notes(&repo, &[&out]).unwrap();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains(&format!("{dir:?}")));
    assert!(!notes[0].contains('\n'));
}

#[test]
fn report_via_symlink() {
    let t = TempDir::new("symrep");
    let repo = mk_repo(&t, "repo");
    let real = mk_out(&t, "real");
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    mk_marked(&repo, &real.join("dead"), &pid_marker(dead_pid()));
    let notes = abandoned_notes(&repo, &[&link, &real]).unwrap();
    assert_eq!(notes.len(), 1);
    assert!(real.join("dead").exists());
}

#[test]
fn guard_removes() {
    let t = TempDir::new("guard");
    let repo = mk_repo(&t, "repo");
    let dir = mk_out(&t, "out").join("base-src-1");
    let wt = Worktree::add(&repo, &dir, "HEAD").unwrap();
    assert!(dir.join("f").exists());
    assert!(registered(&repo, &dir));
    drop(wt);
    assert!(!dir.exists());
    assert!(!registered(&repo, &dir));
}

/// Adds a guard, runs `tamper(repo, checkout)`, drops it, and asserts the
/// checkout, its registration and `f` survive.
fn keeps(tamper: impl FnOnce(&Path, &Path)) {
    let t = TempDir::new("keeps");
    let repo = mk_repo(&t, "repo");
    let dir = mk_out(&t, "out").join("base-src-1");
    let wt = Worktree::add(&repo, &dir, "HEAD").unwrap();
    tamper(&repo, &dir);
    drop(wt);
    assert!(dir.join("f").exists());
    assert!(registered(&repo, &dir));
}

#[test]
fn keeps_relocked() {
    keeps(|repo, dir| {
        tgit(repo, &["worktree", "unlock", &dir.to_string_lossy()]);
        tgit(
            repo,
            &[
                "worktree",
                "lock",
                "--reason",
                "mine",
                &dir.to_string_lossy(),
            ],
        );
    });
}

#[test]
fn keeps_branch() {
    keeps(|_, dir| {
        tgit(dir, &["checkout", "--quiet", "-b", "br"]);
    });
}

#[test]
fn keeps_new_commit() {
    keeps(|_, dir| {
        tgit(dir, &["commit", "--quiet", "--allow-empty", "-m", "x"]);
    });
}

#[test]
fn keeps_ignored() {
    keeps(|repo, dir| {
        std::fs::write(repo.join(".git/info/exclude"), "sentinel\n").unwrap();
        std::fs::write(dir.join("sentinel"), "x").unwrap();
    });
}

#[test]
fn keeps_untracked() {
    keeps(|repo, dir| {
        tgit(repo, &["config", "status.showUntrackedFiles", "no"]);
        std::fs::write(dir.join("untracked"), "x").unwrap();
    });
}

#[test]
fn keeps_assume_unchanged() {
    keeps(|_, dir| {
        tgit(dir, &["update-index", "--assume-unchanged", "f"]);
        std::fs::write(dir.join("f"), "edited\n").unwrap();
    });
}

#[test]
fn keeps_skip_worktree() {
    keeps(|_, dir| {
        tgit(dir, &["update-index", "--skip-worktree", "f"]);
        std::fs::write(dir.join("f"), "edited\n").unwrap();
    });
}

#[test]
fn guards_independent() {
    let t = TempDir::new("two");
    let repo = mk_repo(&t, "repo");
    let out = mk_out(&t, "out");
    let mut child = live_child();
    let other = out.join(format!("base-src-{}", child.id()));
    mk_marked(&repo, &other, &pid_marker(child.id()));
    let ours = out.join(format!("base-src-{}", std::process::id()));
    drop(Worktree::add(&repo, &ours, "HEAD").unwrap());
    let kept = other.exists() && registered(&repo, &other);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!ours.exists());
    assert!(kept);
}

#[test]
fn symlinked_out_dir() {
    let t = TempDir::new("symout");
    let repo = mk_repo(&t, "repo");
    let real = mk_out(&t, "real");
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let dir = std::fs::canonicalize(&link).unwrap().join("base-src-1");
    drop(Worktree::add(&repo, &dir, "HEAD").unwrap());
    assert!(!dir.exists());
    assert!(!registered(&repo, &dir));
    let out = resolve_out_dir(&repo, Some(&link), "x").unwrap();
    assert_eq!(out, link);
}

#[test]
fn add_fails_on_existing() {
    let t = TempDir::new("addfail");
    let repo = mk_repo(&t, "repo");
    let dir = mk_out(&t, "out").join("base-src-1");
    mk_marked(&repo, &dir, "other");
    std::fs::write(dir.join("mine"), "uncommitted").unwrap();
    assert!(Worktree::add(&repo, &dir, "HEAD").is_err());
    assert!(dir.join("mine").exists());
    assert!(registered(&repo, &dir));
}

#[test]
fn root_trailing_space() {
    let t = TempDir::new("root-sp");
    let spaced = mk_repo(&t, "r ");
    let sibling = mk_repo(&t, "r");
    let wt = mk_out(&t, "out").join("sib");
    mk_marked(&sibling, &wt, &pid_marker(dead_pid()));
    let got = repo_root(&spaced).unwrap();
    assert_eq!(got, std::fs::canonicalize(&spaced).unwrap());
    assert!(got.to_str().unwrap().ends_with("r "));
    assert!(registered(&sibling, &wt));
}

#[test]
fn root_newline_rejected() {
    let t = TempDir::new("root-nl");
    let bad = mk_repo(&t, "r\nx");
    let sibling = mk_repo(&t, "r");
    let wt = mk_out(&t, "out").join("sib");
    mk_marked(&sibling, &wt, &pid_marker(dead_pid()));
    assert!(repo_root(&bad).is_err());
    assert!(registered(&sibling, &wt));
}

#[cfg(target_os = "linux")]
#[test]
fn root_bytes_rejected() {
    let t = TempDir::new("root-bytes");
    let bad = mk_repo(&t, OsStr::from_bytes(b"r\xff"));
    let sibling = mk_repo(&t, "r\u{FFFD}");
    let wt = mk_out(&t, "out").join("sib");
    mk_marked(&sibling, &wt, &pid_marker(dead_pid()));
    assert!(repo_root(&bad).is_err());
    assert!(registered(&sibling, &wt));
}

#[test]
fn root_bytes_check() {
    assert_eq!(parse_root(b"/a b\n").unwrap(), Path::new("/a b"));
    assert_eq!(parse_root(b"/a ").unwrap(), Path::new("/a "));
    assert!(parse_root(b"/a\nb\n").is_err());
    assert!(parse_root(b"/a\xff\n").is_err());
}

#[test]
fn utf8_check() {
    assert!(require_utf8("target dir", Path::new("/ok/dir")).is_ok());
    let bad = Path::new(OsStr::from_bytes(b"/t/\xff"));
    assert!(require_utf8("target dir", bad).is_err());
}

#[test]
fn fresh_names() {
    let t = TempDir::new("fresh");
    let p = t.path().join("sub");
    for want in ["5", "5-1", "5-2"] {
        assert_eq!(fresh_dir(&p, "5").unwrap(), p.join(want));
    }
}

#[test]
fn run_dirs() {
    let t = TempDir::new("rundirs");
    let repo = t.path().join("repo");
    let a = resolve_out_dir(&repo, None, "x").unwrap();
    let b = resolve_out_dir(&repo, None, "x").unwrap();
    assert!(a != b && a.is_dir() && b.is_dir());
    let named = mk_out(&t, "named");
    for _ in 0..2 {
        assert_eq!(resolve_out_dir(&repo, Some(&named), "x").unwrap(), named);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn resolve_rejects_bytes() {
    let t = TempDir::new("resolve-bytes");
    let real = mk_out(&t, "real");
    let bad = t.path().join(OsStr::from_bytes(b"l\xff"));
    std::os::unix::fs::symlink(&real, &bad).unwrap();
    let sibling = mk_out(&t, "l\u{FFFD}");
    std::fs::write(sibling.join("warmup.jsonl.err"), "keep").unwrap();
    let plain = t.path().join(OsStr::from_bytes(b"p\xff"));
    let repo = t.path().join("repo");
    assert!(resolve_out_dir(&repo, Some(&bad), "x").is_err());
    assert!(resolve_out_dir(&repo, Some(&plain), "x").is_err());
    assert!(!plain.exists());
    let kept = std::fs::read_to_string(sibling.join("warmup.jsonl.err")).unwrap();
    assert_eq!(kept, "keep");
}

/// A dead run's checkout holding an ignored file or a new commit gets a
/// note that asks for inspection, not plain removal advice.
#[test]
fn leftover_note_cautious() {
    let t = TempDir::new("leftover");
    let repo = mk_repo(&t, "repo");
    let out = mk_out(&t, "out");
    let (ign, moved) = (out.join("ignored"), out.join("moved"));
    mk_marked(&repo, &ign, &pid_marker(dead_pid()));
    mk_marked(&repo, &moved, &pid_marker(dead_pid()));
    let exclude = tgit(&ign, &["rev-parse", "--git-path", "info/exclude"]);
    std::fs::write(ign.join(&exclude), "keep.me\n").unwrap();
    std::fs::write(ign.join("keep.me"), "work\n").unwrap();
    tgit(
        &moved,
        &["commit", "--quiet", "--allow-empty", "-m", "local"],
    );

    let notes = abandoned_notes(&repo, &[&out]).unwrap();
    assert_eq!(notes.len(), 2, "{notes:?}");
    for n in &notes {
        assert!(n.contains("inspect it before"), "{n}");
    }
    assert!(ign.join("keep.me").exists() && moved.exists());
}

/// Every git call in `build_pair` goes through `git_cmd`, which must drop
/// the caller's repository variables.
#[test]
fn git_cmd_strips() {
    let cmd = git_cmd(Path::new("."));
    let envs: Vec<_> = cmd.get_envs().collect();
    for var in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"] {
        assert!(envs.contains(&(OsStr::new(var), None)), "{var}");
    }
}

/// The bundle lands in the named directory, not in the one spelt with U+FFFD.
#[cfg(target_os = "linux")]
#[test]
fn bundle_bytes_path() {
    let t = TempDir::new("bundle-bytes");
    let repo = mk_repo(&t, "repo");
    let sha = resolve_sha(&repo, "HEAD").unwrap();
    let real = t.path().join(OsStr::from_bytes(b"o\xff"));
    std::fs::create_dir(&real).unwrap();
    let link = t.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let sibling = mk_out(&t, "o\u{FFFD}");
    for (dir, name) in [(&real, "a.bundle"), (&link, "b.bundle")] {
        std::fs::write(sibling.join(name), "keep").unwrap();
        make_bundle(&repo, "x", &sha, &sha, &dir.join(name), 1).unwrap();
        assert!(real.join(name).metadata().unwrap().len() > 0);
        let kept = std::fs::read_to_string(sibling.join(name)).unwrap();
        assert_eq!(kept, "keep");
    }
}

/// Writes `text` as the built binary of `target`.
fn fake_build(target: &Path, text: &str) -> Result<PathBuf> {
    let bin = target.join("navctl");
    std::fs::write(&bin, text)?;
    Ok(bin)
}

/// The build lock is held when the build ends and released after the copy, so
/// one run can use the same target dir for both builds. Release is checked by
/// blocking: a child another test is forking can hold the lock until it execs.
#[test]
fn lock_spans_build() {
    let t = TempDir::new("lock-span");
    let target = t.path().join("new/target");
    let free = || flock(&open_lock(&target).unwrap(), libc::LOCK_EX | libc::LOCK_NB);
    for name in ["a", "b"] {
        let dest = t.path().join(name);
        let build = || {
            assert!(!free().unwrap());
            fake_build(&target, name)
        };
        build_into(&target, &dest, || (), build).unwrap();
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), name);
        assert!(flock(&open_lock(&target).unwrap(), libc::LOCK_EX).unwrap());
    }
}

/// A run that reaches the lock after another's build and before its copy
/// waits, and each run copies its own binary.
#[test]
fn overlapping_builds() {
    let t = TempDir::new("lock-two");
    let (target, a, b) = (
        t.path().join("target"),
        t.path().join("a"),
        t.path().join("b"),
    );
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        let first = || {
            let built = fake_build(&target, "a")?;
            s.spawn(|| {
                let on_wait = move || tx.send(()).unwrap();
                build_into(&target, &b, on_wait, || fake_build(&target, "b")).unwrap();
            });
            rx.recv_timeout(std::time::Duration::from_secs(30))
                .expect("the second run should wait");
            Ok(built)
        };
        build_into(&target, &a, || (), first).unwrap();
    });
    assert_eq!(std::fs::read_to_string(&a).unwrap(), "a");
    assert_eq!(std::fs::read_to_string(&b).unwrap(), "b");
}

/// Commits a `navctl` package printing `mark`; returns the commit.
fn commit_mark(repo: &Path, mark: &str) -> String {
    std::fs::write(
        repo.join("src/main.rs"),
        format!("fn main() {{ print!({mark:?}) }}"),
    )
    .unwrap();
    tgit(repo, &["add", "Cargo.toml", "Cargo.lock", "src"]);
    tgit(repo, &["commit", "--quiet", "-m", mark]);
    tgit(repo, &["rev-parse", "HEAD"])
}

/// A repo with a dependency-free `navctl`, and its commits for `marks`; the
/// last is checked out.
fn mark_repo(t: &TempDir, marks: &[&str]) -> (PathBuf, Vec<String>) {
    let repo = mk_repo(t, "repo");
    std::fs::create_dir(repo.join("src")).unwrap();
    let pkg = "name = \"navctl\"\nversion = \"0.1.0\"\n";
    let toml = format!("[package]\n{pkg}edition = \"2021\"\n[workspace]\n");
    std::fs::write(repo.join("Cargo.toml"), toml).unwrap();
    let lock = format!("version = 3\n\n[[package]]\n{pkg}");
    std::fs::write(repo.join("Cargo.lock"), lock).unwrap();
    let shas = marks.iter().map(|m| commit_mark(&repo, m)).collect();
    (repo, shas)
}

/// Runs [`build_pair`] into `t/<out>` with the dirs of `sub`; returns what the
/// base and new binaries print.
fn pair_marks(t: &TempDir, repo: &Path, sub: &str, base: &str, out: &str) -> [String; 2] {
    pair_marks_with(t, repo, sub, base, out, || {})
}

/// [`pair_marks`], calling `on_base_wait` if the base build waits for the lock.
fn pair_marks_with(
    t: &TempDir,
    repo: &Path,
    sub: &str,
    base: &str,
    out: &str,
    on_base_wait: impl FnOnce(),
) -> [String; 2] {
    let spec = PairSpec {
        repo,
        base_rev: base,
        out_dir: &mk_out(t, out),
        sub,
    };
    let (base, new) = build_pair_with(&spec, on_base_wait).unwrap();
    [base, new].map(|b| {
        let out = retry_busy(|| Command::new(&b).output(), BUSY_WAIT).unwrap();
        String::from_utf8(out.stdout).unwrap()
    })
}

const BUSY_TRIES: u32 = 100;
const BUSY_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

/// Calls `f` until it returns anything but `ExecutableFileBusy`, at most
/// [`BUSY_TRIES`] times, sleeping `wait` between calls. Linux children forked
/// by other test threads hold a fresh copy's write fd until their exec.
fn retry_busy<T>(
    mut f: impl FnMut() -> std::io::Result<T>,
    wait: std::time::Duration,
) -> std::io::Result<T> {
    let mut tries = 1;
    loop {
        match f() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < BUSY_TRIES => {
                tries += 1;
                std::thread::sleep(wait);
            }
            r => return r,
        }
    }
}

/// `retry_busy` retries only a busy executable, and only up to the cap.
#[test]
fn busy_retry_bounded() {
    use std::io::{Error, ErrorKind};
    let zero = std::time::Duration::ZERO;
    let mut calls = 0;
    let r = retry_busy(
        || {
            calls += 1;
            if calls == 1 {
                Err(Error::from(ErrorKind::ExecutableFileBusy))
            } else {
                Ok(7)
            }
        },
        zero,
    );
    assert_eq!((r.unwrap(), calls), (7, 2));

    calls = 0;
    let r: std::io::Result<()> = retry_busy(
        || {
            calls += 1;
            Err(Error::from(ErrorKind::PermissionDenied))
        },
        zero,
    );
    assert_eq!(
        (r.unwrap_err().kind(), calls),
        (ErrorKind::PermissionDenied, 1)
    );

    calls = 0;
    let r: std::io::Result<()> = retry_busy(
        || {
            calls += 1;
            Err(Error::from(ErrorKind::ExecutableFileBusy))
        },
        zero,
    );
    assert_eq!(
        (r.unwrap_err().kind(), calls),
        (ErrorKind::ExecutableFileBusy, BUSY_TRIES)
    );
}

/// A run that waits while another base is built still compares its own base.
#[test]
fn waiting_base_rebuilt() {
    let t = TempDir::new("real-wait");
    let (repo, shas) = mark_repo(&t, &["a", "b", "new"]);
    let base_target = pair_targets(&repo, "x").1;
    let lock = open_lock(&base_target).unwrap();
    assert!(flock(&lock, libc::LOCK_EX).unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        let run = s.spawn(|| {
            let wait = || tx.send(()).unwrap();
            pair_marks_with(&t, &repo, "x", &shas[1], "out", wait)
        });
        let waited = rx.recv_timeout(std::time::Duration::from_secs(60));
        assert!(waited.is_ok(), "the run never waited for the base lock");
        // The base checkout must happen under the lock, after the wait.
        let early = std::fs::read_dir(t.path().join("out")).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("base-src-")
        });
        assert!(!early, "base checked out before taking the lock");
        let wt = Worktree::add(&repo, &mk_out(&t, "o").join("a"), &shas[0]).unwrap();
        build_navctl(&wt.dir, &base_target).unwrap();
        drop(lock);
        assert_eq!(run.join().unwrap(), ["b", "new"]);
    });
}

/// Overlapping and repeated runs with different bases each get their own
/// binaries, also after the repo target dir held new and base in turn.
#[test]
fn shared_targets_rebuilt() {
    let t = TempDir::new("real-two");
    let (repo, shas) = mark_repo(&t, &["a", "b", "new"]);
    let legacy = repo.join("target");
    build_navctl(&repo, &legacy).unwrap();
    let wt = Worktree::add(&repo, &mk_out(&t, "o").join("a"), &shas[0]).unwrap();
    build_navctl(&wt.dir, &legacy).unwrap();
    for round in ["1", "2"] {
        std::thread::scope(|s| {
            let runs = [0, 1].map(|i| {
                let (t, repo, sha) = (&t, &repo, &shas[i]);
                s.spawn(move || pair_marks(t, repo, "x", sha, &format!("{round}-{i}")))
            });
            let got = runs.map(|r| r.join().unwrap());
            assert_eq!(got, [["a", "new"], ["b", "new"]]);
        });
    }
}
