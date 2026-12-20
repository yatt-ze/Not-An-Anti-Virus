//! Git worktree, commit bundle and `cargo build` helpers shared by the
//! compare commands and the VM runners.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::vm::validate_sha;

/// Lock-reason prefix that marks a base checkout as owned by a compare run.
const OWNER_PREFIX: &[u8] = b"nav-xtask pid=";

/// One entry of `git worktree list --porcelain -z`.
#[derive(Debug, PartialEq)]
struct WtRecord {
    path: PathBuf,
    head: Option<String>,
    detached: bool,
    /// `Some(reason)` when locked; the reason is empty if none was given.
    lock: Option<Vec<u8>>,
}

/// Parses `git worktree list --porcelain -z` output. Records without a
/// `worktree` line are skipped.
fn parse_worktrees(raw: &[u8]) -> Vec<WtRecord> {
    let mut out = Vec::new();
    let mut cur: Option<WtRecord> = None;
    for field in raw.split(|b| *b == 0) {
        if field.is_empty() {
            out.extend(cur.take());
        } else if let Some(path) = field.strip_prefix(b"worktree ") {
            out.extend(cur.take());
            cur = Some(WtRecord {
                path: PathBuf::from(OsStr::from_bytes(path)),
                head: None,
                detached: false,
                lock: None,
            });
        } else if let Some(rec) = cur.as_mut() {
            if let Some(h) = field.strip_prefix(b"HEAD ") {
                rec.head = Some(String::from_utf8_lossy(h).into_owned());
            } else if field == b"detached" {
                rec.detached = true;
            } else if field == b"locked" {
                rec.lock = Some(Vec::new());
            } else if let Some(r) = field.strip_prefix(b"locked ") {
                rec.lock = Some(r.to_vec());
            }
        }
    }
    out.extend(cur);
    out
}

/// The pid in a `nav-xtask pid=<u32>` lock reason; `None` for anything else.
fn owner_pid(reason: &[u8]) -> Option<u32> {
    let digits = reason.strip_prefix(OWNER_PREFIX)?;
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// True only if `kill(pid, 0)` reports no such process (EPERM counts as alive).
fn pid_dead(pid: u32) -> bool {
    let Ok(p) = i32::try_from(pid) else {
        return false;
    };
    if p == 0 {
        return false;
    }
    // SAFETY: signal 0 only probes for existence.
    let r = unsafe { libc::kill(p, 0) };
    r == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

fn list_worktrees(repo: &Path) -> Result<Vec<WtRecord>> {
    let raw = capture_bytes(git_cmd(repo).args(["worktree", "list", "--porcelain", "-z"]))?;
    Ok(parse_worktrees(&raw))
}

/// A base checkout this run created and locked. On drop it is removed only
/// if still untouched (see [`Worktree::remove`]); otherwise it is kept.
struct Worktree<'a> {
    repo: &'a Path,
    dir: PathBuf,
    commit: String,
}

impl<'a> Worktree<'a> {
    /// Adds a locked, detached checkout of `rev` at `dir`. The guard exists
    /// only if git succeeded. `dir` must be physical (canonical parent).
    fn add(repo: &'a Path, dir: &Path, rev: &str) -> Result<Self> {
        let commit =
            capture(git_cmd(repo).args(["rev-parse", "--verify", &format!("{rev}^{{commit}}")]))?;
        validate_sha(&commit)?;
        capture_bytes(
            git_cmd(repo)
                .args(["worktree", "add", "--detach", "--lock", "--reason"])
                .arg(format!("nav-xtask pid={}", std::process::id()))
                .arg(dir)
                .arg(&commit),
        )?;
        Ok(Worktree {
            repo,
            dir: dir.to_path_buf(),
            commit,
        })
    }

    /// Non-forced removal; errors if any check says the checkout is not
    /// exactly as `add` left it.
    fn remove(&self) -> Result<()> {
        let recs = list_worktrees(self.repo)?;
        let rec = recs
            .iter()
            .find(|r| r.path.as_os_str() == self.dir.as_os_str())
            .context("no longer registered")?;
        let want = format!("nav-xtask pid={}", std::process::id());
        if rec.lock.as_deref() != Some(want.as_bytes()) {
            bail!("lock changed");
        }
        if !rec.detached || rec.head.as_deref() != Some(self.commit.as_str()) {
            bail!("HEAD moved");
        }
        let status = capture_bytes(git_cmd(&self.dir).args([
            "status",
            "--porcelain=v1",
            "-z",
            "--ignored=matching",
            "--untracked-files=all",
        ]))?;
        if !status.is_empty() {
            bail!("has local changes");
        }
        let files = capture_bytes(git_cmd(&self.dir).args(["ls-files", "-v", "-z"]))?;
        if files
            .split(|b| *b == 0)
            .any(|e| matches!(e.first(), Some(b) if b.is_ascii_lowercase() || *b == b'S'))
        {
            bail!("has hidden changes");
        }
        capture_bytes(
            git_cmd(self.repo)
                .args(["worktree", "unlock"])
                .arg(&self.dir),
        )?;
        let removed = capture_bytes(
            git_cmd(self.repo)
                .args(["worktree", "remove"])
                .arg(&self.dir),
        );
        if removed.is_err() {
            // Keep the owner marker so later runs still report it.
            let _ = capture_bytes(
                git_cmd(self.repo)
                    .args(["worktree", "lock", "--reason", &want])
                    .arg(&self.dir),
            );
        }
        removed.map(drop)
    }
}

impl Drop for Worktree<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.remove() {
            eprintln!("warning: keeping worktree {:?}: {e:#}", self.dir);
        }
    }
}

/// Notes for locked, detached checkouts under `roots` whose `nav-xtask`
/// owner pid is dead. Read-only; roots that do not exist are skipped.
fn abandoned_notes(repo: &Path, roots: &[&Path]) -> Result<Vec<String>> {
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .collect();
    let mut notes = Vec::new();
    for rec in list_worktrees(repo)? {
        let dead = rec.detached
            && rec
                .lock
                .as_deref()
                .and_then(owner_pid)
                .is_some_and(pid_dead);
        if dead
            && roots
                .iter()
                .any(|r| rec.path.starts_with(r) && rec.path != *r)
        {
            notes.push(format!(
                "note: leftover worktree {:?} from a run that is gone; it may hold local work (ignored files, new commits), so inspect it before unlocking and removing it",
                rec.path
            ));
        }
    }
    Ok(notes)
}

/// Prints a note per abandoned checkout under `roots`; never removes anything.
fn report_abandoned(repo: &Path, roots: &[&Path]) -> Result<()> {
    for n in abandoned_notes(repo, roots)? {
        println!("{n}");
    }
    Ok(())
}

/// Runs `cmd`, failing with its stderr on nonzero exit; returns raw stdout.
fn capture_bytes(cmd: &mut Command) -> Result<Vec<u8>> {
    let out = cmd.output().with_context(|| format!("spawning {cmd:?}"))?;
    if !out.status.success() {
        bail!(
            "{cmd:?} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

/// The repository root of `dir`, rejecting a path that is not valid UTF-8 or
/// that contains a newline.
pub fn repo_root(dir: &Path) -> Result<PathBuf> {
    parse_root(&capture_bytes(
        git_cmd(dir).args(["rev-parse", "--show-toplevel"]),
    )?)
}

/// Strips one trailing `\n` from `raw`, then requires UTF-8 without newlines.
fn parse_root(raw: &[u8]) -> Result<PathBuf> {
    let raw = raw.strip_suffix(b"\n").unwrap_or(raw);
    let s = std::str::from_utf8(raw).context("repository path is not valid UTF-8")?;
    if s.contains('\n') {
        bail!("repository path contains a newline");
    }
    Ok(PathBuf::from(s))
}

/// Fails if `p` is not valid UTF-8 (reports and some git arguments are text).
pub fn require_utf8(what: &str, p: &Path) -> Result<()> {
    if p.to_str().is_none() {
        bail!("{what} is not valid UTF-8: {p:?}");
    }
    Ok(())
}

/// Runs `cmd`, failing with its stderr on nonzero exit; returns trimmed stdout.
fn capture(cmd: &mut Command) -> Result<String> {
    let out = cmd.output().with_context(|| format!("spawning {cmd:?}"))?;
    if !out.status.success() {
        bail!(
            "{cmd:?} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Runs [`git_cmd`] in `repo`; returns trimmed stdout.
pub fn git(repo: &Path, args: &[&str]) -> Result<String> {
    capture(git_cmd(repo).args(args))
}

/// `git` in `dir` with prompts off and the caller's repository variables
/// removed, so it never touches a repository the caller is running inside
/// (e.g. a commit hook's index).
pub fn git_cmd(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir).env("GIT_TERMINAL_PROMPT", "0");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_COMMON_DIR",
        "GIT_PREFIX",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

/// `cargo build --release --locked -p navctl` in `dir` with `target_dir`;
/// returns the built binary's path.
fn build_navctl(dir: &Path, target_dir: &Path) -> Result<PathBuf> {
    let status = Command::new("cargo")
        .current_dir(dir)
        .env("CARGO_TARGET_DIR", target_dir)
        .args(["build", "--release", "--locked", "-p", "navctl"])
        .status()
        .context("spawning cargo")?;
    if !status.success() {
        bail!("cargo build failed in {}", dir.display());
    }
    Ok(target_dir.join("release/navctl"))
}

/// `flock(2)` on `file`, retrying EINTR. False only if `op` has `LOCK_NB`
/// and another holder has the lock.
fn flock(file: &File, op: libc::c_int) -> io::Result<bool> {
    loop {
        // SAFETY: `file` keeps the descriptor open for the call.
        if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => {}
            Some(libc::EWOULDBLOCK) => return Ok(false),
            _ => return Err(e),
        }
    }
}

/// Opens the build lock file of `target_dir`, creating both if missing. The
/// file is never deleted, so every run locks the same one.
fn open_lock(target_dir: &Path) -> Result<File> {
    std::fs::create_dir_all(target_dir).with_context(|| target_dir.display().to_string())?;
    let path = target_dir.join(".nav-xtask-build.lock");
    File::options()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| path.display().to_string())
}

/// Runs `build`, which returns a binary under `target_dir`, and copies that
/// binary to `dest`. Holds the target dir's build lock throughout, so an
/// overlapping run cannot replace the binary before the copy. `on_wait` is
/// called once if another run holds the lock.
fn build_into(
    target_dir: &Path,
    dest: &Path,
    on_wait: impl FnOnce(),
    build: impl FnOnce() -> Result<PathBuf>,
) -> Result<()> {
    let lock = open_lock(target_dir)?;
    if !flock(&lock, libc::LOCK_EX | libc::LOCK_NB).context("locking the target dir")? {
        on_wait();
        flock(&lock, libc::LOCK_EX).context("locking the target dir")?;
    }
    let built = build()?;
    std::fs::copy(&built, dest).with_context(|| format!("copying to {}", dest.display()))?;
    Ok(())
}

/// Creates `parent/<name>`, or `parent/<name>-N` (N up to 999) if taken, and
/// returns it. Relies on atomic `create_dir`, so concurrent callers differ.
fn fresh_dir(parent: &Path, name: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(parent).with_context(|| parent.display().to_string())?;
    for n in 0..1000 {
        let dir = match n {
            0 => parent.join(name),
            _ => parent.join(format!("{name}-{n}")),
        };
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| dir.display().to_string()),
        }
    }
    bail!("no free directory named {name} under {}", parent.display())
}

/// Where a compare run builds and writes: the cargo target dir and the
/// output dir. An explicit `out_dir` is made absolute and created if
/// missing (it may already exist). The default is a new
/// `<repo>/target/<default_sub>/<unix-seconds>[-N]`, unique to this run.
pub fn resolve_dirs(
    repo: &Path,
    out_dir: Option<&Path>,
    default_sub: &str,
) -> Result<(PathBuf, PathBuf)> {
    let target_dir = match std::env::var_os("CARGO_TARGET_DIR") {
        Some(t) if !t.is_empty() => {
            std::path::absolute(Path::new(&t)).context("reading current directory")?
        }
        _ => repo.join("target"),
    };
    require_utf8("target dir", &target_dir)?;
    let out_dir = match out_dir {
        Some(d) => {
            let d = std::path::absolute(d).context("reading current directory")?;
            require_utf8("out dir", &d)?;
            std::fs::create_dir_all(&d).with_context(|| d.display().to_string())?;
            d
        }
        None => {
            let parent = repo.join("target").join(default_sub);
            require_utf8("out dir", &parent)?;
            let secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            fresh_dir(&parent, &secs.to_string())?
        }
    };
    Ok((target_dir, out_dir))
}

/// The `(new, base)` target dirs of `<repo>/target/<sub>`. Kept apart because
/// cargo would reuse the base binary for an older working tree.
pub fn pair_targets(repo: &Path, sub: &str) -> (PathBuf, PathBuf) {
    let root = repo.join("target").join(sub);
    (root.join("new-target"), root.join("base-target"))
}

/// Inputs to [`build_pair`].
pub struct PairSpec<'a> {
    pub repo: &'a Path,
    /// Git revision of the base build.
    pub base_rev: &'a str,
    /// Receives `navctl-new`, `navctl-base` and the temporary `base-src-<pid>-<secs>`.
    pub out_dir: &'a Path,
    pub new_target: &'a Path,
    pub base_target: &'a Path,
    /// Abandoned worktrees under here (or under `out_dir`) from an
    /// interrupted run are reported, never removed.
    pub stale_root: &'a Path,
}

/// Builds navctl from the working tree, then from a detached worktree of
/// `base_rev`, copying each binary into `out_dir` under the build lock of its
/// target dir.
/// Returns `(base, new)` binary paths.
pub fn build_pair(spec: &PairSpec) -> Result<(PathBuf, PathBuf)> {
    let repo = spec.repo;
    let git = |args: &[&str]| capture(git_cmd(repo).args(args));
    let waiting = || println!("waiting for another compare run's build");
    let navctl_new = spec.out_dir.join("navctl-new");
    build_into(spec.new_target, &navctl_new, waiting, || {
        if !git(&["status", "--porcelain"])?.is_empty() {
            println!("note: working tree is dirty; the new build includes uncommitted changes");
        }
        let new_rev = git(&["rev-parse", "--short", "HEAD"])?;
        println!("new: HEAD {new_rev} (working tree)");
        build_navctl(repo, spec.new_target)
    })?;

    report_abandoned(repo, &[spec.stale_root, spec.out_dir])?;
    if spec.base_rev.starts_with("origin/") {
        git(&["fetch", "origin"])?;
    }
    let navctl_base = spec.out_dir.join("navctl-base");
    let src = std::fs::canonicalize(spec.out_dir)
        .with_context(|| spec.out_dir.display().to_string())?
        .join(format!(
            "base-src-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
        ));
    build_into(spec.base_target, &navctl_base, waiting, || {
        // Checked out under the lock: cargo takes every checkout for the same
        // package and reuses the last build unless the sources are newer.
        let wt = Worktree::add(repo, &src, spec.base_rev)?;
        println!("base: {} ({})", spec.base_rev, wt.commit);
        build_navctl(&wt.dir, spec.base_target)
    })?;
    Ok((navctl_base, navctl_new))
}

/// Per-run temporary bundle refs `(new, base)` under `refs/<ns>/<secs>/`.
fn bundle_refs(ns: &str, secs: u64) -> (String, String) {
    (
        format!("refs/{ns}/{secs}/new"),
        format!("refs/{ns}/{secs}/base"),
    )
}

/// Resolves `rev` to a full commit id in `repo`.
pub fn resolve_sha(repo: &Path, rev: &str) -> Result<String> {
    let sha = git(
        repo,
        &["rev-parse", "--verify", &format!("{rev}^{{commit}}")],
    )?;
    validate_sha(&sha)?;
    Ok(sha)
}

/// Deletes the temporary bundle refs on drop.
struct BundleRefs<'a>(&'a Path, [String; 2]);

impl Drop for BundleRefs<'_> {
    fn drop(&mut self) {
        for r in &self.1 {
            if git(self.0, &["update-ref", "-d", r]).is_err() {
                eprintln!("warning: could not delete ref {r}");
            }
        }
    }
}

/// Writes a bundle holding both commits to `path`, using temporary refs under
/// `refs/<ns>/<secs>/`. The guest fetches `refs/<ns>/*`.
pub fn make_bundle(
    repo: &Path,
    ns: &str,
    new: &str,
    base: &str,
    path: &Path,
    secs: u64,
) -> Result<()> {
    let (ref_new, ref_base) = bundle_refs(ns, secs);
    let _refs = BundleRefs(repo, [ref_new.clone(), ref_base.clone()]);
    git(repo, &["update-ref", &ref_new, new])?;
    git(repo, &["update-ref", &ref_base, base])?;
    capture(
        git_cmd(repo)
            .args(["bundle", "create"])
            .arg(path)
            .args([&ref_new, &ref_base]),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
