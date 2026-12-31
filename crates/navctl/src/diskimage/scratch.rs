//! The scratch directory: per-run directory, lock, stale sweep and cleanup (§6.2).

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::fsutil::create_private_dir;
use crate::lifecycle::{parse_pid, pid_alive};

use super::hdiutil::{attachments, detach, Attachment};
use super::signal::cancelled;

const SCRATCH_DIR_NAME: &str = "navctl-scratch";
/// Under a run directory: where volumes are mounted.
pub(super) const MOUNT_DIR: &str = "mnt";
/// Under a run directory: the lock its run holds while it lives.
const LOCK_FILE: &str = "lock";
/// Under a run directory: the lock file before it is locked and renamed.
const LOCK_PENDING: &str = "lock.new";

/// `<user temp dir>/navctl-scratch`, created 0700; must be a real directory
/// owned by us and closed to others. Returned canonical, as hdiutil
/// reports mount points.
pub(super) fn scratch_root() -> io::Result<PathBuf> {
    let root = user_temp_dir()?.join(SCRATCH_DIR_NAME);
    match create_private_dir(&root) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = std::fs::symlink_metadata(&root)?;
    // SAFETY: getuid takes no arguments and never fails.
    let uid = unsafe { libc::getuid() };
    if !meta.file_type().is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other(format!(
            "{} is not a private directory owned by this user",
            root.display()
        )));
    }
    std::fs::canonicalize(&root)
}

/// `temp_dir()`, except as root on macOS: the per-uid `confstr` temp dir,
/// never `TMPDIR` (§6.2). Errors as root if `confstr` fails.
fn user_temp_dir() -> io::Result<PathBuf> {
    #[cfg(target_os = "macos")]
    // SAFETY: getuid takes no arguments and never fails.
    if unsafe { libc::getuid() } == 0 {
        use std::os::unix::ffi::OsStrExt;
        let mut buf = [0u8; libc::PATH_MAX as usize];
        // SAFETY: confstr writes at most buf.len() bytes, NUL-terminated.
        let n = unsafe {
            libc::confstr(
                libc::_CS_DARWIN_USER_TEMP_DIR,
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        // n counts the NUL; n > buf.len() means truncated.
        if n > 1 && n <= buf.len() {
            return Ok(PathBuf::from(OsStr::from_bytes(&buf[..n - 1])));
        }
        return Err(io::Error::other("no per-user temp directory for root"));
    }
    Ok(std::env::temp_dir())
}

/// A fresh 0700 `<pid>-<random>` directory under `root`, with its 0700
/// mount directory, and the lock that marks it live. The run owns the
/// directory while it holds the returned lock file.
pub(super) fn create_run_dir(root: &Path) -> io::Result<(PathBuf, File)> {
    let dir = root.join(format!("{}-{}", std::process::id(), random_hex()?));
    create_private_dir(&dir)?;
    match lock_run_dir(&dir) {
        Ok(lock) => Ok((dir, lock)),
        Err(e) => {
            let _ = remove_run_dir(&dir);
            Err(e)
        }
    }
}

/// 16 random hex digits from `/dev/urandom`.
pub(super) fn random_hex() -> io::Result<String> {
    let mut rand = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut rand)?;
    Ok(format!("{:016x}", u64::from_ne_bytes(rand)))
}

/// Creates `dir`'s lock file, locked, and its mount directory. The lock is
/// taken under a temporary name and renamed into place, so a sweep never
/// finds `lock` unlocked.
fn lock_run_dir(dir: &Path) -> io::Result<File> {
    let pending = dir.join(LOCK_PENDING);
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&pending)?;
    if try_lock(&lock) != Lock::Free {
        return Err(io::Error::other("cannot lock the run directory"));
    }
    std::fs::rename(&pending, dir.join(LOCK_FILE))?;
    create_private_dir(&dir.join(MOUNT_DIR))?;
    Ok(lock)
}

/// A run directory's lock file, as a sweep finds it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Lock {
    /// Taken by us now: its run has exited.
    Free,
    /// Held by a live run.
    Held,
    /// No lock file: a run still creating it, or one from navctl 0.7.
    Missing,
    /// Could not be checked.
    Unknown,
}

/// `flock(LOCK_EX | LOCK_NB)` on `file`.
fn try_lock(file: &File) -> Lock {
    use std::os::fd::AsRawFd;
    // SAFETY: flock on a descriptor we own.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Lock::Free;
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::EWOULDBLOCK) => Lock::Held,
        _ => Lock::Unknown,
    }
}

/// The state of `dir`'s lock file; when `Free`, also the file holding it.
pub(super) fn probe_lock(dir: &Path) -> (Lock, Option<File>) {
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(LOCK_FILE));
    match opened {
        Ok(f) => match try_lock(&f) {
            Lock::Free => (Lock::Free, Some(f)),
            other => (other, None),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => (Lock::Missing, None),
        Err(_) => (Lock::Unknown, None),
    }
}

/// Whether a run directory is dead, given its lock and whether the pid in
/// its name is alive (consulted only when there is no lock file; §6.2).
pub(super) fn run_is_dead(lock: Lock, pid_alive: impl FnOnce() -> bool) -> bool {
    match lock {
        Lock::Free => true,
        Lock::Held | Lock::Unknown => false,
        Lock::Missing => !pid_alive(),
    }
}

/// The pid a run directory name under the scratch root starts with.
pub(super) fn owner_pid(name: &OsStr) -> Option<i32> {
    let name = name.to_str()?;
    let (pid, rest) = name.split_once('-')?;
    if rest.is_empty() {
        return None;
    }
    parse_pid(pid)
}

/// Detaches the attachments of, and removes, run directories under `root`
/// whose navctl has exited (see [`run_is_dead`]). A directory is removed
/// only once nothing refers into it. Nothing outside `root` is touched.
pub(super) fn sweep_stale(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        if cancelled() {
            return;
        }
        let dir = e.path();
        let Some(pid) = owner_pid(&e.file_name()) else {
            continue;
        };
        if !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        // Held until the directory is gone, so no other sweep takes it.
        let (lock, _held) = probe_lock(&dir);
        if !run_is_dead(lock, || pid_alive(pid)) {
            continue;
        }
        let swept = release(&dir, true).and_then(|()| remove_run_dir(&dir));
        match swept {
            Ok(()) => {}
            Err(_) if cancelled() => return,
            Err(why) => nav_core::safe_eprintln!(
                "navctl: warning: {why}; keeping stale scratch directory {}",
                dir.display()
            ),
        }
    }
}

/// Detaches every attachment of ours (its image or a mount point under
/// `run`), then removes `run` if nothing of ours is left attached. With
/// `attach_cut` (an attach killed before it returned), first waits up to
/// [`SETTLE`] for it to land; if it does not, keeps `run`.
/// Returns whether nothing of ours is attached and `run` is gone; otherwise
/// warns and keeps `run` for a later run's sweep.
pub(super) fn cleanup_run(run: &Path, attach_cut: bool) -> bool {
    let landed = attach_cut && settle(run);
    let result = release(run, false).and_then(|()| {
        if attach_cut && !landed {
            Err("an hdiutil attach was cut short and may still finish".into())
        } else {
            remove_run_dir(run)
        }
    });
    match result {
        Ok(()) => true,
        Err(why) => {
            nav_core::safe_eprintln!(
                "navctl: warning: {why}; keeping scratch directory {} for a later run to clean up",
                run.display()
            );
            false
        }
    }
}

/// How long cleanup watches for a killed attach to land.
const SETTLE: Duration = Duration::from_secs(5);

/// Waits up to [`SETTLE`] for an attachment of `run` to appear, and
/// detaches it. Returns whether one appeared.
fn settle(run: &Path) -> bool {
    let end = std::time::Instant::now() + SETTLE;
    while std::time::Instant::now() < end {
        let ours: Vec<Attachment> = attachments(false)
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.refers_into(run))
            .collect();
        if !ours.is_empty() {
            ours.iter().for_each(detach);
            return true;
        }
        thread::sleep(Duration::from_millis(250));
    }
    false
}

/// Detaches every attachment referring into `dir` and checks that none is
/// left. A listing that fails is an error, never "nothing attached".
/// `stale`: a sweep, so listings stop on a cancel and each detach is noted
/// as left by an earlier run.
fn release(dir: &Path, stale: bool) -> Result<(), String> {
    let ours = || -> Result<Vec<Attachment>, String> {
        Ok(attachments(stale)?
            .into_iter()
            .filter(|a| a.refers_into(dir))
            .collect())
    };
    let found = ours()?;
    if found.is_empty() {
        return Ok(());
    }
    for a in &found {
        if stale {
            nav_core::safe_eprintln!(
                "navctl: detaching a stale scratch mount from an earlier run: {}",
                a.describe()
            );
        }
        detach(a);
    }
    let left: Vec<String> = ours()?.iter().map(Attachment::describe).collect();
    if left.is_empty() {
        Ok(())
    } else {
        Err(format!("could not detach {}", left.join(", ")))
    }
}

/// Removes `dir`: the empty mount-point directories, the mount directory
/// and the files directly in `dir`. Never recursive, so it cannot delete
/// into a volume that is still mounted, and neither directory is listed if
/// it is a symlink when checked. Errors if `dir` is still there.
pub(super) fn remove_run_dir(dir: &Path) -> Result<(), String> {
    let real_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    for d in [dir.join(MOUNT_DIR), dir.to_path_buf()] {
        // `dir` first: a symlinked one would make its `mnt` look real.
        if !real_dir(dir) || !real_dir(&d) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let _ = if e.file_type().is_ok_and(|t| t.is_dir()) {
                std::fs::remove_dir(e.path())
            } else {
                std::fs::remove_file(e.path())
            };
        }
    }
    match std::fs::remove_dir(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(format!("could not remove the scratch directory: {e}"))
        }
        _ => Ok(()),
    }
}
