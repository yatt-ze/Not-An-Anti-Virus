//! Cleanup of what a killed `update` left behind (#338).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::lifecycle::{pid_alive, Who};

/// Name prefix of `update`'s scratch directory, `<prefix><pid>.<n>`.
pub(crate) const SCRATCH_PREFIX: &str = ".navctl-update.";
/// Name prefix of `update`'s staged receipt, `<prefix><pid>`.
pub(crate) const RECEIPT_TMP_PREFIX: &str = ".receipt.nav-update.";

/// Removes what a killed `update` left: its scratch directory in `bin_dir`
/// and its staged receipt. Only entries of the right type that this euid
/// owns and whose pid is gone (#338). Best effort. Call it before this
/// process stages anything: an entry with its own pid then counts as stale.
pub(crate) fn sweep_update_leftovers(who: &Who, bin_dir: &Path) {
    let receipt = who.receipt_path();
    let receipt_dir = receipt.parent().unwrap_or(&receipt);
    // SAFETY: geteuid and getpid take no arguments and never fail.
    let (euid, me) = unsafe { (libc::geteuid(), libc::getpid()) };
    for (dir, scratch) in [(bin_dir, true), (receipt_dir, false)] {
        let Ok(rd) = fs::read_dir(dir) else { continue };
        for e in rd.filter_map(Result::ok) {
            let Some(pid) = e
                .file_name()
                .to_str()
                .and_then(|n| leftover_pid(n, scratch))
            else {
                continue;
            };
            // DirEntry::metadata does not follow symlinks.
            let Ok(m) = e.metadata() else { continue };
            let kind_ok = if scratch { m.is_dir() } else { m.is_file() };
            if !kind_ok || m.uid() != euid || (pid != me && pid_alive(pid)) {
                continue;
            }
            let _ = if scratch {
                fs::remove_dir_all(e.path())
            } else {
                fs::remove_file(e.path())
            };
        }
    }
}

/// The pid in a scratch directory's or staged receipt's name.
pub(super) fn leftover_pid(name: &str, scratch: bool) -> Option<libc::pid_t> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let pid = if scratch {
        let (pid, n) = name.strip_prefix(SCRATCH_PREFIX)?.split_once('.')?;
        digits(n).then_some(pid)?
    } else {
        name.strip_prefix(RECEIPT_TMP_PREFIX)?
    };
    digits(pid)
        .then(|| pid.parse().ok())
        .flatten()
        .filter(|&p| p > 0)
}
