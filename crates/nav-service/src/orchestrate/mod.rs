//! Install / uninstall / residue-check, driven off one [`Layout`] and one
//! [`SystemOps`] (§11.10). The three share the [`Layout::manifest`] enumeration
//! so teardown can't drift behind install and orphan root-owned files.
//!
//! Filesystem work uses plain `std::fs` against prefixed paths (fakes faithfully
//! under a temp dir); only the privileged operations go through the seam.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use crate::ops::SystemOps;
use crate::{FsKind, Layout, CODESIGN_ID, LABEL, TCC_SERVICE};

const DIR_MODE: u32 = 0o755;
/// Config and state dirs: root only, so other users can't read navd's logs (§11.4).
const PRIVATE_DIR_MODE: u32 = 0o700;
const PLIST_MODE: u32 = 0o644;
const BIN_MODE: u32 = 0o755;

/// How long to wait for launchd to drop a job after `bootout`. launchd's
/// default `ExitTimeOut` SIGKILLs at 20s, so this leaves it room to finish.
const BOOTOUT_WAIT: Duration = Duration::from_secs(30);
const BOOTOUT_POLL: Duration = Duration::from_millis(100);

/// `bootout` `label`, then wait up to `timeout` until launchd no longer lists
/// it. `bootout` returns before the job is gone, so a bootstrap straight after
/// it fails with EIO (#291). Errors name the label if it is still loaded.
fn bootout_and_wait(
    ops: &dyn SystemOps,
    label: &str,
    timeout: Duration,
    poll: Duration,
) -> Result<()> {
    ops.bootout(label)?;
    let deadline = Instant::now() + timeout;
    while ops.is_loaded(label)? {
        anyhow::ensure!(
            Instant::now() < deadline,
            "{label} still loaded {}s after bootout",
            timeout.as_secs()
        );
        std::thread::sleep(poll);
    }
    Ok(())
}

/// What [`install`] copied.
#[derive(Debug, Clone)]
pub struct InstallReport {
    /// The source after following symlinks.
    pub source: PathBuf,
    /// Lowercase-hex SHA-256 of the source bytes, taken while copying, before
    /// the ad-hoc codesign step changes the installed file.
    pub sha256: String,
}

/// Copy `navd` to its root-owned home, lay down state dirs and the plist, and
/// bootstrap the daemon. Idempotent: safe to re-run over an existing install.
///
/// `navd_src` is resolved (symlinks followed), then opened with `O_NOFOLLOW`
/// and checked on the open handle: it must be a regular file, not group- or
/// world-writable, and owned by a uid in `allowed_owners`. The copy reads from
/// that same handle. Hardening only: it cannot stop code running as an allowed
/// owner from swapping the file (§11.10).
/// Requires the privileges `ops` implies — real installs run as root.
pub fn install(
    layout: &Layout,
    ops: &dyn SystemOps,
    navd_src: &Path,
    allowed_owners: &[u32],
) -> Result<InstallReport> {
    let source = fs::canonicalize(navd_src)
        .with_context(|| format!("navd binary not found at {}", navd_src.display()))?;
    let mut src_file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&source)
        .with_context(|| format!("opening {}", source.display()))?;
    let meta = src_file.metadata()?;
    anyhow::ensure!(
        meta.is_file(),
        "refusing {}: not a regular file",
        source.display()
    );
    anyhow::ensure!(
        meta.mode() & 0o022 == 0,
        "refusing {}: group- or world-writable (fix: chmod go-w)",
        source.display()
    );
    anyhow::ensure!(
        allowed_owners.contains(&meta.uid()),
        "refusing {}: owned by uid {}, allowed uids are {:?} (fix: chown to one of them)",
        source.display(),
        meta.uid(),
        allowed_owners
    );
    let helper_dir = layout.helper_dir();
    let helper_preexists = helper_dir.symlink_metadata().is_ok();
    if helper_preexists {
        check_shared_dir(&helper_dir, layout.prefix())?;
    }

    // Tear out a still-loaded prior job so the new plist bootstraps cleanly.
    // ETXTBSY on the copy below is avoided by the unlink before `fs::copy`,
    // not by this.
    if ops.is_loaded(LABEL)? {
        bootout_and_wait(ops, LABEL, BOOTOUT_WAIT, BOOTOUT_POLL)?;
    }

    // Root-owned config and state dirs; state holds the helper-dir marker.
    for dir in [layout.config_dir(), layout.state_dir()] {
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(PRIVATE_DIR_MODE))?;
        ops.chown_root(&dir)?;
    }

    // Root-owned copy of the daemon (never the Cellar path, §11.10). The helper
    // dir is Apple-shared: create it only if absent and set explicit root:wheel
    // 0755 perms only when we created it — never re-permission a dir another
    // installer already owns, and don't leave the perms to root's umask.
    // Marker first, so a failure after creating the dir can't leave it unmarked.
    if !helper_preexists {
        let marker = layout.helper_dir_marker();
        fs::write(&marker, b"").with_context(|| format!("writing marker {}", marker.display()))?;
        fs::set_permissions(&marker, fs::Permissions::from_mode(PLIST_MODE))?;
        ops.chown_root(&marker)?;
        fs::create_dir_all(&helper_dir)
            .with_context(|| format!("creating {}", helper_dir.display()))?;
        fs::set_permissions(&helper_dir, fs::Permissions::from_mode(DIR_MODE))?;
        ops.chown_root(&helper_dir)?;
    }
    let bin = layout.helper_binary();
    // Unlink any existing binary first: a still-running prior daemon keeps its
    // old inode open, so `fs::copy` creates a fresh one instead of truncating
    // the one in use — this, not the `bootout` above, is what avoids ETXTBSY.
    remove_file_if_present(&bin).with_context(|| format!("removing old {}", bin.display()))?;
    let sha256 = copy_hashed(&mut src_file, &bin)
        .with_context(|| format!("copying navd to {}", bin.display()))?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(BIN_MODE))?;
    ops.chown_root(&bin)?;
    ops.codesign_adhoc(&bin, CODESIGN_ID)?;

    // LaunchDaemon plist, pointing at the copied binary.
    let plist = layout.plist_path();
    if let Some(parent) = plist.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&plist, layout.render_plist())
        .with_context(|| format!("writing {}", plist.display()))?;
    fs::set_permissions(&plist, fs::Permissions::from_mode(PLIST_MODE))?;
    ops.chown_root(&plist)?;

    // Clear a sticky disable override before loading — but only when one is
    // actually set: an unconditional `enable` writes a persistent enabled
    // record into launchd's disabled DB, itself residue (§11.10).
    if ops.is_disabled(LABEL)? {
        ops.enable(LABEL)?;
    }
    ops.bootstrap(&plist)?;
    Ok(InstallReport { source, sha256 })
}

/// Refuse a pre-existing shared `dir` that is a symlink, is group- or
/// world-writable, or isn't owned by `prefix`'s owner (root for the real `/`):
/// its owner could swap the root daemon's binary (threat model §7 K).
fn check_shared_dir(dir: &Path, prefix: &Path) -> Result<()> {
    let root_uid = fs::metadata(prefix)?.uid();
    let meta = fs::symlink_metadata(dir)?;
    anyhow::ensure!(meta.is_dir(), "refusing {}: not a directory", dir.display());
    anyhow::ensure!(
        meta.mode() & 0o022 == 0,
        "refusing {}: group- or world-writable",
        dir.display()
    );
    anyhow::ensure!(
        meta.uid() == root_uid,
        "refusing {}: owned by uid {}, not {root_uid}",
        dir.display(),
        meta.uid()
    );
    Ok(())
}

/// Copy `src` to a new file at `dst`, returning the lowercase-hex SHA-256 of
/// the bytes copied.
fn copy_hashed(src: &mut fs::File, dst: &Path) -> Result<String> {
    // Owner-only until install sets the final mode, whatever the umask.
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(dst)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.sync_all()?;
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// What an uninstall managed to do. Best-effort: every artifact is attempted
/// regardless of earlier failures, so a partial install still tears down.
#[derive(Debug, Default)]
pub struct UninstallReport {
    pub removed: Vec<PathBuf>,
    pub errors: Vec<String>,
}

impl UninstallReport {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Reverse [`install`], tolerant of a partial or failed install. Never fails
/// because a piece is already gone; collects errors rather than aborting.
///
/// Does not touch the Homebrew-managed `navctl` (§11.10). The TCC grant is
/// reset best-effort and scoped to [`CODESIGN_ID`] — the one artifact with no
/// guaranteed removal (§11.8).
pub fn uninstall(layout: &Layout, ops: &dyn SystemOps) -> UninstallReport {
    let mut report = UninstallReport::default();

    // Clear a sticky disable override *before* bootout (it survives bootout),
    // but only if one is set — an unconditional `enable` would leave a
    // persistent enabled record, defeating zero residue (§11.10). On a failed
    // check, clear defensively so a stuck override can't block a re-install.
    let disabled = match ops.is_disabled(LABEL) {
        Ok(d) => d,
        Err(e) => {
            report.errors.push(format!("is_disabled {LABEL}: {e:#}"));
            true
        }
    };
    if disabled {
        if let Err(e) = ops.enable(LABEL) {
            report.errors.push(format!("enable {LABEL}: {e:#}"));
        }
    }
    if let Err(e) = bootout_and_wait(ops, LABEL, BOOTOUT_WAIT, BOOTOUT_POLL) {
        report.errors.push(format!("bootout {LABEL}: {e:#}"));
    }

    let helper_dir_ours = layout.helper_dir_marker().is_file();
    let mut helper_dir_failed = false;
    for artifact in layout.manifest().fs {
        let path = artifact.path;
        let result = match artifact.kind {
            FsKind::File => remove_file_if_present(&path),
            // Keep the marker so a re-run can still reclaim the helper dir.
            FsKind::Dir if helper_dir_failed && path == layout.state_dir() => {
                report.errors.push(format!(
                    "{}: kept, holds the helper-dir marker",
                    path.display()
                ));
                continue;
            }
            FsKind::Dir => remove_dir_all_if_present(&path),
            // A non-empty shared dir holds another installer's helper (§11.10).
            FsKind::SharedDir => {
                let r = remove_shared_dir_if_empty(&path, helper_dir_ours);
                helper_dir_failed = r.is_err();
                r
            }
        };
        match result {
            Ok(true) => report.removed.push(path),
            Ok(false) => {}
            Err(e) => report.errors.push(format!("{}: {e:#}", path.display())),
        }
    }

    // Honest residual: attempt the scoped reset; can't be guaranteed (§11.8).
    if let Err(e) = ops.tccutil_reset(TCC_SERVICE, CODESIGN_ID) {
        report
            .errors
            .push(format!("tccutil reset {CODESIGN_ID}: {e:#}"));
    }

    report
}

/// Observable leftover state after an uninstall. Excludes TCC: its grant can't
/// be queried here, so it's reported by [`uninstall`]'s action, not asserted.
#[derive(Debug, Default)]
pub struct ResidueReport {
    /// Manifest paths still present (a `SharedDir` only if we created it, and it
    /// is present and empty).
    pub fs_residue: Vec<PathBuf>,
    pub launchd_loaded: bool,
    pub launchd_disabled: bool,
    /// A benign `=> enabled` record lingering in launchd's disabled DB.
    /// Reported for visibility but not counted as unclean: there's no CLI to
    /// unset it, and uninstall only ever creates it while clearing a real
    /// disable override (§11.10/§11.8).
    pub launchd_enabled_record: bool,
    /// `navd`-named entries in our parent dirs that the manifest doesn't list —
    /// a backstop against manifest drift.
    pub swept_extras: Vec<PathBuf>,
}

impl ResidueReport {
    /// True when nothing observable is left behind.
    pub fn is_clean(&self) -> bool {
        self.fs_residue.is_empty()
            && !self.launchd_loaded
            && !self.launchd_disabled
            && self.swept_extras.is_empty()
    }
}

/// Manifest paths still present (a `SharedDir` only if we created it, and it
/// is present and empty).
fn fs_leftovers(layout: &Layout) -> Result<Vec<PathBuf>> {
    let helper_dir_ours = layout.helper_dir_marker().is_file();
    let mut found = Vec::new();
    for artifact in layout.manifest().fs {
        let leftover = match artifact.kind {
            // `symlink_metadata` doesn't follow symlinks, so it also catches a
            // dangling one — `exists()` would miss it, but `remove_file_if_present`
            // (uninstall) removes it, so residue must see it too.
            FsKind::File | FsKind::Dir => fs::symlink_metadata(&artifact.path).is_ok(),
            FsKind::SharedDir => {
                helper_dir_ours && artifact.path.is_dir() && is_empty_dir(&artifact.path)?
            }
        };
        if leftover {
            found.push(artifact.path);
        }
    }
    Ok(found)
}

/// `navd`-named entries in our parent dirs that the manifest doesn't list.
fn stray_entries(layout: &Layout) -> Result<Vec<PathBuf>> {
    let manifest = layout.manifest();
    let managed: std::collections::HashSet<&PathBuf> =
        manifest.fs.iter().map(|a| &a.path).collect();
    let mut found = Vec::new();
    for dir in sweep_dirs(layout) {
        if !dir.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&dir).with_context(|| format!("sweeping {}", dir.display()))? {
            let path = entry?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if is_our_namespace(name) && !managed.contains(&path) {
                found.push(path);
            }
        }
    }
    Ok(found)
}

/// Every filesystem leftover of an install, manifest or stray, without
/// asking launchd; so it works without root. Empty means none.
pub fn on_disk(layout: &Layout) -> Result<Vec<PathBuf>> {
    let mut found = fs_leftovers(layout)?;
    found.extend(stray_entries(layout)?);
    Ok(found)
}

/// Assert-clean check the verify runner calls. Reports rather than mutates.
pub fn residue(layout: &Layout, ops: &dyn SystemOps) -> Result<ResidueReport> {
    let mut report = ResidueReport {
        fs_residue: fs_leftovers(layout)?,
        ..ResidueReport::default()
    };
    report.launchd_loaded = ops.is_loaded(LABEL)?;
    let record = ops.disable_record(LABEL)?;
    report.launchd_disabled = record == Some(true);
    report.launchd_enabled_record = record == Some(false);
    report.swept_extras = stray_entries(layout)?;
    Ok(report)
}

/// Whether `name` looks like one of ours: exactly `navd`, `navd.`-prefixed
/// (e.g. `navd.out.log`), or `com.nav.navd`-prefixed (e.g. a launchd label
/// plist) — narrow enough that an unrelated `com.other.mynavdhelper` isn't
/// swept as a false positive.
fn is_our_namespace(name: &str) -> bool {
    name == "navd" || name.starts_with("navd.") || name.starts_with("com.nav.navd")
}

/// The parent dirs a name sweep inspects for stray `navd`-named artifacts.
fn sweep_dirs(layout: &Layout) -> Vec<PathBuf> {
    let mut dirs = vec![layout.helper_dir()];
    for p in [layout.plist_path(), layout.config_dir(), layout.state_dir()] {
        if let Some(parent) = p.parent() {
            dirs.push(parent.to_path_buf());
        }
    }
    dirs
}

fn is_empty_dir(path: &Path) -> Result<bool> {
    Ok(fs::read_dir(path)?.next().is_none())
}

fn remove_file_if_present(path: &Path) -> Result<bool> {
    if path.exists() || path.is_symlink() {
        fs::remove_file(path)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn remove_dir_all_if_present(path: &Path) -> Result<bool> {
    if path.exists() {
        fs::remove_dir_all(path)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn remove_shared_dir_if_empty(path: &Path, ours: bool) -> Result<bool> {
    if ours && path.is_dir() && is_empty_dir(path)? {
        fs::remove_dir(path)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests;
