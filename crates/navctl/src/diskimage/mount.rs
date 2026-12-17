//! Mounting a cloned image and scanning its volumes (§6.2).

use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use nav_core::engine::process::path_arg;
#[cfg(target_os = "macos")]
use nav_core::engine::process::{run_capped, Captured};
use nav_core::{scan_volumes, PlistValue, ScanBudget, TargetScan};

#[cfg(target_os = "macos")]
use crate::fsutil::create_private_dir;

use super::attach::{efi_gap, parse_attach, Attached};
use super::clone::clear_flags;
#[cfg(target_os = "macos")]
use super::hdiutil::QUERY_TIMEOUT;
use super::hdiutil::{captured_plist, error_line, os, query_plist, run_hdiutil};
use super::scratch::MOUNT_DIR;
use super::signal::cancelled;
#[cfg(target_os = "macos")]
use super::{scratch::random_hex, signal::CANCEL};
use super::{ImageReport, MAX_IMAGE_BYTES, MAX_VOLUME_BYTES, MOUNT_TIMEOUT};

#[cfg(target_os = "macos")]
const DISKUTIL: &str = "/usr/sbin/diskutil";
/// EFI slices navctl mounts per image; each costs up to a diskutil timeout.
const MAX_EFI_MOUNTS: usize = 1;

/// Checks the clone, attaches it under `run/mnt` and scans its volumes,
/// labelling results with `label`. `attaching` as in [`super::mount_and_scan`].
pub(super) fn scan_clone(
    image: &Path,
    label: &Path,
    run: &Path,
    budget: &ScanBudget,
    attaching: &AtomicBool,
) -> Result<ImageReport, String> {
    check_clone(image)?;
    let image_arg = path_arg(image);
    check_image_info(image_arg.as_os_str())?;

    let mounts = run.join(MOUNT_DIR);
    let entities = attach_clone(image_arg.as_os_str(), &mounts, attaching)?;
    let outcomes = mount_efi_slices(&entities, &mounts)?;
    let candidates = entities.candidates;
    let (volumes, mut gaps) = merge_efi(entities, outcomes);

    // Volumes sit one level below `mounts`, so their contents keep the
    // caller's depth limit.
    let walk_budget = ScanBudget {
        max_depth: budget.max_depth.saturating_add(1),
        ..*budget
    };
    let started = std::time::Instant::now();
    let roots: Vec<PathBuf> = volumes.iter().map(|(_, v)| v.clone()).collect();
    let mut scan = scan_volumes(&mounts, &roots, &walk_budget)
        .map_err(|e| format!("cannot read the mounted volume: {e}"))?;
    let walk_time = started.elapsed();
    relabel(&mut scan, label, &volumes, candidates > 1);
    gaps.extend(vanished(&volumes, is_mount_point));
    Ok(ImageReport {
        scan,
        volumes: volumes.len(),
        gaps,
        walk_time,
        released: false,
    })
}

/// Opens the clone, clears flags that would block its removal, and checks it
/// is still a disk image within [`MAX_IMAGE_BYTES`].
fn check_clone(image: &Path) -> Result<(), String> {
    let clone = File::open(image).map_err(|e| format!("cannot open the clone: {e}"))?;
    // `uchg`/`uappnd` come across with the clone and would stop its removal.
    clear_flags(&clone).map_err(|e| format!("cannot clear the clone's file flags: {e}"))?;
    if !matches!(
        nav_core::formats::disk_image::format_of_file(&clone),
        Ok(Some(_))
    ) {
        return Err("image changed before it was cloned and is no longer a disk image".into());
    }
    let len = clone
        .metadata()
        .map_err(|e| format!("cannot stat image: {e}"))?
        .len();
    if len > MAX_IMAGE_BYTES {
        return Err(limit_reason(format!(
            "image file is larger than {} GiB",
            MAX_IMAGE_BYTES >> 30
        )));
    }
    Ok(())
}

/// Refuses an encrypted image or one over [`MAX_VOLUME_BYTES`] logical size.
fn check_image_info(image_arg: &OsStr) -> Result<(), String> {
    // Before anything else reads the image: `imageinfo` on an encrypted
    // image without `-stdinpass` raises a GUI passphrase prompt.
    let enc = query_plist(&[os("isencrypted"), os("-plist"), image_arg])?;
    match enc.get("encrypted").and_then(PlistValue::as_bool) {
        Some(false) => {}
        Some(true) => return Err("image is encrypted".into()),
        None => return Err("could not tell whether the image is encrypted".into()),
    }
    let info = query_plist(&[os("imageinfo"), os("-plist"), os("-stdinpass"), image_arg])?;
    let logical = info
        .get("Size Information")
        .and_then(|s| s.get("Total Bytes"))
        .and_then(PlistValue::as_i64)
        .ok_or("logical size of the image unknown")?;
    if logical < 0 || logical as u64 > MAX_VOLUME_BYTES {
        return Err(limit_reason(format!(
            "logical size is larger than {} GiB",
            MAX_VOLUME_BYTES >> 30
        )));
    }
    Ok(())
}

/// Runs `hdiutil attach` on the clone under `mounts` and parses the result;
/// errs unless at least one volume mounted, all read-only, nosuid and
/// nodev. `attaching` as in [`super::mount_and_scan`].
fn attach_clone(
    image_arg: &OsStr,
    mounts: &Path,
    attaching: &AtomicBool,
) -> Result<Attached, String> {
    attaching.store(true, Ordering::SeqCst);
    let out = run_hdiutil(
        &[
            os("attach"),
            os("-readonly"),
            os("-nobrowse"),
            os("-noautoopen"),
            os("-noautofsck"),
            os("-owners"),
            os("off"),
            os("-verify"),
            os("-stdinpass"),
            os("-plist"),
            os("-mountrandom"),
            mounts.as_os_str(),
            image_arg,
        ],
        MOUNT_TIMEOUT,
    );
    // Only a started child that was killed may still land; run_capped
    // errs only when nothing was spawned.
    if !matches!(&out, Ok(o) if o.timed_out) {
        attaching.store(false, Ordering::SeqCst);
    }
    let out = out.map_err(|e| format!("hdiutil attach: {e}"))?;
    if out.timed_out {
        return Err(limit_reason(format!(
            "mount did not finish within {} s",
            MOUNT_TIMEOUT.as_secs()
        )));
    }
    if !out.success() {
        return Err(format!("mount failed: {}", error_line(&out)));
    }
    let attached = captured_plist(&out).ok_or("mount failed: unreadable hdiutil output")?;
    let entities = parse_attach(&attached, mounts);
    if entities.volumes.is_empty() {
        return Err("no volume on the image mounted".into());
    }
    if let Some((n, _)) = entities.volumes.iter().find(|(_, v)| !locked_down(v)) {
        return Err(format!(
            "volume {n} was not mounted read-only, nosuid and nodev, so it was not scanned"
        ));
    }
    Ok(entities)
}

/// An EFI slice's volume number and its mount point, or why it has none.
type EfiOutcome = (usize, Result<PathBuf, String>);

/// Mounts up to [`MAX_EFI_MOUNTS`] of `entities`' EFI slices; the result per
/// volume number is its mount point or why not. Errs on a cancel.
fn mount_efi_slices(entities: &Attached, mounts: &Path) -> Result<Vec<EfiOutcome>, String> {
    let mut outcomes = Vec::new();
    for (i, (n, dev)) in entities.efi.iter().enumerate() {
        if i >= MAX_EFI_MOUNTS {
            outcomes.push((
                *n,
                Err(format!(
                    "only {MAX_EFI_MOUNTS} EFI system partition is mounted per image"
                )),
            ));
            continue;
        }
        if cancelled() {
            return Err("interrupted".into());
        }
        outcomes.push((*n, mount_efi(*n, dev, mounts)?));
        if cancelled() {
            return Err("interrupted".into());
        }
    }
    Ok(outcomes)
}

/// `attached`'s volumes and gaps with the EFI mount `outcomes` (volume
/// number, then mount point or why not) merged in, both in number order.
pub(super) fn merge_efi(
    attached: Attached,
    outcomes: Vec<(usize, Result<PathBuf, String>)>,
) -> (Vec<(usize, PathBuf)>, Vec<String>) {
    let (mut volumes, mut gaps) = (attached.volumes, attached.gaps);
    for (n, outcome) in outcomes {
        match outcome {
            Ok(mp) => volumes.push((n, mp)),
            Err(why) => gaps.push((n, format!("{}: {why}", efi_gap(n)))),
        }
    }
    volumes.sort_by_key(|(n, _)| *n);
    gaps.sort_by_key(|(n, _)| *n);
    (volumes, gaps.into_iter().map(|(_, g)| g).collect())
}

/// Mounts EFI slice `dev` (volume `n`) at `mounts/efi.<random>` through
/// `diskutil` (§6.2). `Ok(Ok(mount point))` once [`locked_down`];
/// `Ok(Err(why))` if it did not mount or was unmounted again; `Err` if a
/// rejected mount could not be removed.
#[cfg(target_os = "macos")]
fn mount_efi(n: usize, dev: &str, mounts: &Path) -> Result<Result<PathBuf, String>, String> {
    let made = random_hex().map(|r| mounts.join(format!("efi.{r}")));
    let Ok(mp) = made.and_then(|mp| {
        create_private_dir(&mp)?;
        Ok(mp)
    }) else {
        return Ok(Err("could not create its mount point".into()));
    };
    let args = [
        os("mount"),
        os("readOnly"),
        os("-mountOptions"),
        os("ro,nosuid,nodev,nobrowse"),
        os("-mountPoint"),
        mp.as_os_str(),
        os(dev),
    ];
    // Killing a hung diskutil is safe: removing `mp` below stops a late
    // mount from landing there.
    let why = match run_capped(DISKUTIL, &args, QUERY_TIMEOUT, Some(&CANCEL)) {
        Err(e) => format!("diskutil: {e}"),
        Ok(o) if o.timed_out => format!("diskutil timed out after {} s", QUERY_TIMEOUT.as_secs()),
        Ok(o) if !o.success() => format!("diskutil failed: {}", diskutil_error(&o)),
        Ok(_) if !is_mount_point(&mp) => "diskutil reported a mount that is not there".into(),
        Ok(_) if !locked_down(&mp) => "it was mounted without read-only, nosuid and nodev".into(),
        Ok(_) => return Ok(Ok(mp)),
    };
    if is_mount_point(&mp) {
        let unmount = [os("unmount"), os("force"), mp.as_os_str()];
        let _ = run_capped(DISKUTIL, &unmount, QUERY_TIMEOUT, None);
    }
    match std::fs::remove_dir(&mp) {
        Ok(()) => Ok(Err(why)),
        Err(e) => Err(format!(
            "volume {n} (EFI system partition): {why}, and could not be unmounted: {e}"
        )),
    }
}

/// diskutil's first non-empty line of stderr, else of stdout, where it
/// often reports a failed mount.
#[cfg(target_os = "macos")]
fn diskutil_error(out: &Captured) -> String {
    [&out.stderr, &out.stdout]
        .iter()
        .find_map(|b| {
            let text = String::from_utf8_lossy(b);
            let line = text.lines().map(str::trim).find(|l| !l.is_empty())?;
            Some(line.to_string())
        })
        .unwrap_or_else(|| "no reason given".into())
}

#[cfg(not(target_os = "macos"))]
fn mount_efi(_: usize, _: &str, _: &Path) -> Result<Result<PathBuf, String>, String> {
    Ok(Err("not macOS".into()))
}

/// A gap for each of `volumes` no longer mounted where the attach put it.
pub(super) fn vanished(
    volumes: &[(usize, PathBuf)],
    mounted: impl Fn(&Path) -> bool,
) -> Vec<String> {
    volumes
        .iter()
        .filter(|(_, v)| !mounted(v))
        .map(|(n, _)| format!("volume {n} was unmounted during the scan"))
        .collect()
}

/// Whether a volume is mounted at `path` exactly (`statfs`'s mount point).
#[cfg(target_os = "macos")]
pub(super) fn is_mount_point(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: a zeroed statfs is a valid out-buffer and `c` is NUL-terminated.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut fs) } != 0 {
        return false;
    }
    let name = fs.f_mntonname.map(|c| c as u8);
    std::ffi::CStr::from_bytes_until_nul(&name)
        .is_ok_and(|on| on.to_bytes() == path.as_os_str().as_bytes())
}

#[cfg(not(target_os = "macos"))]
pub(super) fn is_mount_point(_: &Path) -> bool {
    true
}

/// Whether the volume at `path` is mounted read-only, nosuid and nodev, as
/// the system defaults for disk images; asserted since root scans mount too.
#[cfg(target_os = "macos")]
pub(super) fn locked_down(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: a zeroed statfs is a valid out-buffer and `c` is NUL-terminated.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut fs) } != 0 {
        return false;
    }
    let want = (libc::MNT_RDONLY | libc::MNT_NOSUID | libc::MNT_NODEV) as u32;
    fs.f_flags & want == want
}

#[cfg(not(target_os = "macos"))]
pub(super) fn locked_down(_: &Path) -> bool {
    true
}

fn limit_reason(what: String) -> String {
    format!("extraction limit exceeded: {what}")
}

/// Rewrites every path in `scan` from the mount to `image!path` (`image!N/path`
/// with the volume's number when `numbered`), and sets the root.
fn relabel(scan: &mut TargetScan, image: &Path, volumes: &[(usize, PathBuf)], numbered: bool) {
    let image_str = image.display().to_string();
    let label = |p: &Path| -> PathBuf {
        for (n, v) in volumes {
            if let Ok(rel) = p.strip_prefix(v) {
                let rel = rel.display();
                return if numbered {
                    PathBuf::from(format!("{image_str}!{n}/{rel}"))
                } else {
                    PathBuf::from(format!("{image_str}!{rel}"))
                };
            }
        }
        PathBuf::from(format!("{image_str}!"))
    };
    // `<mount>/x` -> `image!x`, and a bare `<mount>`; longest first, so one
    // mount name that prefixes another can't rewrite the other's paths.
    let mut prefixes: Vec<(String, String)> = Vec::new();
    for (_, v) in volumes {
        let to = label(v).display().to_string();
        prefixes.push((format!("{}/", v.display()), to.clone()));
        prefixes.push((v.display().to_string(), to.trim_end_matches('/').into()));
    }
    prefixes.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
    for r in &mut scan.results {
        r.path = label(&r.path);
        for s in &mut r.signals {
            for (from, to) in &prefixes {
                if s.description.contains(from.as_str()) {
                    s.description = s.description.replace(from.as_str(), to);
                }
            }
        }
    }
    for p in scan.skipped.iter_mut().chain(scan.unreadable.iter_mut()) {
        *p = label(p);
    }
    scan.primary = None;
    scan.root = image.to_path_buf();
}
