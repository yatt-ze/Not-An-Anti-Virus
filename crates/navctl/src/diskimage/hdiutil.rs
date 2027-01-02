//! `hdiutil` plumbing: running it, plist results, and the attachment list.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use nav_core::engine::process::{run_capped, Captured};
use nav_core::formats::plist;
use nav_core::PlistValue;

use super::attach::whole_disk;
use super::signal::CANCEL;

pub(super) const HDIUTIL: &str = "/usr/bin/hdiutil";
/// Wall-clock limit on every other `hdiutil` call.
pub(super) const QUERY_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn os(s: &str) -> &OsStr {
    OsStr::new(s)
}

/// One image `hdiutil info` lists.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Attachment {
    /// Whole-disk device; detaching it detaches every entity.
    pub(super) device: Option<String>,
    pub(super) image_path: Option<PathBuf>,
    pub(super) mount_points: Vec<PathBuf>,
}

impl Attachment {
    /// The image path and every mount point.
    fn paths(&self) -> impl Iterator<Item = &Path> {
        self.image_path
            .iter()
            .chain(&self.mount_points)
            .map(PathBuf::as_path)
    }

    /// Whether the image or a mount point is under `dir` (canonical, as
    /// hdiutil reports paths).
    pub(super) fn refers_into(&self, dir: &Path) -> bool {
        self.paths().any(|p| p.starts_with(dir))
    }

    /// What `hdiutil detach` is given: the device, else a mount point.
    fn target(&self) -> Option<&OsStr> {
        self.device
            .as_deref()
            .map(OsStr::new)
            .or_else(|| self.mount_points.first().map(|m| m.as_os_str()))
    }

    pub(super) fn describe(&self) -> String {
        let device = self.device.as_deref().unwrap_or("unknown device");
        match self.mount_points.first() {
            Some(m) => format!("{} ({device})", m.display()),
            None => device.to_string(),
        }
    }
}

/// Everything `hdiutil info` lists. `cancellable`: stop once a cancel
/// signal arrives; otherwise it runs even after one.
pub(super) fn attachments(cancellable: bool) -> Result<Vec<Attachment>, String> {
    let args = [os("info"), os("-plist")];
    let out = if cancellable {
        run_hdiutil(&args, QUERY_TIMEOUT)
    } else {
        run_hdiutil_uncancellable(&args, QUERY_TIMEOUT)
    };
    let info =
        plist_result(&args, out).map_err(|e| format!("could not list attached images: {e}"))?;
    parse_info(&info).ok_or_else(|| "could not list attached images: no image list".into())
}

/// The attachments in an `info -plist` result, or `None` if it has no
/// `images` list.
pub(super) fn parse_info(info: &PlistValue) -> Option<Vec<Attachment>> {
    let images = info.get("images").and_then(PlistValue::as_array)?;
    let all = images
        .iter()
        .map(|img| {
            let entities = img
                .get("system-entities")
                .and_then(PlistValue::as_array)
                .unwrap_or_default();
            Attachment {
                device: whole_disk(entities),
                image_path: img
                    .get("image-path")
                    .and_then(PlistValue::as_str)
                    .map(PathBuf::from),
                mount_points: entities
                    .iter()
                    .filter_map(|e| e.get("mount-point").and_then(PlistValue::as_str))
                    .map(PathBuf::from)
                    .collect(),
            }
        })
        .collect();
    Some(all)
}

/// `hdiutil detach`, retried with `-force`. Runs even after a cancel.
pub(super) fn detach(a: &Attachment) {
    let Some(target) = a.target() else {
        return;
    };
    for force in [false, true] {
        let mut args = vec![os("detach"), target, os("-quiet")];
        if force {
            args.push(os("-force"));
        }
        if run_hdiutil_uncancellable(&args, QUERY_TIMEOUT).is_ok_and(|o| o.success()) {
            return;
        }
    }
}

/// `out`'s stdout as a plist, or `None` if it was cut or unparseable.
pub(super) fn captured_plist(out: &Captured) -> Option<PlistValue> {
    if out.stdout_cut {
        return None;
    }
    plist::parse(&out.stdout)
}

/// The last stderr line that is not a deprecation warning.
pub(super) fn error_line(out: &Captured) -> String {
    String::from_utf8_lossy(&out.stderr)
        .lines()
        .rev()
        .find(|l| {
            let warning = l.contains("WARNING:") && l.contains("is deprecated");
            !l.trim().is_empty() && !warning
        })
        .map(|l| l.trim().trim_start_matches("hdiutil: ").to_string())
        .unwrap_or_else(|| "hdiutil reported no reason".into())
}

pub(super) fn query_plist(args: &[&OsStr]) -> Result<PlistValue, String> {
    plist_result(args, run_hdiutil(args, QUERY_TIMEOUT))
}

/// The plist an `hdiutil args` run printed, or why there is none.
pub(super) fn plist_result(
    args: &[&OsStr],
    out: io::Result<Captured>,
) -> Result<PlistValue, String> {
    let verb = args[0].to_string_lossy().into_owned();
    let out = out.map_err(|e| format!("hdiutil {verb}: {e}"))?;
    if out.timed_out {
        return Err(format!("hdiutil {verb} timed out"));
    }
    if !out.success() {
        return Err(format!("hdiutil {verb} failed: {}", error_line(&out)));
    }
    captured_plist(&out).ok_or_else(|| format!("hdiutil {verb}: unreadable output"))
}

pub(super) fn run_hdiutil(args: &[&OsStr], timeout: Duration) -> io::Result<Captured> {
    retry_busy(|| {
        if CANCEL.load(Ordering::SeqCst) != 0 {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
        }
        run_capped(HDIUTIL, args, timeout, Some(&CANCEL))
    })
}

fn run_hdiutil_uncancellable(args: &[&OsStr], timeout: Duration) -> io::Result<Captured> {
    retry_busy(|| run_capped(HDIUTIL, args, timeout, None))
}

/// Extra attempts for an hdiutil call failing with EAGAIN (about 14 s).
const BUSY_RETRIES: u32 = 10;

/// Retries `call` while hdiutil fails with "Resource temporarily
/// unavailable", as it does while the image is still attached or detaching.
fn retry_busy(mut call: impl FnMut() -> io::Result<Captured>) -> io::Result<Captured> {
    let mut attempt = 0;
    loop {
        let out = call()?;
        let busy = !out.success()
            && !out.timed_out
            && String::from_utf8_lossy(&out.stderr).contains("Resource temporarily unavailable");
        attempt += 1;
        if !busy || attempt > BUSY_RETRIES {
            return Ok(out);
        }
        thread::sleep(Duration::from_millis(250 * u64::from(attempt)));
    }
}
