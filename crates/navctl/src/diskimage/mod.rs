//! Disk-image targets for `navctl scan` / `navctl rules test` (§6.2): mount
//! read-only in a private scratch directory, scan every volume as one
//! target, detach. Every failure falls back to the unmounted scan, which
//! nav-core reports `Partial` (§10, §11.8).

mod attach;
mod clone;
mod hdiutil;
mod mount;
mod scratch;
mod signal;
#[cfg(test)]
mod tests;

use clone::clone_into;
use hdiutil::HDIUTIL;
use mount::scan_clone;
use scratch::{cleanup_run, create_run_dir, scratch_root, sweep_stale};
use signal::{cancelled, on_signal, set_signal_handlers, CANCEL};

use std::fs::File;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

use nav_core::{ScanBudget, TargetScan};

/// Largest image file navctl mounts.
pub const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Largest logical size (`imageinfo`'s `Total Bytes`) navctl mounts.
pub const MAX_VOLUME_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Wall-clock limit on `hdiutil attach`.
pub const MOUNT_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the main thread waits for the worker after a cancel signal.
const CANCEL_GRACE: Duration = Duration::from_secs(2);

/// A disk image mounted and scanned.
pub struct ImageReport {
    /// Root is the image path; member paths are labelled `image!path`.
    pub scan: TargetScan,
    pub volumes: usize,
    /// Why coverage is incomplete beyond `scan`'s own budget/unreadable.
    pub gaps: Vec<String>,
    /// Time spent walking the volumes, as opposed to mounting them.
    pub walk_time: Duration,
    /// Cleanup verified that nothing of this run is still attached.
    pub released: bool,
}

pub enum ImageScan {
    /// Not a regular file holding a disk image: scan it the usual way.
    NotImage,
    /// A disk image that was not mounted, and why. `released` as in
    /// [`ImageReport::released`].
    Unmounted {
        why: String,
        released: bool,
    },
    Scanned(ImageReport),
    /// Cancelled by `signal`. `released`: cleanup verified that nothing of
    /// this run is still attached.
    Interrupted {
        signal: i32,
        released: bool,
    },
}

/// Mounts and scans `path` if it is a disk image. Must be called from the
/// main thread: it installs signal handlers and waits on a worker.
pub fn scan_image(path: &Path, budget: &ScanBudget) -> ImageScan {
    let Some(file) = open_image(path) else {
        return ImageScan::NotImage;
    };
    if let Some(why) = mount_unavailable() {
        return ImageScan::Unmounted {
            why,
            released: true,
        };
    }

    let (outcome, released) = mount_on_worker(file, path, budget);
    set_signal_handlers(libc::SIG_DFL);
    match (CANCEL.load(Ordering::SeqCst), outcome) {
        (0, Ok(report)) => ImageScan::Scanned(ImageReport { released, ..report }),
        (0, Err(why)) => ImageScan::Unmounted { why, released },
        (signal, _) => ImageScan::Interrupted { signal, released },
    }
}

/// Why this system cannot mount a disk image, or `None` if it can.
pub fn mount_unavailable() -> Option<String> {
    if !cfg!(target_os = "macos") {
        return Some("disk images are only mounted on macOS".into());
    }
    if !Path::new(HDIUTIL).is_file() {
        return Some(format!("{HDIUTIL} not found"));
    }
    None
}

/// `path` opened, if it is a regular file holding a disk image.
fn open_image(path: &Path) -> Option<File> {
    // Stat first so a FIFO or device is never opened.
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    matches!(
        nav_core::formats::disk_image::format_of_file(&file),
        Ok(Some(_))
    )
    .then_some(file)
}

/// Runs [`mount_and_scan`] on a worker thread while this thread watches for
/// a cancel signal, then cleans up either way. Also returns
/// [`cleanup_run`]'s verdict (true when nothing was ever attached).
fn mount_on_worker(
    file: File,
    path: &Path,
    budget: &ScanBudget,
) -> (Result<ImageReport, String>, bool) {
    set_signal_handlers(on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t);
    let unusable = |e: io::Error| (Err(format!("scratch directory unusable: {e}")), true);
    let root = match scratch_root() {
        Ok(root) => root,
        Err(e) => return unusable(e),
    };
    sweep_stale(&root);
    if cancelled() {
        return (Err("interrupted".into()), true);
    }
    let (run, _lock) = match create_run_dir(&root) {
        Ok(run) => run,
        Err(e) => return unusable(e),
    };

    let (tx, rx) = mpsc::channel();
    let (label, worker_run, budget) = (path.to_path_buf(), run.clone(), *budget);
    let attaching = Arc::new(AtomicBool::new(false));
    let worker_attaching = Arc::clone(&attaching);
    let worker = thread::spawn(move || {
        let r = mount_and_scan(&file, &label, &worker_run, &budget, &worker_attaching);
        let _ = tx.send(r);
    });

    let outcome = loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(r) => {
                let _ = worker.join();
                break r;
            }
            Err(mpsc::RecvTimeoutError::Timeout) if CANCEL.load(Ordering::SeqCst) != 0 => {
                // Give the worker time to kill its hdiutil child and stop; a
                // scan still walking the volume is cut off by the detach.
                if rx.recv_timeout(CANCEL_GRACE).is_ok() {
                    let _ = worker.join();
                }
                break Err("interrupted".into());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                break Err("internal error while scanning the image".into())
            }
        }
    };
    let released = cleanup_run(&run, attaching.load(Ordering::SeqCst));
    (outcome, released)
}

/// Clones `file` into `run`, checks the clone, attaches it under
/// `run/mnt` and scans the volumes, labelling results and reasons with
/// `label`. Every step after the clone reads only the clone. Mounts are
/// left for [`cleanup_run`]. `attaching` stays set if an attach was killed
/// before it returned.
fn mount_and_scan(
    file: &File,
    label: &Path,
    run: &Path,
    budget: &ScanBudget,
    attaching: &AtomicBool,
) -> Result<ImageReport, String> {
    let image = clone_into(file, label, run)?;
    scan_clone(&image, label, run, budget, attaching).map_err(|why| {
        why.replace(
            image.to_string_lossy().as_ref(),
            label.to_string_lossy().as_ref(),
        )
    })
}
