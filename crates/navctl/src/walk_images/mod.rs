//! Disk images a directory or bundle walk finds (§5.8, §6.2, #347): each is
//! mounted, scanned and detached in turn through [`diskimage::scan_image`],
//! within a per-scan image cap, a mount-time budget and what is left of the
//! walk's [`ScanBudget`]. A mounted image's members replace its own result.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nav_core::{
    is_mountable_image_signal, BudgetLimit, BudgetLimits, BudgetOutcome, CoverageGap, ScanBudget,
    ScanResult, TargetScan,
};

use crate::diskimage::{self, ImageReport, ImageScan};

/// Images one walk mounts unless `--max-images` says otherwise.
pub const DEFAULT_MAX_IMAGES: usize = 16;
/// Mount time one walk may spend across its images; the volume walks
/// themselves are bounded by the scan budget instead.
pub const MOUNT_TIME_BUDGET: Duration = Duration::from_secs(300);

/// Per-scan bounds on the images a walk mounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_images: usize,
    pub mount_time: Duration,
}

/// What a walk did with the disk images it found.
#[derive(Debug, Default, PartialEq)]
pub struct WalkImages {
    /// Images mounted and scanned, in walk order.
    pub mounted: Vec<PathBuf>,
    /// Coverage gaps of mounted images, by image path.
    pub gaps: Vec<(PathBuf, String)>,
    /// Images left unmounted, with why, in walk order.
    pub unmounted: Vec<(PathBuf, String)>,
}

impl WalkImages {
    /// Whether `path` is labelled as a member of a mounted image.
    pub fn is_member(&self, path: &Path) -> bool {
        let p = path.to_string_lossy();
        self.mounted.iter().any(|m| {
            p.strip_prefix(m.to_string_lossy().as_ref())
                .is_some_and(|rest| rest.starts_with('!'))
        })
    }
}

/// A cancel signal stopped the walk while an image was being mounted.
#[derive(Debug, PartialEq, Eq)]
pub struct Interrupted {
    pub signal: i32,
    /// Cleanup verified that nothing of that run is still attached.
    pub released: bool,
}

/// Mounts the disk images among `scan`'s results one at a time and splices
/// each one's members in place of its result. Must be called from the main
/// thread (see [`diskimage::scan_image`]).
pub fn mount_found(
    scan: &mut TargetScan,
    budget: &ScanBudget,
    limits: Limits,
) -> Result<WalkImages, Interrupted> {
    if let Some(why) = diskimage::mount_unavailable() {
        let mut walk = WalkImages::default();
        for i in found(scan) {
            leave(&mut scan.results[i], why.clone(), &mut walk);
        }
        return Ok(walk);
    }
    mount_each(scan, budget, limits, |path, left| {
        let start = Instant::now();
        let outcome = diskimage::scan_image(path, left);
        let walked = match &outcome {
            ImageScan::Scanned(report) => report.walk_time,
            _ => Duration::ZERO,
        };
        (outcome, start.elapsed().saturating_sub(walked))
    })
}

/// Indices of `scan`'s results that are disk images navctl could mount.
fn found(scan: &TargetScan) -> Vec<usize> {
    (0..scan.results.len())
        .filter(|&i| {
            scan.results[i]
                .signals
                .iter()
                .any(is_mountable_image_signal)
        })
        .collect()
}

/// What a walk has used so far.
struct Progress {
    /// Counts each image's own result until its members replace it.
    files: usize,
    bytes: u64,
    spent: Duration,
    tried: usize,
    /// An image did not detach, so no further one may be mounted.
    stuck: bool,
}

impl Progress {
    /// The budget left for the next image, whose own slot goes to its members.
    fn left(&self, budget: &ScanBudget) -> ScanBudget {
        ScanBudget {
            max_files: budget.max_files.saturating_sub(self.files - 1),
            max_total_bytes: budget.max_total_bytes.saturating_sub(self.bytes),
            ..*budget
        }
    }
}

/// [`mount_found`] with `mount` standing in for [`diskimage::scan_image`];
/// it returns the outcome and the mount time it spent.
fn mount_each(
    scan: &mut TargetScan,
    budget: &ScanBudget,
    limits: Limits,
    mut mount: impl FnMut(&Path, &ScanBudget) -> (ImageScan, Duration),
) -> Result<WalkImages, Interrupted> {
    let mut walk = WalkImages::default();
    let mut used = Progress {
        files: scan.results.len() + scan.skipped.len(),
        bytes: scan.bytes_used,
        spent: Duration::ZERO,
        tried: 0,
        stuck: false,
    };
    let mut members: Vec<(usize, Vec<ScanResult>)> = Vec::new();
    for i in found(scan) {
        let path = scan.results[i].path.clone();
        let left = used.left(budget);
        if let Some(why) = stop_reason(scan, &used, limits, &left) {
            leave(&mut scan.results[i], why, &mut walk);
            continue;
        }
        used.tried += 1;
        let (outcome, took) = mount(&path, &left);
        used.spent += took;
        let released = match &outcome {
            ImageScan::Scanned(report) => report.released,
            ImageScan::Unmounted { released, .. } => *released,
            _ => true,
        };
        if !released {
            // At most one of the walk's images may be attached (§6.2).
            used.stuck = true;
            let gap = "did not detach after its scan; no further images were mounted";
            walk.gaps.push((path.clone(), gap.into()));
        }
        let report = match outcome {
            ImageScan::Scanned(report) => report,
            ImageScan::Unmounted { why, .. } => {
                leave(&mut scan.results[i], why, &mut walk);
                continue;
            }
            ImageScan::NotImage => {
                let why = "no longer a disk image";
                leave(&mut scan.results[i], why.into(), &mut walk);
                continue;
            }
            ImageScan::Interrupted { signal, released } => {
                return Err(Interrupted { signal, released })
            }
        };
        let results = merge_image(scan, &mut walk, &mut used, path, report);
        members.push((i, results));
    }
    for (i, results) in members.into_iter().rev() {
        scan.results.splice(i..=i, results);
    }
    scan.unreadable.sort();
    scan.unreadable.dedup();
    scan.skipped.sort();
    Ok(walk)
}

/// Why the next image is not mounted, or `None` to mount it. A budget stop
/// is also recorded on `scan`.
fn stop_reason(
    scan: &mut TargetScan,
    used: &Progress,
    limits: Limits,
    left: &ScanBudget,
) -> Option<String> {
    if used.stuck {
        Some("an earlier image did not detach".into())
    } else if used.tried >= limits.max_images {
        let s = if limits.max_images == 1 { "" } else { "s" };
        Some(format!(
            "limit of {} disk image{s} per scan reached (--max-images)",
            limits.max_images
        ))
    } else if used.spent >= limits.mount_time {
        Some(format!(
            "{} s of mount time per scan used up",
            limits.mount_time.as_secs()
        ))
    } else if left.max_files == 0 {
        exhaust(scan, BudgetLimit::Files);
        Some("scan budget reached (max-files)".into())
    } else if left.max_total_bytes == 0 {
        exhaust(scan, BudgetLimit::TotalBytes);
        Some("scan budget reached (max-total-bytes)".into())
    } else {
        None
    }
}

/// Folds a mounted image's coverage and bytes into `scan` and `walk`, counts
/// its files and bytes in `used`, and returns its results to splice in.
fn merge_image(
    scan: &mut TargetScan,
    walk: &mut WalkImages,
    used: &mut Progress,
    path: PathBuf,
    report: ImageReport,
) -> Vec<ScanResult> {
    let image = report.scan;
    used.files = used.files - 1 + image.results.len() + image.skipped.len();
    used.bytes += image.bytes_used;
    scan.bytes_used = used.bytes;
    if let BudgetOutcome::Exhausted(limits) = image.budget {
        limits.iter().for_each(|l| exhaust(scan, l));
    }
    scan.unreadable.extend(image.unreadable);
    scan.skipped.extend(image.skipped);
    scan.not_walked.subdirs += image.not_walked.subdirs;
    scan.not_walked.links_and_special += image.not_walked.links_and_special;
    scan.not_walked.links_outside += image.not_walked.links_outside;
    walk.gaps
        .extend(report.gaps.into_iter().map(|g| (path.clone(), g)));
    if image.results.is_empty() {
        walk.gaps
            .push((path.clone(), "no files found on the image".into()));
    }
    walk.mounted.push(path);
    image.results
}

/// Adds `limit` to `scan`'s budget outcome.
fn exhaust(scan: &mut TargetScan, limit: BudgetLimit) {
    let mut limits = match scan.budget {
        BudgetOutcome::Exhausted(l) => l,
        BudgetOutcome::Within => BudgetLimits::default(),
    };
    limits.insert(limit);
    scan.budget = BudgetOutcome::Exhausted(limits);
}

/// Records why `result`'s image was not mounted, on the result and in `walk`.
fn leave(result: &mut ScanResult, why: String, walk: &mut WalkImages) {
    result.coverage_gaps.push(CoverageGap::NotMounted {
        reason: why.clone(),
    });
    walk.unmounted.push((result.path.clone(), why));
}

#[cfg(test)]
mod tests;
