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

use crate::diskimage::{self, ImageScan};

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

/// [`mount_found`] with `mount` standing in for [`diskimage::scan_image`];
/// it returns the outcome and the mount time it spent.
fn mount_each(
    scan: &mut TargetScan,
    budget: &ScanBudget,
    limits: Limits,
    mut mount: impl FnMut(&Path, &ScanBudget) -> (ImageScan, Duration),
) -> Result<WalkImages, Interrupted> {
    let mut walk = WalkImages::default();
    // Counts each image's own result until its members replace it.
    let mut files = scan.results.len() + scan.skipped.len();
    let mut bytes = scan.bytes_used;
    let mut spent = Duration::ZERO;
    let mut tried = 0;
    let mut stuck = false;
    let mut members: Vec<(usize, Vec<ScanResult>)> = Vec::new();
    for i in found(scan) {
        let path = scan.results[i].path.clone();
        // The image's own slot goes to its members.
        let left = ScanBudget {
            max_files: budget.max_files.saturating_sub(files - 1),
            max_total_bytes: budget.max_total_bytes.saturating_sub(bytes),
            ..*budget
        };
        let stop = if stuck {
            Some("an earlier image did not detach".into())
        } else if tried >= limits.max_images {
            let s = if limits.max_images == 1 { "" } else { "s" };
            Some(format!(
                "limit of {} disk image{s} per scan reached (--max-images)",
                limits.max_images
            ))
        } else if spent >= limits.mount_time {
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
        };
        if let Some(why) = stop {
            leave(&mut scan.results[i], why, &mut walk);
            continue;
        }
        tried += 1;
        let (outcome, took) = mount(&path, &left);
        spent += took;
        let released = match &outcome {
            ImageScan::Scanned(report) => report.released,
            ImageScan::Unmounted { released, .. } => *released,
            _ => true,
        };
        if !released {
            // At most one of the walk's images may be attached (§6.2).
            stuck = true;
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
        let image = report.scan;
        files = files - 1 + image.results.len() + image.skipped.len();
        bytes += image.bytes_used;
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
        members.push((i, image.results));
    }
    for (i, results) in members.into_iter().rev() {
        scan.results.splice(i..=i, results);
    }
    scan.unreadable.sort();
    scan.unreadable.dedup();
    scan.skipped.sort();
    Ok(walk)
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
mod tests {
    use super::*;
    use crate::diskimage::ImageReport;
    use nav_core::{
        EvidenceConfidence, MatchedSignal, Recommendation, ScanCompleteness, SignalCategory,
        TargetKind, UNINSPECTED_CONTAINER_ID,
    };
    use std::time::SystemTime;

    fn result(path: &str, image: bool) -> ScanResult {
        let signals = if image {
            vec![MatchedSignal {
                id: UNINSPECTED_CONTAINER_ID.into(),
                weight: 0,
                description:
                    "disk image (UDIF) not inspected — mount it read-only and scan the volume"
                        .into(),
                category: SignalCategory::Informational,
            }]
        } else {
            Vec::new()
        };
        ScanResult {
            path: PathBuf::from(path),
            score: 0,
            confidence: EvidenceConfidence::Low,
            completeness: if image {
                ScanCompleteness::Partial
            } else {
                ScanCompleteness::Complete
            },
            coverage_gaps: Vec::new(),
            signals,
            recommendation: Recommendation::NoAction,
            engine_version: "test".into(),
            evaluated_at: SystemTime::UNIX_EPOCH,
        }
    }

    fn walk_of(results: Vec<ScanResult>) -> TargetScan {
        TargetScan {
            root: PathBuf::from("/d"),
            kind: TargetKind::Directory,
            results,
            primary: None,
            skipped: Vec::new(),
            unreadable: Vec::new(),
            not_walked: Default::default(),
            budget: BudgetOutcome::Within,
            bytes_used: 100,
        }
    }

    /// A mounted image of `members` (labelled `image!name`), 10 bytes each.
    fn report(image: &Path, members: &[&str]) -> ImageReport {
        let results: Vec<_> = members
            .iter()
            .map(|m| result(&format!("{}!{m}", image.display()), false))
            .collect();
        let mut scan = walk_of(results);
        scan.root = image.to_path_buf();
        scan.bytes_used = 10 * members.len() as u64;
        ImageReport {
            scan,
            volumes: 1,
            gaps: Vec::new(),
            walk_time: Duration::ZERO,
            released: true,
        }
    }

    fn scanned(image: &Path, members: &[&str]) -> (ImageScan, Duration) {
        (ImageScan::Scanned(report(image, members)), Duration::ZERO)
    }

    const LIMITS: Limits = Limits {
        max_images: DEFAULT_MAX_IMAGES,
        mount_time: MOUNT_TIME_BUDGET,
    };

    fn paths(scan: &TargetScan) -> Vec<String> {
        scan.results
            .iter()
            .map(|r| r.path.display().to_string())
            .collect()
    }

    fn unmounted(walk: &WalkImages) -> Vec<&str> {
        walk.unmounted
            .iter()
            .map(|(p, _)| p.to_str().unwrap())
            .collect()
    }

    /// Members replace their image's result in place; the other files and
    /// the walk order stay.
    #[test]
    fn members_spliced_in() {
        let mut scan = walk_of(vec![
            result("/d/a.dmg", true),
            result("/d/m.txt", false),
            result("/d/z.dmg", true),
        ]);
        let walk = mount_each(&mut scan, &ScanBudget::default(), LIMITS, |p, _| {
            scanned(p, &["x", "y"])
        })
        .unwrap();
        assert_eq!(
            paths(&scan),
            [
                "/d/a.dmg!x",
                "/d/a.dmg!y",
                "/d/m.txt",
                "/d/z.dmg!x",
                "/d/z.dmg!y"
            ]
        );
        assert_eq!(walk.mounted, [PathBuf::from("/d/a.dmg"), "/d/z.dmg".into()]);
        assert!(walk.unmounted.is_empty() && walk.gaps.is_empty());
        assert!(walk.is_member(Path::new("/d/a.dmg!x")));
        assert!(!walk.is_member(Path::new("/d/a.dmg")));
        assert!(!walk.is_member(Path::new("/d/a.dmgx!y")));
    }

    /// The cap counts every image tried, mounted or not; the rest keep their
    /// `Partial` result and gain a `not-mounted` gap.
    #[test]
    fn image_cap_total() {
        let mut scan = walk_of(vec![
            result("/d/a.dmg", true),
            result("/d/b.dmg", true),
            result("/d/c.dmg", true),
        ]);
        let limits = Limits {
            max_images: 2,
            ..LIMITS
        };
        let mut calls = 0;
        let walk = mount_each(&mut scan, &ScanBudget::default(), limits, |p, _| {
            calls += 1;
            if calls == 1 {
                let failed = ImageScan::Unmounted {
                    why: "mount failed".into(),
                    released: true,
                };
                (failed, Duration::ZERO)
            } else {
                scanned(p, &["x"])
            }
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(unmounted(&walk), ["/d/a.dmg", "/d/c.dmg"]);
        assert!(walk.unmounted[1].1.contains("--max-images"), "{walk:?}");
        assert_eq!(paths(&scan), ["/d/a.dmg", "/d/b.dmg!x", "/d/c.dmg"]);
        let c = &scan.results[2];
        assert_eq!(c.completeness, ScanCompleteness::Partial);
        assert!(matches!(
            &c.coverage_gaps[..],
            [CoverageGap::NotMounted { .. }]
        ));
    }

    #[test]
    fn zero_images_mounted() {
        let mut scan = walk_of(vec![result("/d/a.dmg", true)]);
        let limits = Limits {
            max_images: 0,
            ..LIMITS
        };
        let walk = mount_each(&mut scan, &ScanBudget::default(), limits, |_, _| {
            panic!("mounted past the cap")
        })
        .unwrap();
        assert_eq!(unmounted(&walk), ["/d/a.dmg"]);
    }

    /// No image is started once the mount time is spent; one already
    /// started may finish past it.
    #[test]
    fn mount_time_budget() {
        let mut scan = walk_of(vec![
            result("/d/a.dmg", true),
            result("/d/b.dmg", true),
            result("/d/c.dmg", true),
        ]);
        let limits = Limits {
            mount_time: Duration::from_secs(300),
            ..LIMITS
        };
        let walk = mount_each(&mut scan, &ScanBudget::default(), limits, |p, _| {
            let (outcome, _) = scanned(p, &["x"]);
            (outcome, Duration::from_secs(200))
        })
        .unwrap();
        assert_eq!(walk.mounted.len(), 2);
        assert_eq!(unmounted(&walk), ["/d/c.dmg"]);
        assert!(walk.unmounted[0].1.contains("300 s"), "{walk:?}");
    }

    /// Members draw on the walk's file and byte budget, each image's own
    /// result giving its slot to them; a walk with no slot left mounts
    /// nothing and is marked cut short.
    #[test]
    fn shared_scan_budget() {
        let mut scan = walk_of(vec![
            result("/d/a.dmg", true),
            result("/d/b.dmg", true),
            result("/d/c.txt", false),
        ]);
        let budget = ScanBudget {
            max_files: 4,
            max_total_bytes: 1000,
            ..ScanBudget::default()
        };
        let mut seen = Vec::new();
        mount_each(&mut scan, &budget, LIMITS, |p, left| {
            seen.push((left.max_files, left.max_total_bytes));
            let names = ["x", "y"];
            scanned(p, &names[..left.max_files.min(2)])
        })
        .unwrap();
        assert_eq!(seen, [(2, 900), (1, 880)]);
        assert_eq!(
            paths(&scan),
            ["/d/a.dmg!x", "/d/a.dmg!y", "/d/b.dmg!x", "/d/c.txt"]
        );
        assert!(scan.results.len() <= budget.max_files);

        let mut full = walk_of(vec![result("/d/a.dmg", true), result("/d/c.txt", false)]);
        let one = ScanBudget {
            max_files: 1,
            ..budget
        };
        let walk = mount_each(&mut full, &one, LIMITS, |_, _| panic!("mounted")).unwrap();
        assert_eq!(unmounted(&walk), ["/d/a.dmg"]);
        assert!(walk.unmounted[0].1.contains("max-files"), "{walk:?}");
        assert_eq!(
            full.budget,
            BudgetOutcome::Exhausted(BudgetLimit::Files.into())
        );
    }

    /// An image that does not detach stops the walk mounting more, so at
    /// most one is ever attached, and is a gap.
    #[test]
    fn stuck_detach_stops() {
        let mut scan = walk_of(vec![result("/d/a.dmg", true), result("/d/b.dmg", true)]);
        let walk = mount_each(&mut scan, &ScanBudget::default(), LIMITS, |p, _| {
            let mut r = report(p, &["x"]);
            r.released = false;
            (ImageScan::Scanned(r), Duration::ZERO)
        })
        .unwrap();
        assert_eq!(walk.mounted, [PathBuf::from("/d/a.dmg")]);
        assert_eq!(unmounted(&walk), ["/d/b.dmg"]);
        assert!(walk.unmounted[0].1.contains("did not detach"), "{walk:?}");
        assert_eq!(walk.gaps.len(), 1, "{walk:?}");
        assert_eq!(walk.gaps[0].0, PathBuf::from("/d/a.dmg"));
    }

    /// Links and special files on a mounted volume add to the walk's counts.
    #[test]
    fn not_walked_merged() {
        let mut scan = walk_of(vec![result("/d/a.dmg", true)]);
        scan.not_walked.links_outside = 1;
        scan.not_walked.links_and_special = 1;
        mount_each(&mut scan, &ScanBudget::default(), LIMITS, |p, _| {
            let mut r = report(p, &["x"]);
            r.scan.not_walked.links_and_special = 2;
            r.scan.not_walked.links_outside = 1;
            (ImageScan::Scanned(r), Duration::ZERO)
        })
        .unwrap();
        assert_eq!(scan.not_walked.links_and_special, 3);
        assert_eq!(scan.not_walked.links_outside, 2);
    }

    /// An image's budget stop, mount gaps and empty volume carry over to
    /// the walk.
    #[test]
    fn image_gaps_carried() {
        let mut scan = walk_of(vec![result("/d/a.dmg", true), result("/d/b.dmg", true)]);
        let walk = mount_each(&mut scan, &ScanBudget::default(), LIMITS, |p, _| {
            let mut r = report(p, &[]);
            if p.ends_with("a.dmg") {
                r.gaps.push("volume 2 on the image did not mount".into());
                r.scan.budget = BudgetOutcome::Exhausted(BudgetLimit::TotalBytes.into());
                r.scan.results.push(result("/d/a.dmg!x", false));
            }
            (ImageScan::Scanned(r), Duration::ZERO)
        })
        .unwrap();
        let gaps: Vec<_> = walk
            .gaps
            .iter()
            .map(|(p, g)| format!("{}: {g}", p.display()))
            .collect();
        assert_eq!(
            gaps,
            [
                "/d/a.dmg: volume 2 on the image did not mount",
                "/d/b.dmg: no files found on the image"
            ]
        );
        assert_eq!(paths(&scan), ["/d/a.dmg!x"]);
        assert_eq!(
            scan.budget,
            BudgetOutcome::Exhausted(BudgetLimit::TotalBytes.into())
        );
    }

    /// A cancel signal stops the walk at once.
    #[test]
    fn interrupt_stops_walk() {
        let mut scan = walk_of(vec![result("/d/a.dmg", true), result("/d/b.dmg", true)]);
        let mut calls = 0;
        let got = mount_each(&mut scan, &ScanBudget::default(), LIMITS, |_, _| {
            calls += 1;
            let i = ImageScan::Interrupted {
                signal: 2,
                released: true,
            };
            (i, Duration::ZERO)
        });
        assert_eq!(
            got,
            Err(Interrupted {
                signal: 2,
                released: true
            })
        );
        assert_eq!(calls, 1);
    }
}
