//! Turning a scan *target* (the path the user named) into the set of files
//! scanned, and folding their [`ScanResult`]s into one answer.
//!
//! `navctl scan` and `navctl rules test` both route through here so they can't
//! diverge on what a target means — `scan` renders it tersely, `rules test` in
//! full, both from the same [`TargetScan`].

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::engine::beneath::ScanRoot;
use crate::engine::bundle::{self, BundleLayout};
use crate::engine::scan::scan_file;
use crate::model::{Recommendation, ScanCompleteness, ScanResult};

mod budget;
mod members;
mod signals;
mod walk;

use budget::outcome;
pub use budget::{BudgetLimit, BudgetLimits, BudgetOutcome, ScanBudget};
use members::{scan_members, scan_within_bytes};
use signals::{apply_bundle_signals, flag_guessed_main};
use walk::collect_files;
pub use walk::NotWalked;

/// What the named target turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    File,
    Directory,
    /// A macOS `.app` bundle — a directory, but scanned as one logical unit
    /// with a resolved main executable (see [`crate::engine::bundle`]).
    Bundle,
}

/// The outcome of scanning a target path: every file that was scanned, plus
/// enough structure to render either output style and derive one verdict.
#[derive(Debug)]
pub struct TargetScan {
    /// The path the caller named.
    pub root: PathBuf,
    pub kind: TargetKind,
    /// Per-file results, in deterministic (sorted-by-path) order.
    pub results: Vec<ScanResult>,
    /// For a `Bundle` target: the resolved main executable, if any.
    pub primary: Option<PathBuf>,
    /// Bundle members traversed but not scored (see
    /// [`bundle::is_signature_manifest`]).
    pub skipped: Vec<PathBuf>,
    /// Directories whose listing failed in whole or in part (permission
    /// denied, race), sorted and deduped (§11.1). Traversal continues past
    /// each one rather than aborting (§11.8); non-empty means the target's
    /// coverage is partial (§11.12). Always empty for a single-file target.
    pub unreadable: Vec<PathBuf>,
    /// Entries the walk passed over by design. Reported as a note only: they
    /// do not affect [`Self::coverage_complete`] (§8, §11.8).
    pub not_walked: NotWalked,
    /// Whether the scan fit inside its budget, or was cut short (and how).
    pub budget: BudgetOutcome,
    /// Bytes charged against [`ScanBudget::max_total_bytes`]; 0 for a
    /// single-file target, which the budget does not cover.
    pub bytes_used: u64,
}

impl TargetScan {
    /// The single most severe result — the one the target's overall verdict
    /// is taken from. `None` only when nothing was scanned.
    pub fn worst(&self) -> Option<&ScanResult> {
        self.results.iter().max_by(|a, b| {
            severity_rank(a)
                .cmp(&severity_rank(b))
                .then(a.score.cmp(&b.score))
        })
    }

    /// The result for the bundle's resolved main executable, if any.
    pub fn primary_result(&self) -> Option<&ScanResult> {
        let primary = self.primary.as_ref()?;
        self.results.iter().find(|r| &r.path == primary)
    }

    /// Overall recommendation for the target: the worst file's. Returns
    /// `NoAction` when nothing was scanned — callers that must distinguish
    /// "clean" from "nothing to scan" should check `results` first.
    pub fn recommendation(&self) -> Recommendation {
        self.worst()
            .map(|r| r.recommendation)
            .unwrap_or(Recommendation::NoAction)
    }

    /// Whether the whole target was covered. `false` when a [`ScanBudget`]
    /// ceiling cut the traversal short, or a subdirectory couldn't be read,
    /// so the target result is partial even if every scored file was
    /// individually `Complete` — "couldn't finish" is not "clean"
    /// (§11.8/§11.12).
    pub fn coverage_complete(&self) -> bool {
        self.budget == BudgetOutcome::Within && self.unreadable.is_empty()
    }
}

/// Severity ordering for picking the worst result. An incomplete scan that
/// found nothing ranks above a complete clean one ("couldn't check" != "clean",
/// §10/§11.8) but below any real finding.
fn severity_rank(r: &ScanResult) -> u8 {
    match (r.completeness, r.recommendation) {
        (ScanCompleteness::Complete, Recommendation::NoAction) => 0,
        (_, Recommendation::NoAction) => 1,
        (_, Recommendation::Notify) => 2,
        (_, Recommendation::NotifyAndSuggestQuarantine) => 3,
    }
}

/// Scan a target path.
///
/// - A file scans as itself.
/// - An `.app` bundle (§5.8) is scanned as one unit: every member is
///   traversed regardless of `recursive`, signature manifests are skipped
///   from scoring, and the main executable is resolved for context.
/// - Any other directory scans every file under it (recursively when
///   `recursive`), in sorted order.
pub fn scan_target(path: &Path, recursive: bool) -> io::Result<TargetScan> {
    scan_target_with_budget(path, recursive, &ScanBudget::default())
}

/// Like [`scan_target`], but with an explicit [`ScanBudget`]. A ceiling hit
/// during traversal or scanning stops the scan and records
/// [`BudgetOutcome::Exhausted`] rather than silently dropping coverage.
pub fn scan_target_with_budget(
    path: &Path,
    recursive: bool,
    budget: &ScanBudget,
) -> io::Result<TargetScan> {
    scan_target_in(path, recursive, budget, &[])
}

/// Scans `mounts`, a directory holding mounted disk-image volumes, in full.
/// `volumes` are those volumes' mount points: a file directly inside one is
/// marked as at an image root (§6.2).
pub fn scan_volumes(
    mounts: &Path,
    volumes: &[PathBuf],
    budget: &ScanBudget,
) -> io::Result<TargetScan> {
    scan_target_in(mounts, true, budget, volumes)
}

fn scan_target_in(
    path: &Path,
    recursive: bool,
    budget: &ScanBudget,
    volumes: &[PathBuf],
) -> io::Result<TargetScan> {
    // Follow a symlink named as the target itself (the user's intent); ones
    // met mid-traversal are not followed (see `collect_files`).
    let meta = std::fs::metadata(path)?;

    // A directly named single file has nothing to traverse, so the budget
    // (which bounds *traversal* — file count, depth, aggregate size) doesn't
    // apply; there's no target-level ceiling to check against a single file.
    // Coverage is complete by construction (§11.12).
    if meta.is_file() {
        return Ok(TargetScan {
            root: path.to_path_buf(),
            kind: TargetKind::File,
            results: vec![scan_file(path)],
            primary: None,
            skipped: Vec::new(),
            unreadable: Vec::new(),
            not_walked: NotWalked::default(),
            budget: BudgetOutcome::Within,
            bytes_used: 0,
        });
    }

    if let Some(layout) = BundleLayout::detect(path) {
        let anchor = Arc::new(ScanRoot::open(path)?);
        // A bundle is always traversed in full; `recursive` doesn't apply.
        let walk = collect_files(&anchor, path, true, budget)?;
        let (to_scan, skipped): (Vec<PathBuf>, Vec<PathBuf>) =
            walk.files.into_iter().partition(|p| {
                let rel = p.strip_prefix(path).unwrap_or(p);
                !bundle::is_signature_manifest(&anchor, rel)
            });
        let (mut results, byte_limit, bytes_used, facts) =
            scan_members(&anchor, path, &to_scan, budget, &[]);
        apply_bundle_signals(&mut results, facts, path, layout.main_executable.as_deref());
        if layout.info_plist_unread {
            flag_guessed_main(&mut results, path, layout.main_executable.as_deref());
        }
        return Ok(TargetScan {
            root: path.to_path_buf(),
            kind: TargetKind::Bundle,
            results,
            primary: layout.main_executable,
            skipped,
            unreadable: walk.unreadable,
            not_walked: walk.not_walked,
            budget: outcome(walk.limits, byte_limit),
            bytes_used,
        });
    }

    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file or directory",
        ));
    }

    let anchor = Arc::new(ScanRoot::open(path)?);
    let walk = collect_files(&anchor, path, recursive, budget)?;
    let (results, byte_limit, bytes_used) =
        scan_within_bytes(&anchor, path, &walk.files, budget, volumes);
    Ok(TargetScan {
        root: path.to_path_buf(),
        kind: TargetKind::Directory,
        results,
        primary: None,
        skipped: Vec::new(),
        unreadable: walk.unreadable,
        not_walked: walk.not_walked,
        budget: outcome(walk.limits, byte_limit),
        bytes_used,
    })
}

#[cfg(test)]
mod tests;
