//! Scan orchestration: runs the ruleset against a file and folds the results
//! into a `ScanResult`. This is the function `navctl scan` / `navctl rules
//! test` call directly and in-process — no daemon, no socket (§2).

use std::io;
use std::path::{Path, PathBuf};

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{scan_context, Rule};
use crate::engine::target::{scan_target_in, ScanBudget, TargetScan};
use crate::model::ScanResult;
use crate::rules::default_ruleset;

pub fn scan_file(path: &Path) -> ScanResult {
    scan_file_with_rules(path, &default_ruleset())
}

pub fn scan_file_with_rules(path: &Path, rules: &[Box<dyn Rule>]) -> ScanResult {
    scan_context(&ScanContext::load(path), rules)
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
    scan_target_in(&default_ruleset(), path, recursive, budget, &[])
}

/// Scans `mounts`, a directory holding mounted disk-image volumes, in full.
/// `volumes` are those volumes' mount points: a file directly inside one is
/// marked as at an image root (§6.2).
pub fn scan_volumes(
    mounts: &Path,
    volumes: &[PathBuf],
    budget: &ScanBudget,
) -> io::Result<TargetScan> {
    scan_target_in(&default_ruleset(), mounts, true, budget, volumes)
}
