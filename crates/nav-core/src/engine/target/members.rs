//! Scanning a target's files in order against the byte budget.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{BudgetLimit, ScanBudget};
use crate::engine::context::beneath::ScanRoot;
use crate::engine::context::{ScanContext, MAX_STREAM_BYTES};
use crate::engine::evaluate::scan_context;
use crate::engine::evaluate::Rule;
use crate::model::ScanResult;
use crate::rules::bundle::MemberFacts;
use crate::rules::member_facts;

/// Scan `files` (paths under `base`, each opened beneath `anchor` without
/// following a symlink, §11.7) in order, each with a hard allowance of what
/// is left of `max_total_bytes` (§11.12): its disk reads and decoded bytes are
/// charged as they happen, and work past the allowance is refused. After the
/// first file, a file is started only if its length, clipped to
/// `MAX_STREAM_BYTES`, fits in what is left. Returns the results scored,
/// `Some(TotalBytes)` if a file was refused or one's allowance cut its scan
/// short, and the bytes spent.
pub(super) fn scan_within_bytes(
    rules: &[Box<dyn Rule>],
    anchor: &Arc<ScanRoot>,
    base: &Path,
    files: &[PathBuf],
    budget: &ScanBudget,
    volumes: &[PathBuf],
) -> (Vec<ScanResult>, Option<BudgetLimit>, u64) {
    let (results, hit, used, _) = scan_members(rules, anchor, base, files, budget, volumes);
    (results, hit, used)
}

/// [`scan_within_bytes`], also returning each result's [`MemberFacts`] (same
/// order) for the bundle signals.
pub(super) fn scan_members(
    rules: &[Box<dyn Rule>],
    anchor: &Arc<ScanRoot>,
    base: &Path,
    files: &[PathBuf],
    budget: &ScanBudget,
    volumes: &[PathBuf],
) -> (Vec<ScanResult>, Option<BudgetLimit>, u64, Vec<MemberFacts>) {
    let mut results = Vec::new();
    let mut facts = Vec::new();
    let mut used: u64 = 0;
    let mut hit = None;
    for f in files {
        let left = budget.max_total_bytes.saturating_sub(used);
        // Always allow the first file through, so one large file still scans.
        let first = results.is_empty();
        let admit = |len: u64| first || len.min(MAX_STREAM_BYTES) <= left;
        // Not under `base` can't happen; the absolute path then fails to open.
        let rel = f.strip_prefix(base).unwrap_or(f);
        let Some(mut ctx) = ScanContext::load_beneath(anchor, rel, f.clone(), left, admit) else {
            return (results, Some(BudgetLimit::TotalBytes), used, facts);
        };
        ctx.image_root = f
            .parent()
            .is_some_and(|dir| volumes.iter().any(|v| v == dir));
        results.push(scan_context(&ctx, rules));
        facts.push(member_facts(&ctx));
        used += left - ctx.allowance_left();
        if ctx.allowance_hit() {
            hit = Some(BudgetLimit::TotalBytes);
        }
    }
    (results, hit, used, facts)
}
