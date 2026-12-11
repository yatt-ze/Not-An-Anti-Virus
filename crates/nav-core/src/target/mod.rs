//! Turning a scan *target* (the path the user named) into the set of files
//! scanned, and folding their [`ScanResult`]s into one answer.
//!
//! `navctl scan` and `navctl rules test` both route through here so they can't
//! diverge on what a target means — `scan` renders it tersely, `rules test` in
//! full, both from the same [`TargetScan`].

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::FileType;

use crate::beneath::ScanRoot;
use crate::bundle::{self, BundleLayout};
use crate::bundle_signals::{self, Finding, Member, MemberFacts};
use crate::context::{ScanContext, MAX_STREAM_BYTES};
use crate::model::{CoverageGap, EvidenceConfidence, Recommendation, ScanCompleteness, ScanResult};
use crate::rules::{default_ruleset, signing_summary};
use crate::scan::{scan_context, scan_file, score_signals};

/// What the named target turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    File,
    Directory,
    /// A macOS `.app` bundle — a directory, but scanned as one logical unit
    /// with a resolved main executable (see [`crate::bundle`]).
    Bundle,
}

/// Ceilings on a whole-target scan, so a directory or bundle with
/// pathologically many, deep, or large files can't become unbounded work
/// (NAV-004/011, §11). These are the target-level counterpart to the per-file
/// read cap (§3) and per-container extraction limits (§6.2), which still apply
/// independently. Hitting a ceiling is treated as incomplete coverage, never
/// as a clean result (§10/§11.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanBudget {
    /// Maximum number of files scored in one target scan.
    pub max_files: usize,
    /// Maximum bytes the scan reads from disk across the target, re-reads
    /// included, plus the bytes container readers decompress
    /// ([`ScanContext::decoded_bytes`]); `codesign`/`spctl` reads are not
    /// counted (§11.12, #106). The in-process reads and decodes never exceed
    /// it: each file may spend only what is left.
    pub max_total_bytes: u64,
    /// Maximum directory-recursion depth below the named target.
    pub max_depth: usize,
    /// Maximum directory entries examined during traversal — files,
    /// directories, and skipped special files alike. Bounds the *breadth* of
    /// the walk, the work `max_files`/`max_total_bytes` miss: a tree of
    /// pathologically many empty directories scores no files and reads no
    /// bytes, so only an entry ceiling bounds it.
    pub max_entries: usize,
}

impl Default for ScanBudget {
    /// Generous enough for a large but legitimate tree, low enough that a
    /// hostile or runaway target is bounded. Tunable later via `navctl config`.
    fn default() -> Self {
        Self {
            max_files: 50_000,
            max_total_bytes: 4 * 1024 * 1024 * 1024, // 4 GiB read or decoded
            max_depth: 64,
            max_entries: 1_000_000,
        }
    }
}

/// Which budget ceiling stopped a target scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetLimit {
    Files,
    TotalBytes,
    Depth,
    Entries,
}

impl BudgetLimit {
    /// Every limit, in declaration order.
    pub const ALL: [BudgetLimit; 4] = [
        BudgetLimit::Files,
        BudgetLimit::TotalBytes,
        BudgetLimit::Depth,
        BudgetLimit::Entries,
    ];

    fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// A set of [`BudgetLimit`]s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudgetLimits(u8);

impl BudgetLimits {
    pub fn insert(&mut self, limit: BudgetLimit) {
        self.0 |= limit.bit();
    }

    pub fn contains(self, limit: BudgetLimit) -> bool {
        self.0 & limit.bit() != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The limits in the set, in [`BudgetLimit`] declaration order.
    pub fn iter(self) -> impl Iterator<Item = BudgetLimit> {
        BudgetLimit::ALL
            .into_iter()
            .filter(move |l| self.contains(*l))
    }
}

impl From<BudgetLimit> for BudgetLimits {
    fn from(limit: BudgetLimit) -> Self {
        Self(limit.bit())
    }
}

impl<const N: usize> From<[BudgetLimit; N]> for BudgetLimits {
    fn from(limits: [BudgetLimit; N]) -> Self {
        let mut set = Self::default();
        for limit in limits {
            set.insert(limit);
        }
        set
    }
}

/// Whether a target scan fit inside its [`ScanBudget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetOutcome {
    /// The whole target was traversed and scored within budget.
    Within,
    /// One or more ceilings were hit (never an empty set), so the target was
    /// only partially scanned — the result must be read as incomplete
    /// coverage even if every scored file was individually `Complete` (§11.8).
    Exhausted(BudgetLimits),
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

/// Counts of directory entries a target walk did not enter or follow (#159).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NotWalked {
    /// Subdirectories not entered because the walk was not recursive.
    pub subdirs: usize,
    /// Symlinks, sockets, FIFOs and devices, which are never followed.
    pub links_and_special: usize,
    /// Of those, symlinks that resolve outside the target.
    pub links_outside: usize,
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

/// Every limit hit while collecting or scanning, as one outcome (§11.12).
fn outcome(mut collect_limits: BudgetLimits, byte_limit: Option<BudgetLimit>) -> BudgetOutcome {
    if let Some(limit) = byte_limit {
        collect_limits.insert(limit);
    }
    if collect_limits.is_empty() {
        BudgetOutcome::Within
    } else {
        BudgetOutcome::Exhausted(collect_limits)
    }
}

/// Scan `files` (paths under `base`, each opened beneath `anchor` without
/// following a symlink, §11.7) in order, each with a hard allowance of what
/// is left of `max_total_bytes` (§11.12): its disk reads and decoded bytes are
/// charged as they happen, and work past the allowance is refused. After the
/// first file, a file is started only if its length, clipped to
/// `MAX_STREAM_BYTES`, fits in what is left. Returns the results scored,
/// `Some(TotalBytes)` if a file was refused or one's allowance cut its scan
/// short, and the bytes spent.
fn scan_within_bytes(
    anchor: &Arc<ScanRoot>,
    base: &Path,
    files: &[PathBuf],
    budget: &ScanBudget,
    volumes: &[PathBuf],
) -> (Vec<ScanResult>, Option<BudgetLimit>, u64) {
    let (results, hit, used, _) = scan_members(anchor, base, files, budget, volumes);
    (results, hit, used)
}

/// [`scan_within_bytes`], also returning each result's [`MemberFacts`] (same
/// order) for the bundle signals.
fn scan_members(
    anchor: &Arc<ScanRoot>,
    base: &Path,
    files: &[PathBuf],
    budget: &ScanBudget,
    volumes: &[PathBuf],
) -> (Vec<ScanResult>, Option<BudgetLimit>, u64, Vec<MemberFacts>) {
    let rules = default_ruleset();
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
        results.push(scan_context(&ctx, &rules));
        facts.push(member_facts(&ctx));
        used += left - ctx.allowance_left();
        if ctx.allowance_hit() {
            hit = Some(BudgetLimit::TotalBytes);
        }
    }
    (results, hit, used, facts)
}

/// What a scanned member tells the bundle signals, read from state the
/// rules already computed; nothing is spawned or parsed here.
fn member_facts(ctx: &ScanContext) -> MemberFacts {
    let Some(macho) = ctx.macho_cache.get().filter(|m| m.is_macho) else {
        return MemberFacts::default();
    };
    let mut dylibs: Vec<String> = Vec::new();
    for load in macho.images.iter().flat_map(|i| &i.dylibs) {
        if !dylibs.contains(load) {
            dylibs.push(load.clone());
        }
    }
    let mut rpaths: Vec<String> = Vec::new();
    for rpath in macho.images.iter().flat_map(|i| &i.rpaths) {
        if !rpaths.contains(rpath) {
            rpaths.push(rpath.clone());
        }
    }
    MemberFacts {
        is_macho: true,
        signing: signing_summary(ctx),
        dylibs,
        rpaths,
        dylibs_dropped: macho.images.iter().any(|i| !i.dylibs_complete),
        rpaths_dropped: macho.images.iter().any(|i| !i.rpaths_complete),
    }
}

/// Append the §5.8 bundle-level findings to the members they attach to and
/// rescore those members. A finding that could not be checked becomes a
/// coverage gap, so the member is no longer `Complete`.
fn apply_bundle_signals(
    results: &mut [ScanResult],
    facts: Vec<MemberFacts>,
    root: &Path,
    main: Option<&Path>,
) {
    let members: Vec<Member> = results
        .iter()
        .zip(facts)
        .map(|(r, facts)| Member {
            rel: r.path.strip_prefix(root).unwrap_or(&r.path).to_path_buf(),
            facts,
        })
        .collect();
    let main_idx = main.and_then(|m| results.iter().position(|r| r.path == m));
    for (i, finding) in bundle_signals::findings(&members, main_idx) {
        let result = &mut results[i];
        match finding {
            Finding::Signal(signal) => {
                if result.signals.iter().any(|s| s.id == signal.id) {
                    continue;
                }
                result.signals.push(signal);
                (result.score, result.recommendation) = score_signals(&result.signals);
            }
            Finding::NotApplicable(rule) => add_rule_gap(result, rule),
        }
    }
}

/// Record `rule` as not applicable on `result` (once) and lower it from `Complete`.
fn add_rule_gap(result: &mut ScanResult, rule: &str) {
    let gap = CoverageGap::RuleNotApplicable { rule: rule.into() };
    if !result.coverage_gaps.contains(&gap) {
        result.coverage_gaps.push(gap);
    }
    if result.completeness == ScanCompleteness::Complete {
        result.completeness = ScanCompleteness::Partial;
        result.confidence = EvidenceConfidence::Medium;
    }
}

/// An unread Info.plist leaves the main executable a guess, so the signer
/// rule couldn't judge it (§11.8). The gap goes on the Info.plist's result,
/// else the guessed main's, else the first member's (a symlinked plist is
/// never scanned).
fn flag_guessed_main(results: &mut [ScanResult], root: &Path, main: Option<&Path>) {
    let plist = root.join("Contents/Info.plist");
    let hit = results
        .iter()
        .position(|r| r.path == plist)
        .or_else(|| main.and_then(|m| results.iter().position(|r| r.path == m)))
        .or((!results.is_empty()).then_some(0));
    if let Some(i) = hit {
        add_rule_gap(&mut results[i], bundle_signals::MISMATCH_ID);
    }
}

/// What [`collect_files`] found.
struct Walk {
    /// Regular files, sorted.
    files: Vec<PathBuf>,
    /// The budget ceilings the walk hit; empty if none.
    limits: BudgetLimits,
    /// Directories that could not be listed, sorted.
    unreadable: Vec<PathBuf>,
    not_walked: NotWalked,
}

/// Sorted regular files under `root` (the path `anchor` was opened from),
/// each directory listed beneath `anchor` with no symlink followed (§11.7).
/// Returned paths are `root` joined with the path beneath it, plus every
/// budget limit hit. Errors only if `root` itself can't be listed; a deeper
/// directory or entry that fails is recorded as unreadable (§11.8).
fn collect_files(
    anchor: &ScanRoot,
    root: &Path,
    recursive: bool,
    budget: &ScanBudget,
) -> io::Result<Walk> {
    walk_files(anchor, root, recursive, budget, |_| {})
}

/// [`collect_files`], calling `after_list` with each directory's path beneath
/// the root once it has been listed (a test seam for swaps mid-walk).
fn walk_files(
    anchor: &ScanRoot,
    root: &Path,
    recursive: bool,
    budget: &ScanBudget,
    mut after_list: impl FnMut(&Path),
) -> io::Result<Walk> {
    let mut out = Vec::new();
    let mut limits_hit = BudgetLimits::default();
    let mut unreadable: BTreeSet<PathBuf> = BTreeSet::new();
    let mut not_walked = NotWalked::default();
    // Every directory entry examined, across the whole walk — bounds breadth
    // (and, since each queued directory was itself one such entry, the stack)
    // so an all-empty-directory tree can't run unbounded past `max_files`.
    let mut entries_seen = 0usize;
    // Relative paths, not descriptors: the stack can hold `max_entries`
    // directories, so each is reopened beneath the anchor when popped.
    // Depth is measured relative to `root`, which sits at depth 0.
    let mut stack = vec![(PathBuf::new(), 0usize)];

    'walk: while let Some((rel, depth)) = stack.pop() {
        // Not `root.join("")`, which would add a trailing separator.
        let dir = if depth == 0 {
            root.to_path_buf()
        } else {
            root.join(&rel)
        };
        let listing = match anchor.list_dir(&rel) {
            Ok(list) => list,
            Err(e) => {
                if depth == 0 {
                    return Err(e);
                }
                unreadable.insert(dir);
                continue;
            }
        };

        for entry in listing {
            entries_seen += 1;
            if entries_seen > budget.max_entries {
                limits_hit.insert(BudgetLimit::Entries);
                break 'walk;
            }
            let (name, file_type) = match entry {
                Ok(e) => e,
                Err(_) => {
                    unreadable.insert(dir.clone());
                    continue;
                }
            };
            let child = rel.join(&name);

            match file_type {
                FileType::Directory => {
                    if recursive {
                        if depth < budget.max_depth {
                            stack.push((child, depth + 1));
                        } else {
                            limits_hit.insert(BudgetLimit::Depth);
                        }
                    } else {
                        not_walked.subdirs += 1;
                    }
                }
                FileType::RegularFile => {
                    if out.len() >= budget.max_files {
                        limits_hit.insert(BudgetLimit::Files);
                        break 'walk;
                    }
                    out.push(root.join(child));
                }
                other => {
                    not_walked.links_and_special += 1;
                    if other == FileType::Symlink
                        && points_outside(&root.join(child), anchor.path())
                    {
                        not_walked.links_outside += 1;
                    }
                }
            }
        }
        after_list(&rel);
    }

    out.sort();
    Ok(Walk {
        files: out,
        limits: limits_hit,
        unreadable: unreadable.into_iter().collect(),
        not_walked,
    })
}

/// Whether symlink `link` points outside `real_root` (a canonical path).
/// A link that won't resolve (dangling, looping, unreadable on the way) is
/// judged by its own text, read lexically from its real parent directory.
fn points_outside(link: &Path, real_root: &Path) -> bool {
    if let Ok(target) = link.canonicalize() {
        return !target.starts_with(real_root);
    }
    let (Ok(text), Some(Ok(parent))) = (
        std::fs::read_link(link),
        link.parent().map(Path::canonicalize),
    ) else {
        return true; // can't tell where it goes: don't call it inside
    };
    let mut resolved = PathBuf::new();
    for part in parent.join(text).components() {
        match part {
            std::path::Component::ParentDir => {
                resolved.pop();
            }
            std::path::Component::CurDir => {}
            other => resolved.push(other),
        }
    }
    !resolved.starts_with(real_root)
}

#[cfg(test)]
mod tests;
