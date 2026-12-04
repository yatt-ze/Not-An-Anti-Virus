//! Human and `--json` rendering for `scan` / `rules test` / `rules list`.
//!
//! `--json` mirrors the human structure — both render the same
//! `nav_core::ScanResult` (§5.5), plus a top-level `schema_version` marking
//! the JSON as a versioned contract (§8), via the shared envelope in
//! `nav_core::presentation`. The human layouts live in [`crate::render`];
//! this module runs the scan, prints, and picks the exit code. A disk image
//! is mounted and rendered like a bundle (§6.2, [`crate::diskimage`]); one a
//! folder or bundle walk finds is mounted in turn ([`crate::walk_images`]).

use std::path::{Path, PathBuf};

use nav_core::model::lossy_path;
use std::process::ExitCode;

use nav_core::{
    not_walked_notes, scan_target_with_budget, with_schema_version, BudgetLimit, BudgetLimits,
    BudgetOutcome, CoverageGap, ScanBudget, TargetKind, TargetScan, SCAN_JSON_SCHEMA_VERSION,
};

use crate::diskimage::{self, ImageReport, ImageScan};
use crate::exit;
use crate::render::{self, Style, View};
use crate::walk_images::{self, WalkImages};

/// What to do with the named target after trying to mount it.
enum Prepared {
    /// Scan it the usual way; `Some(reason)` when it is a disk image that
    /// was not mounted.
    Plain(Option<String>),
    Image(ImageReport),
    Done(ExitCode),
}

fn prepare(path: &Path, budget: &ScanBudget, no_mount: bool) -> Prepared {
    if no_mount {
        return Prepared::Plain(Some("--no-mount".into()));
    }
    match diskimage::scan_image(path, budget) {
        ImageScan::NotImage => Prepared::Plain(None),
        ImageScan::Unmounted { why, .. } => Prepared::Plain(Some(why)),
        ImageScan::Scanned(report) => Prepared::Image(report),
        ImageScan::Interrupted { signal, released } => {
            Prepared::Done(interrupted(path, signal, released))
        }
    }
}

/// Reports a scan cut short by `signal` while mounting under `path`, and
/// returns 128 plus the signal. `released`: cleanup verified the detach.
fn interrupted(path: &Path, signal: i32, released: bool) -> ExitCode {
    let mounts = if released {
        "scratch mounts detached"
    } else {
        "warning: scratch mounts may still be attached"
    };
    nav_core::safe_eprintln!("navctl: {}: scan interrupted; {mounts}", path.display());
    exit::code(128u8.saturating_add(signal as u8))
}

/// Prints the human `scan` layout for `scan`.
fn print_scan(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
    verbose: bool,
) {
    let view = View {
        scan,
        image,
        walk,
        style: Style::detect(),
    };
    let text = if scan.kind == TargetKind::Directory && image.is_none() {
        render::scan_folder(&view, verbose)
    } else {
        render::scan_unit(&view, verbose)
    };
    nav_core::raw_println!("{text}");
}

/// Prints the notes of a target that had nothing to scan, on stdout.
fn print_notes_only(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
    all_links: bool,
) {
    let view = View {
        scan,
        image,
        walk,
        style: Style::detect(),
    };
    for note in render::target_notes(&view, all_links) {
        nav_core::raw_println!("{note}");
    }
}

/// Stderr warnings for a `--json` run, where stdout carries only JSON.
fn json_warnings(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
    all_links: bool,
) {
    if let Some(report) = image {
        for gap in &report.gaps {
            nav_core::safe_eprintln!("navctl: partial coverage — {}: {gap}", scan.root.display());
        }
    }
    if let Some(walk) = walk {
        for note in render::walk_notes(walk, |p| p.display().to_string()) {
            nav_core::safe_eprintln!("navctl: {note}");
        }
    }
    if let Some(note) = budget_warning(scan, &scan.root) {
        nav_core::safe_eprintln!("{note}");
    }
    if let Some(note) = unreadable_note(scan) {
        nav_core::safe_eprintln!("{note}");
    }
    let on_images = walk.is_some_and(|w| !w.mounted.is_empty());
    print_not_walked(scan, all_links, on_images);
}

pub fn run_scan(
    path: &Path,
    recursive: bool,
    json: bool,
    verbose: bool,
    budget: &ScanBudget,
    no_mount: bool,
    limits: walk_images::Limits,
) -> ExitCode {
    let unmounted = match prepare(path, budget, no_mount) {
        Prepared::Plain(reason) => reason,
        Prepared::Image(report) => return render_image_scan(&report, json, verbose),
        Prepared::Done(code) => return code,
    };
    let mut scan = match scan_target_with_budget(path, recursive, budget) {
        Ok(s) => s,
        Err(e) => {
            nav_core::safe_eprintln!("navctl: {}: {e}", path.display());
            return exit::code(exit::OPERATIONAL_ERROR);
        }
    };
    note_unmounted(&mut scan, unmounted.as_deref());
    let walk = match mount_walk(&mut scan, budget, no_mount, limits) {
        Ok(walk) => walk,
        Err(code) => return code,
    };
    let walk = walk.as_ref();
    let all_links = verbose || scan.kind != TargetKind::Bundle;

    if scan.results.is_empty() {
        if json {
            json_warnings(&scan, None, walk, all_links);
            if let Err(e) = print_scan_summary_json(&scan, None, walk) {
                return json_error(&e);
            }
        } else {
            print_notes_only(&scan, None, walk, all_links);
        }
        nav_core::safe_eprintln!("navctl: no files to scan under {}", path.display());
        // Nothing to inspect is "couldn't check", as in `rules test` (§8, §11.8).
        return exit::code(exit::INDETERMINATE);
    }

    if json {
        for result in &scan.results {
            match with_schema_version(result) {
                Ok(v) => nav_core::raw_println!("{v}"),
                Err(e) => return json_error(&e),
            }
        }
        if scan.kind != TargetKind::File {
            if let Err(e) = print_scan_summary_json(&scan, None, walk) {
                return json_error(&e);
            }
        }
        // A target cut short is not a clean target: the warning goes to
        // stderr and the exit code below carries it (§8, §11.8/§11.12).
        json_warnings(&scan, None, walk, all_links);
    } else {
        print_scan(&scan, None, walk, verbose);
    }
    exit::code(walk_exit_code(&scan, walk))
}

/// Mounts the disk images a folder or bundle walk found, unless `no_mount`
/// (§6.2, #347). `Err` is the exit code of a scan interrupted while mounting.
fn mount_walk(
    scan: &mut TargetScan,
    budget: &ScanBudget,
    no_mount: bool,
    limits: walk_images::Limits,
) -> Result<Option<WalkImages>, ExitCode> {
    if no_mount || scan.kind == TargetKind::File {
        return Ok(None);
    }
    walk_images::mount_found(scan, budget, limits)
        .map(Some)
        .map_err(|i| interrupted(&scan.root, i.signal, i.released))
}

/// [`exit::for_target`], raised from clean to indeterminate by a walk's
/// mount gap.
fn walk_exit_code(scan: &TargetScan, walk: Option<&WalkImages>) -> u8 {
    let code = exit::for_target(scan);
    if code == exit::CLEAN && walk.is_some_and(|w| !w.gaps.is_empty()) {
        exit::INDETERMINATE
    } else {
        code
    }
}

pub fn run_rules_test(
    path: &Path,
    recursive: bool,
    json: bool,
    budget: &ScanBudget,
    no_mount: bool,
    limits: walk_images::Limits,
) -> ExitCode {
    if !path.exists() {
        nav_core::safe_eprintln!("navctl: {} does not exist", path.display());
        return exit::code(exit::OPERATIONAL_ERROR);
    }
    let unmounted = match prepare(path, budget, no_mount) {
        Prepared::Plain(reason) => reason,
        Prepared::Image(report) => return render_image_rules_test(&report, json),
        Prepared::Done(code) => return code,
    };

    let mut scan = match scan_target_with_budget(path, recursive, budget) {
        Ok(s) => s,
        Err(e) => {
            nav_core::safe_eprintln!("navctl: {}: {e}", path.display());
            return exit::code(exit::OPERATIONAL_ERROR);
        }
    };
    note_unmounted(&mut scan, unmounted.as_deref());
    let walk = match mount_walk(&mut scan, budget, no_mount, limits) {
        Ok(walk) => walk,
        Err(code) => return code,
    };
    let walk = walk.as_ref();

    // Single-file target: one full breakdown.
    if scan.kind == TargetKind::File {
        let result = &scan.results[0];
        if json {
            match with_schema_version(result).and_then(|v| serde_json::to_string_pretty(&v)) {
                Ok(s) => nav_core::raw_println!("{s}"),
                Err(e) => return json_error(&e),
            }
        } else {
            print_rules_test(&scan, None, None);
        }
        return exit::code(exit::for_result(result));
    }

    if scan.results.is_empty() {
        // Nothing readable — "couldn't check", not "clean" (§10, §11.8).
        // Unreadable directories and a budget stop are structured data
        // (§11.12), so `--json` gets the multi-target envelope (empty
        // `results`, `coverage_complete: false`).
        let has_notes = budget_warning(&scan, path).is_some()
            || unreadable_note(&scan).is_some()
            || walk.is_some_and(|w| !w.gaps.is_empty() || !w.unmounted.is_empty());
        if json {
            json_warnings(&scan, None, walk, true);
            if has_notes {
                return match print_multi_json(&scan, None, walk) {
                    Ok(()) => exit::code(exit::INDETERMINATE),
                    Err(e) => json_error(&e),
                };
            }
        } else {
            print_notes_only(&scan, None, walk, true);
        }
        nav_core::safe_eprintln!("navctl: no files to scan under {}", path.display());
        return exit::code(exit::INDETERMINATE);
    }

    if json {
        if let Err(e) = print_multi_json(&scan, None, walk) {
            return json_error(&e);
        }
        json_warnings(&scan, None, walk, true);
    } else {
        print_rules_test(&scan, None, walk);
    }

    exit::code(walk_exit_code(&scan, walk))
}

/// Prints the human `rules test` layout.
fn print_rules_test(scan: &TargetScan, image: Option<&ImageReport>, walk: Option<&WalkImages>) {
    let view = View {
        scan,
        image,
        walk,
        style: Style::detect(),
    };
    nav_core::raw_println!("{}", render::rules_test(&view));
}

/// Records `reason` as a coverage gap when the target itself is a regular
/// file holding a disk image, so `--json` says why it was not mounted
/// (§6.2, §8). A directory or bundle that merely contains an image gets none.
fn note_unmounted(scan: &mut TargetScan, reason: Option<&str>) {
    let (Some(reason), TargetKind::File, [result]) =
        (reason, scan.kind, scan.results.as_mut_slice())
    else {
        return;
    };
    let is_image = std::fs::File::open(&scan.root)
        .is_ok_and(|f| matches!(nav_core::disk_image_format_of_file(&f), Ok(Some(_))));
    if is_image {
        result.coverage_gaps.push(CoverageGap::NotMounted {
            reason: reason.to_string(),
        });
    }
}

/// `navctl scan` for a mounted image: the unit layout; with `--json`, one
/// object per member then the summary.
fn render_image_scan(report: &ImageReport, json: bool, verbose: bool) -> ExitCode {
    let scan = &report.scan;
    if scan.results.is_empty() {
        nav_core::safe_eprintln!("navctl: no files found in {}", scan.root.display());
    } else if json {
        for result in &scan.results {
            match with_schema_version(result) {
                Ok(v) => nav_core::raw_println!("{v}"),
                Err(e) => return json_error(&e),
            }
        }
    } else {
        print_scan(scan, Some(report), None, verbose);
    }
    if json {
        if let Err(e) = print_scan_summary_json(scan, Some(report), None) {
            return json_error(&e);
        }
        json_warnings(scan, Some(report), None, verbose);
    } else if scan.results.is_empty() {
        print_notes_only(scan, Some(report), None, verbose);
    }
    exit::code(image_exit_code(report))
}

/// `navctl rules test` for a mounted image: the breakdown, or the
/// multi-target JSON envelope.
fn render_image_rules_test(report: &ImageReport, json: bool) -> ExitCode {
    let scan = &report.scan;
    if json {
        if let Err(e) = print_multi_json(scan, Some(report), None) {
            return json_error(&e);
        }
        json_warnings(scan, Some(report), None, true);
    } else if scan.results.is_empty() {
        nav_core::safe_eprintln!("navctl: no files found in {}", scan.root.display());
        print_notes_only(scan, Some(report), None, true);
    } else {
        print_rules_test(scan, Some(report), None);
    }
    exit::code(image_exit_code(report))
}

/// [`not_walked_notes`] on stderr, one `navctl:` line each.
fn print_not_walked(scan: &TargetScan, all_links: bool, on_images: bool) {
    for note in not_walked_notes(scan, all_links, on_images) {
        nav_core::safe_eprintln!("navctl: {note}");
    }
}

/// [`exit::for_target`], raised from clean to indeterminate by a mount gap
/// or an image with no files.
fn image_exit_code(report: &ImageReport) -> u8 {
    let code = exit::for_target(&report.scan);
    let incomplete = !report.gaps.is_empty() || report.scan.results.is_empty();
    if code == exit::CLEAN && incomplete {
        exit::INDETERMINATE
    } else {
        code
    }
}

pub fn run_rules_list() -> ExitCode {
    for rule in nav_core::default_ruleset() {
        nav_core::safe_println!("{:<28} {:?}", rule.id(), rule.category());
    }
    exit::code(exit::CLEAN)
}

/// Report a JSON serialization failure as an operational error (§8).
fn json_error(e: &serde_json::Error) -> ExitCode {
    nav_core::safe_eprintln!("navctl: cannot serialize JSON output: {e}");
    exit::code(exit::OPERATIONAL_ERROR)
}

fn print_multi_json(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
) -> Result<(), serde_json::Error> {
    nav_core::raw_println!(
        "{}",
        serde_json::to_string_pretty(&multi_json(scan, image, walk)?)?
    );
    Ok(())
}

/// Print the final `scan --json` line: [`scan_summary_json`] on one line.
fn print_scan_summary_json(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
) -> Result<(), serde_json::Error> {
    nav_core::raw_println!("{}", scan_summary_json(scan, image, walk)?);
    Ok(())
}

/// The `scan --json` target summary: [`target_json`] plus `files`, the
/// number of per-file lines before it. Only this line has a top-level `kind` key.
fn scan_summary_json(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut v = target_json(scan, image, walk)?;
    if let serde_json::Value::Object(map) = &mut v {
        map.insert("files".into(), scan.results.len().into());
    }
    Ok(v)
}

/// The multi-target `rules test --json` envelope: [`target_json`] plus
/// `results`.
fn multi_json(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut v = target_json(scan, image, walk)?;
    if let serde_json::Value::Object(map) = &mut v {
        map.insert("results".into(), serde_json::to_value(&scan.results)?);
    }
    Ok(v)
}

/// Target-level coverage fields, without per-file results. An image adds
/// `volumes` and `mount_gaps`, which also clear `coverage_complete`; a walk
/// that mounts adds `images_mounted`, `images_not_mounted` and `mount_gaps`,
/// and either of the last two non-empty clears it too.
fn target_json(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
) -> Result<serde_json::Value, serde_json::Error> {
    let kind = match (image, scan.kind) {
        (Some(_), _) => "disk-image",
        (None, TargetKind::Bundle) => "bundle",
        _ => "directory",
    };
    let gaps_ok = image.is_none_or(|r| r.gaps.is_empty())
        && walk.is_none_or(|w| w.gaps.is_empty() && w.unmounted.is_empty());
    let paths = |ps: &[PathBuf]| ps.iter().map(lossy_path::to_value).collect::<Vec<_>>();
    let mut v = serde_json::json!({
        "schema_version": SCAN_JSON_SCHEMA_VERSION,
        "target": lossy_path::to_value(&scan.root),
        "kind": kind,
        "primary": scan.primary.as_ref().map(lossy_path::to_value),
        "skipped_resources": paths(&scan.skipped),
        "coverage_complete": scan.coverage_complete() && gaps_ok,
        "budget_limits": budget_labels(scan),
        "unreadable": paths(&scan.unreadable),
        "subdirs_not_entered": scan.not_walked.subdirs,
        "links_and_special_not_followed": scan.not_walked.links_and_special,
        "links_outside_target": scan.not_walked.links_outside,
        "recommendation": serde_json::to_value(scan.recommendation())?,
    });
    if let (Some(report), serde_json::Value::Object(map)) = (image, &mut v) {
        map.insert("volumes".into(), report.volumes.into());
        map.insert("mount_gaps".into(), report.gaps.clone().into());
    }
    if let (Some(walk), serde_json::Value::Object(map)) = (walk, &mut v) {
        map.insert("images_mounted".into(), paths(&walk.mounted).into());
        let unmounted: Vec<_> = walk
            .unmounted
            .iter()
            .map(|(p, why)| serde_json::json!({"path": lossy_path::to_value(p), "reason": why}))
            .collect();
        map.insert("images_not_mounted".into(), unmounted.into());
        let gaps: Vec<_> = walk
            .gaps
            .iter()
            .map(|(p, gap)| format!("{}: {gap}", p.display()))
            .collect();
        map.insert("mount_gaps".into(), gaps.into());
    }
    Ok(v)
}

/// The stderr partial-coverage warning for a budget stop, or `None` if the
/// scan fit its budget (§11.12).
fn budget_warning(scan: &TargetScan, path: &Path) -> Option<String> {
    match scan.budget {
        BudgetOutcome::Exhausted(limits) => Some(format!(
            "navctl: partial coverage — scan budget reached ({}); more of {} was not scanned",
            limit_labels(limits).join(", "),
            path.display()
        )),
        BudgetOutcome::Within => None,
    }
}

/// A stderr warning naming directories that couldn't be read during
/// traversal, or `None` when there were none. Traversal continues past each
/// one (§11.8); their presence is what makes the target's coverage partial
/// (§11.12).
fn unreadable_note(scan: &TargetScan) -> Option<String> {
    if scan.unreadable.is_empty() {
        return None;
    }
    let paths = scan
        .unreadable
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "navctl: partial coverage — {} director(ies) could not be read under {}: {}",
        scan.unreadable.len(),
        scan.root.display(),
        paths
    ))
}

/// Labels of every budget limit `scan` hit, in declaration order; empty
/// when within budget.
fn budget_labels(scan: &TargetScan) -> Vec<&'static str> {
    match scan.budget {
        BudgetOutcome::Within => Vec::new(),
        BudgetOutcome::Exhausted(limits) => limit_labels(limits),
    }
}

pub(crate) fn limit_labels(limits: BudgetLimits) -> Vec<&'static str> {
    limits.iter().map(budget_limit_label).collect()
}

fn budget_limit_label(limit: BudgetLimit) -> &'static str {
    match limit {
        BudgetLimit::Files => "max-files",
        BudgetLimit::TotalBytes => "max-total-bytes",
        BudgetLimit::Depth => "max-depth",
        BudgetLimit::Entries => "max-entries",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nav_core::{EvidenceConfidence, Recommendation, ScanCompleteness, ScanResult};
    use std::path::PathBuf;
    use std::time::SystemTime;

    fn sample_result() -> ScanResult {
        ScanResult {
            path: PathBuf::from("/tmp/sample"),
            score: 0,
            confidence: EvidenceConfidence::Low,
            completeness: ScanCompleteness::Complete,
            coverage_gaps: Vec::new(),
            signals: Vec::new(),
            recommendation: Recommendation::NoAction,
            engine_version: "test".to_string(),
            evaluated_at: SystemTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn with_schema_version_adds_field_alongside_existing_ones() {
        let value = with_schema_version(&sample_result()).unwrap();
        assert_eq!(value["schema_version"], SCAN_JSON_SCHEMA_VERSION);
        // Original fields still present — schema_version is additive.
        assert_eq!(value["score"], 0);
    }

    #[test]
    fn multi_json_carries_schema_version() {
        let scan = TargetScan {
            root: PathBuf::from("/tmp"),
            kind: TargetKind::Directory,
            primary: None,
            skipped: Vec::new(),
            unreadable: Vec::new(),
            not_walked: Default::default(),
            results: vec![sample_result()],
            budget: nav_core::BudgetOutcome::Within,
            bytes_used: 0,
        };
        let value = multi_json(&scan, None, None).unwrap();
        assert_eq!(value["schema_version"], SCAN_JSON_SCHEMA_VERSION);
    }

    /// The scan summary has `files` and `kind` but no `results`.
    #[test]
    fn scan_summary_counts_files() {
        let mut scan = empty_scan(Vec::new());
        scan.results = vec![sample_result(), sample_result()];
        let value = scan_summary_json(&scan, None, None).unwrap();
        assert_eq!(value["files"], 2);
        assert_eq!(value["kind"], "directory");
        assert_eq!(value["schema_version"], SCAN_JSON_SCHEMA_VERSION);
        assert!(value.get("results").is_none());
    }

    /// A budget-exhausted target is never a clean exit, even when every file it
    /// managed to scan was individually complete and clean — "couldn't finish"
    /// is not "clean" at the target level (§8, §11.8/§11.12).
    #[test]
    fn partial_coverage_makes_the_target_exit_indeterminate() {
        let mk = |budget| TargetScan {
            root: PathBuf::from("/tmp"),
            kind: TargetKind::Directory,
            primary: None,
            skipped: Vec::new(),
            unreadable: Vec::new(),
            not_walked: Default::default(),
            results: vec![sample_result()], // complete + NoAction
            budget,
            bytes_used: 0,
        };
        assert_eq!(
            exit::for_target(&mk(BudgetOutcome::Within)),
            exit::CLEAN,
            "a fully covered clean target exits clean"
        );
        assert_eq!(
            exit::for_target(&mk(BudgetOutcome::Exhausted(BudgetLimit::Files.into()))),
            exit::INDETERMINATE,
            "a target cut short by the budget is indeterminate, not clean"
        );
    }

    fn empty_scan(unreadable: Vec<PathBuf>) -> TargetScan {
        TargetScan {
            root: PathBuf::from("/tmp"),
            kind: TargetKind::Directory,
            primary: None,
            skipped: Vec::new(),
            unreadable,
            not_walked: Default::default(),
            results: Vec::new(),
            budget: nav_core::BudgetOutcome::Within,
            bytes_used: 0,
        }
    }

    /// `multi_json` must stay safe on an empty-results scan — it backs the
    /// `rules test --json` branch for a target whose only content is
    /// unreadable subdirectories, which never reaches `print_rules_test_multi`
    /// (whose `worst().expect(..)` would panic on empty `results`).
    #[test]
    fn multi_json_on_empty_results_reports_incomplete_coverage() {
        let scan = empty_scan(vec![PathBuf::from("/tmp/locked")]);
        let value = multi_json(&scan, None, None).unwrap();
        assert_eq!(value["results"], serde_json::json!([]));
        assert_eq!(value["coverage_complete"], false);
        assert_eq!(value["unreadable"], serde_json::json!(["/tmp/locked"]));
    }

    /// Non-UTF-8 paths in every path-bearing field give valid JSON.
    #[cfg(unix)]
    #[test]
    fn multi_json_serializes_non_utf8_paths_lossily() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bad = |s: &[u8]| PathBuf::from(OsStr::from_bytes(s));
        let mut result = sample_result();
        result.path = bad(b"/tmp/r\xff");
        let scan = TargetScan {
            root: bad(b"/tmp/root\xff"),
            kind: TargetKind::Bundle,
            primary: Some(bad(b"/tmp/root\xff/p\xfe")),
            skipped: vec![bad(b"/tmp/s\xfe")],
            unreadable: vec![bad(b"/tmp/u\xff\xfe")],
            not_walked: Default::default(),
            results: vec![result],
            budget: nav_core::BudgetOutcome::Within,
            bytes_used: 0,
        };
        let text =
            serde_json::to_string_pretty(&multi_json(&scan, None, None).expect("serializes"))
                .unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["target"], "/tmp/root\u{FFFD}");
        assert_eq!(v["primary"], "/tmp/root\u{FFFD}/p\u{FFFD}");
        assert_eq!(
            v["skipped_resources"],
            serde_json::json!(["/tmp/s\u{FFFD}"])
        );
        assert_eq!(
            v["unreadable"],
            serde_json::json!(["/tmp/u\u{FFFD}\u{FFFD}"])
        );
        assert_eq!(v["results"][0]["path"], "/tmp/r\u{FFFD}");
    }
    #[test]
    fn budget_lists_limits() {
        let mut scan = empty_scan(Vec::new());
        scan.budget =
            BudgetOutcome::Exhausted([BudgetLimit::TotalBytes, BudgetLimit::Files].into());
        let warning = budget_warning(&scan, &scan.root).unwrap();
        assert!(
            warning.contains("(max-files, max-total-bytes)"),
            "{warning}"
        );
    }
}
