//! Human and `--json` rendering for `scan` / `rules test` / `rules list`.
//!
//! `--json` mirrors the human structure — both render the same
//! `nav_core::ScanResult` (§5.5), plus a top-level `schema_version` marking
//! the JSON as a versioned contract (§8), via the shared envelope in
//! `nav_core::engine::presentation`. The human layouts live in [`crate::render`];
//! this module runs the scan, prints, and picks the exit code. A disk image
//! is mounted and rendered like a bundle (§6.2, [`crate::diskimage`]); one a
//! folder or bundle walk finds is mounted in turn ([`crate::walk_images`]).

mod json;
#[cfg(test)]
mod tests;

use std::path::Path;

use std::process::ExitCode;

use nav_core::{
    not_walked_notes, scan_target_with_budget, with_schema_version, BudgetLimit, BudgetLimits,
    BudgetOutcome, CoverageGap, ScanBudget, TargetKind, TargetScan,
};

use crate::diskimage::{self, ImageReport, ImageScan};
use crate::exit;
use crate::render::{self, Style, View};
use crate::walk_images::{self, WalkImages};

use json::{json_error, print_multi_json, print_scan_summary_json};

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

/// Nothing to inspect is "couldn't check", not clean (§8, §10, §11.8):
/// says so on stderr and returns indeterminate.
fn no_files(path: &Path) -> ExitCode {
    nav_core::safe_eprintln!("navctl: no files to scan under {}", path.display());
    exit::code(exit::INDETERMINATE)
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
    let (scan, walk) = match scan_and_mount(
        path,
        recursive,
        budget,
        unmounted.as_deref(),
        no_mount,
        limits,
    ) {
        Ok(r) => r,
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
        return no_files(path);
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

/// Scans `path`, notes why it was not mounted (`unmounted`), and mounts the
/// images the walk found. `Err` is the exit code to return.
fn scan_and_mount(
    path: &Path,
    recursive: bool,
    budget: &ScanBudget,
    unmounted: Option<&str>,
    no_mount: bool,
    limits: walk_images::Limits,
) -> Result<(TargetScan, Option<WalkImages>), ExitCode> {
    let mut scan = match scan_target_with_budget(path, recursive, budget) {
        Ok(s) => s,
        Err(e) => {
            nav_core::safe_eprintln!("navctl: {}: {e}", path.display());
            return Err(exit::code(exit::OPERATIONAL_ERROR));
        }
    };
    note_unmounted(&mut scan, unmounted);
    let walk = mount_walk(&mut scan, budget, no_mount, limits)?;
    Ok((scan, walk))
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
    incomplete_if(
        exit::for_target(scan),
        walk.is_some_and(|w| !w.gaps.is_empty()),
    )
}

/// `code`, except a clean one becomes indeterminate when `incomplete`.
fn incomplete_if(code: u8, incomplete: bool) -> u8 {
    if code == exit::CLEAN && incomplete {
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

    let (scan, walk) = match scan_and_mount(
        path,
        recursive,
        budget,
        unmounted.as_deref(),
        no_mount,
        limits,
    ) {
        Ok(r) => r,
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
        return no_files(path);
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
    let is_image = std::fs::File::open(&scan.root).is_ok_and(|f| {
        matches!(
            nav_core::formats::disk_image::format_of_file(&f),
            Ok(Some(_))
        )
    });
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
    incomplete_if(
        exit::for_target(&report.scan),
        !report.gaps.is_empty() || report.scan.results.is_empty(),
    )
}

pub fn run_rules_list() -> ExitCode {
    for rule in nav_core::default_ruleset() {
        nav_core::safe_println!("{:<28} {:?}", rule.id(), rule.category());
    }
    exit::code(exit::CLEAN)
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
pub(super) fn budget_labels(scan: &TargetScan) -> Vec<&'static str> {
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
