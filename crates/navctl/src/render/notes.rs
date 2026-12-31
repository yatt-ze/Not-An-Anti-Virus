//! Notes about what a walk passed over or could not cover.

use super::*;
use nav_core::{BudgetLimit, BudgetLimits};

/// Notes about what the walk passed over or could not cover, one line each.
pub fn target_notes(view: &View, all_links: bool) -> Vec<String> {
    let style = view.style;
    let scan = view.scan;
    let root = view.root();
    let mut notes = Vec::new();
    if let BudgetOutcome::Exhausted(limits) = scan.budget {
        notes.push(format!(
            "Scan budget reached ({}); more of {root} was not scanned.",
            limit_labels(limits).join(", ")
        ));
    }
    if !scan.unreadable.is_empty() {
        let paths: Vec<String> = scan.unreadable.iter().map(|p| view.label(p)).collect();
        notes.push(format!(
            "{} couldn't be read: {}",
            plural(paths.len(), "folder", "folders"),
            paths.join(", ")
        ));
    }
    if let Some(image) = view.image {
        for gap in &image.gaps {
            notes.push(format!("Partial coverage: {}", style.prose(gap)));
        }
    }
    let mut on_images = false;
    if let Some(walk) = view.walk {
        notes.extend(mounted_note(walk, |p| view.label(p)));
        // Unmounted images are already listed, with why, in the per-file block.
        notes.extend(mount_gap_notes(walk, |p| view.label(p)));
        on_images = !walk.mounted.is_empty();
    }
    notes.extend(nav_core::not_walked_notes(scan, all_links, on_images));
    notes
        .into_iter()
        .map(|n| style.dim(&style.text(&n)))
        .collect()
}

/// For `--json` stderr: the mounted images, mount gaps, then one line per
/// reason images were not mounted, naming them with `label`.
pub fn walk_notes(walk: &WalkImages, label: impl Fn(&Path) -> String) -> Vec<String> {
    let mut notes: Vec<String> = mounted_note(walk, &label).into_iter().collect();
    notes.extend(mount_gap_notes(walk, &label));
    let mut reasons: Vec<(&str, Vec<String>)> = Vec::new();
    for (path, why) in &walk.unmounted {
        match reasons.iter_mut().find(|(r, _)| r == why) {
            Some((_, names)) => names.push(label(path)),
            None => reasons.push((why, vec![label(path)])),
        }
    }
    for (why, names) in reasons {
        notes.push(format!(
            "{} not mounted, {why}: {}",
            plural(names.len(), "disk image", "disk images"),
            names.join(", ")
        ));
    }
    notes
}

/// One line per mount gap of a walk's images.
fn mount_gap_notes(walk: &WalkImages, label: impl Fn(&Path) -> String) -> Vec<String> {
    walk.gaps
        .iter()
        .map(|(path, gap)| format!("Partial coverage: {}: {gap}", label(path)))
        .collect()
}

/// The images a walk mounted and scanned, or nothing if it mounted none.
fn mounted_note(walk: &WalkImages, label: impl Fn(&Path) -> String) -> Option<String> {
    (!walk.mounted.is_empty()).then(|| {
        let names: Vec<String> = walk.mounted.iter().map(|p| label(p)).collect();
        format!(
            "{} mounted and scanned: {}",
            plural(names.len(), "disk image", "disk images"),
            names.join(", ")
        )
    })
}

/// The stderr partial-coverage warning for a budget stop, or `None` if the
/// scan fit its budget (§11.12).
pub fn budget_warning(scan: &TargetScan, path: &Path) -> Option<String> {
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
pub fn unreadable_note(scan: &TargetScan) -> Option<String> {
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
pub fn budget_labels(scan: &TargetScan) -> Vec<&'static str> {
    match scan.budget {
        BudgetOutcome::Within => Vec::new(),
        BudgetOutcome::Exhausted(limits) => limit_labels(limits),
    }
}

fn limit_labels(limits: BudgetLimits) -> Vec<&'static str> {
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
