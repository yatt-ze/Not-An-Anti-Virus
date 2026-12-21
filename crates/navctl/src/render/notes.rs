//! Notes about what a walk passed over or could not cover.

use super::*;

/// Notes about what the walk passed over or could not cover, one line each.
pub fn target_notes(view: &View, all_links: bool) -> Vec<String> {
    let style = view.style;
    let scan = view.scan;
    let root = view.root();
    let mut notes = Vec::new();
    if let BudgetOutcome::Exhausted(limits) = scan.budget {
        notes.push(format!(
            "Scan budget reached ({}); more of {root} was not scanned.",
            crate::output::limit_labels(limits).join(", ")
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
