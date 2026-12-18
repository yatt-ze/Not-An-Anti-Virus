//! Target coverage comparison: did a directory, bundle or disk image that
//! was fully traversed in base stop being fully traversed in new (§11.1)?

use std::collections::BTreeMap;

use crate::corpus::parse::TargetCoverage;

/// A target whose coverage was complete in base and is not in new.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageChange {
    pub target: String,
    /// What can make coverage incomplete, from the new side.
    pub causes: Vec<String>,
    /// Counts that may coexist with complete coverage; shown for context.
    pub context: Vec<String>,
}

/// Outcome of comparing the target summaries of two scans.
#[derive(Debug, Default)]
pub struct CoverageReport {
    pub compared: usize,
    pub lost: Vec<CoverageChange>,
    pub regained: usize,
    /// Targets with no known coverage in base, or partial in base and
    /// unknown in new.
    pub not_compared: usize,
}

/// Merges the summaries of one target (duplicate chunks): complete only if
/// every known one is; reasons are unioned or summed. Unknown if none known.
fn merge(group: &[&TargetCoverage]) -> TargetCoverage {
    let mut out = TargetCoverage {
        target: group[0].target.clone(),
        ..Default::default()
    };
    for t in group {
        out.complete = match (out.complete, t.complete) {
            (Some(a), Some(b)) => Some(a && b),
            (a, b) => a.or(b),
        };
        for l in &t.budget_limits {
            if !out.budget_limits.contains(l) {
                out.budget_limits.push(l.clone());
            }
        }
        out.unreadable = out.unreadable.saturating_add(t.unreadable);
        out.skipped_resources = out.skipped_resources.saturating_add(t.skipped_resources);
        out.subdirs_not_entered = out
            .subdirs_not_entered
            .saturating_add(t.subdirs_not_entered);
        out.links_and_special_not_followed = out
            .links_and_special_not_followed
            .saturating_add(t.links_and_special_not_followed);
        out.links_outside_target = out
            .links_outside_target
            .saturating_add(t.links_outside_target);
        out.mount_gaps = out.mount_gaps.saturating_add(t.mount_gaps);
        out.images_not_mounted = out.images_not_mounted.saturating_add(t.images_not_mounted);
    }
    out.budget_limits.sort();
    out
}

fn by_target(summaries: &[TargetCoverage]) -> BTreeMap<&str, TargetCoverage> {
    let mut groups: BTreeMap<&str, Vec<&TargetCoverage>> = BTreeMap::new();
    for t in summaries {
        groups.entry(t.target.as_str()).or_default().push(t);
    }
    groups.into_iter().map(|(k, g)| (k, merge(&g))).collect()
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn change(new: &TargetCoverage) -> CoverageChange {
    let mut causes = new.budget_limits.clone();
    let counted = [
        (new.unreadable, "unreadable", "unreadable"),
        (new.mount_gaps, "mount gap", "mount gaps"),
        (
            new.images_not_mounted,
            "image not mounted",
            "images not mounted",
        ),
    ];
    causes.extend(
        counted
            .iter()
            .filter(|c| c.0 > 0)
            .map(|c| plural(c.0, c.1, c.2)),
    );
    let counted = [
        (
            new.skipped_resources,
            "skipped resource",
            "skipped resources",
        ),
        (
            new.subdirs_not_entered,
            "subdir not entered",
            "subdirs not entered",
        ),
        (
            new.links_and_special_not_followed,
            "link or special file not followed",
            "links or special files not followed",
        ),
        (
            new.links_outside_target,
            "link outside target",
            "links outside target",
        ),
    ];
    let context = counted
        .iter()
        .filter(|c| c.0 > 0)
        .map(|c| plural(c.0, c.1, c.2))
        .collect();
    CoverageChange {
        target: new.target.clone(),
        causes,
        context,
    }
}

/// Compares targets whose base coverage is known; see [`CoverageReport`]. A
/// target complete in base with no known coverage in new counts as lost
/// (`"no coverage in new"`). Only the `complete` flag decides, never the
/// counts.
pub fn compare(base: &[TargetCoverage], new: &[TargetCoverage]) -> CoverageReport {
    let (b, n) = (by_target(base), by_target(new));
    let mut report = CoverageReport::default();
    let mut keys: Vec<&str> = b.keys().chain(n.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    for k in keys {
        let known = |m: &BTreeMap<&str, TargetCoverage>| m.get(k).and_then(|t| t.complete);
        match (known(&b), known(&n)) {
            (Some(true), None) => {
                report.compared += 1;
                report.lost.push(CoverageChange {
                    target: k.to_string(),
                    causes: vec!["no coverage in new".into()],
                    context: vec![],
                });
            }
            (Some(was), Some(is)) => {
                report.compared += 1;
                if was && !is {
                    report.lost.push(change(&n[k]));
                } else if !was && is {
                    report.regained += 1;
                }
            }
            _ => report.not_compared += 1,
        }
    }
    report
}
