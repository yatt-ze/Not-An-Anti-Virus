//! Comparing two scans of the same corpus, keyed by path.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use nav_core::model::{Recommendation, ScanCompleteness, ScanResult};

const DEFAULT_LIST_CAP: usize = 200;

/// The compared projection of a [`ScanResult`]; ignores timestamps,
/// engine version and descriptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub score: i32,
    pub recommendation: Recommendation,
    pub completeness: ScanCompleteness,
    /// Sorted `(signal id, weight)` multiset.
    pub signals: Vec<(String, i32)>,
}

impl Verdict {
    fn of(r: &ScanResult) -> Self {
        let mut signals: Vec<_> = r.signals.iter().map(|s| (s.id.clone(), s.weight)).collect();
        signals.sort();
        Self {
            score: r.score,
            recommendation: r.recommendation,
            completeness: r.completeness,
            signals,
        }
    }

    fn render(&self) -> String {
        let sigs: Vec<_> = self
            .signals
            .iter()
            .map(|(i, w)| format!("{i}:{w}"))
            .collect();
        format!(
            "{:>3} {} {} [{}]",
            self.score,
            rec_label(self.recommendation),
            comp_label(self.completeness),
            sigs.join(" ")
        )
    }
}

/// One path whose verdict differs (or is new and above no-action).
#[derive(Debug)]
pub struct Change {
    pub path: PathBuf,
    /// `None` for a path present only in NEW.
    pub base: Option<Verdict>,
    pub new: Verdict,
    pub rec_worse: bool,
    pub comp_worse: bool,
}

#[derive(Debug, Default)]
pub struct DiffReport {
    pub base_files: usize,
    pub new_files: usize,
    /// Paths NEW never reported (a crash, a skipped chunk); fails the gate.
    pub only_base: Vec<PathBuf>,
    pub only_new: usize,
    pub duplicates_base: usize,
    pub duplicates_new: usize,
    /// Per recommendation, `(base, new)` counts, indexed by [`rec_rank`].
    pub rec_counts: [(usize, usize); 3],
    /// Per completeness, `(base, new)` counts, indexed by [`comp_rank`].
    pub comp_counts: [(usize, usize); 3],
    /// `(rule id, base files, new files)` for rules whose count changed.
    pub rule_rows: Vec<(String, usize, usize)>,
    /// Worst first.
    pub changes: Vec<Change>,
}

/// Exit status for a failed gate or nothing scanned; 1 is left for tool
/// errors (`anyhow`).
pub const REGRESSION_EXIT: u8 = 2;

/// Success if `passed`, else [`REGRESSION_EXIT`].
pub fn gate_exit(passed: bool) -> ExitCode {
    if passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(REGRESSION_EXIT)
    }
}

impl DiffReport {
    /// Paths whose recommendation or completeness got worse, including
    /// new-only paths above no-action.
    pub fn regressions(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| c.rec_worse || c.comp_worse)
            .count()
    }

    /// Whether the gate passes: something was scanned, nothing regressed,
    /// nothing went missing.
    pub fn passed(&self) -> bool {
        self.base_files > 0 && self.regressions() == 0 && self.only_base.is_empty()
    }

    /// [`REGRESSION_EXIT`] unless [`passed`](Self::passed).
    pub fn exit_code(&self) -> ExitCode {
        gate_exit(self.passed())
    }
}

pub(crate) fn rec_rank(r: Recommendation) -> usize {
    match r {
        Recommendation::NoAction => 0,
        Recommendation::Notify => 1,
        Recommendation::NotifyAndSuggestQuarantine => 2,
    }
}

pub(crate) fn comp_rank(c: ScanCompleteness) -> usize {
    match c {
        ScanCompleteness::Complete => 0,
        ScanCompleteness::Partial => 1,
        ScanCompleteness::Indeterminate => 2,
    }
}

pub(crate) const REC_LABELS: [&str; 3] = ["no-action", "notify", "notify-and-suggest-quarantine"];
pub(crate) const COMP_LABELS: [&str; 3] = ["complete", "partial", "indeterminate"];

pub(crate) fn rec_label(r: Recommendation) -> &'static str {
    REC_LABELS[rec_rank(r)]
}

pub(crate) fn comp_label(c: ScanCompleteness) -> &'static str {
    COMP_LABELS[comp_rank(c)]
}

/// The recommendation whose [`rec_label`] is `s`.
pub(crate) fn parse_rec(s: &str) -> Option<Recommendation> {
    [
        Recommendation::NoAction,
        Recommendation::Notify,
        Recommendation::NotifyAndSuggestQuarantine,
    ]
    .into_iter()
    .find(|r| rec_label(*r) == s)
}

/// The completeness whose [`comp_label`] is `s`.
pub(crate) fn parse_comp(s: &str) -> Option<ScanCompleteness> {
    [
        ScanCompleteness::Complete,
        ScanCompleteness::Partial,
        ScanCompleteness::Indeterminate,
    ]
    .into_iter()
    .find(|c| comp_label(*c) == s)
}

/// Keys results by path, keeping the last of any duplicates; returns the map
/// and the number of duplicate lines dropped.
fn index(results: &[ScanResult]) -> (BTreeMap<&PathBuf, Verdict>, usize) {
    let mut map = BTreeMap::new();
    let mut dups = 0;
    for r in results {
        if map.insert(&r.path, Verdict::of(r)).is_some() {
            dups += 1;
        }
    }
    (map, dups)
}

fn rule_counts(map: &BTreeMap<&PathBuf, Verdict>) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for v in map.values() {
        let ids: BTreeSet<&str> = v.signals.iter().map(|(i, _)| i.as_str()).collect();
        for id in ids {
            *counts.entry(id.to_string()).or_insert(0) += 1;
        }
    }
    counts
}

/// Compares `base` against `new` by path. Pure; see the module docs for what
/// is compared.
pub fn diff(base: &[ScanResult], new: &[ScanResult]) -> DiffReport {
    let (b, duplicates_base) = index(base);
    let (n, duplicates_new) = index(new);
    let mut report = DiffReport {
        base_files: b.len(),
        new_files: n.len(),
        duplicates_base,
        duplicates_new,
        ..Default::default()
    };

    for v in b.values() {
        report.rec_counts[rec_rank(v.recommendation)].0 += 1;
        report.comp_counts[comp_rank(v.completeness)].0 += 1;
    }
    for v in n.values() {
        report.rec_counts[rec_rank(v.recommendation)].1 += 1;
        report.comp_counts[comp_rank(v.completeness)].1 += 1;
    }

    let (rb, rn) = (rule_counts(&b), rule_counts(&n));
    let ids: BTreeSet<&String> = rb.keys().chain(rn.keys()).collect();
    for id in ids {
        let (x, y) = (
            rb.get(id).copied().unwrap_or(0),
            rn.get(id).copied().unwrap_or(0),
        );
        if x != y {
            report.rule_rows.push((id.clone(), x, y));
        }
    }

    for (path, nv) in &n {
        match b.get(path) {
            Some(bv) if bv == nv => {}
            Some(bv) => report.changes.push(Change {
                path: (*path).clone(),
                base: Some(bv.clone()),
                new: nv.clone(),
                rec_worse: rec_rank(nv.recommendation) > rec_rank(bv.recommendation),
                comp_worse: nv.completeness > bv.completeness,
            }),
            None => {
                report.only_new += 1;
                if nv.recommendation != Recommendation::NoAction {
                    report.changes.push(Change {
                        path: (*path).clone(),
                        base: None,
                        new: nv.clone(),
                        rec_worse: true,
                        comp_worse: false,
                    });
                }
            }
        }
    }
    report.only_base = b
        .keys()
        .filter(|p| !n.contains_key(*p))
        .map(|p| (*p).clone())
        .collect();

    report.changes.sort_by(|x, y| {
        (y.rec_worse, y.comp_worse, y.new.score)
            .cmp(&(x.rec_worse, x.comp_worse, x.new.score))
            .then_with(|| x.path.cmp(&y.path))
    });
    report
}

/// Human-readable report; the changed-file list is capped at 200 lines
/// unless `all`.
pub fn render(r: &DiffReport, all: bool) -> String {
    let mut s = String::new();
    if r.base_files == 0 {
        let _ = writeln!(s, "FAIL: the base scan has no files; nothing was compared");
    }
    let _ = writeln!(
        s,
        "files: base {} new {} (only in base {}, only in new {})",
        r.base_files,
        r.new_files,
        r.only_base.len(),
        r.only_new
    );
    for (name, d) in [("base", r.duplicates_base), ("new", r.duplicates_new)] {
        if d > 0 {
            let _ = writeln!(s, "warning: {d} duplicate path(s) in {name}; kept the last");
        }
    }
    let _ = writeln!(s, "\nrecommendation (base -> new):");
    for (i, (b, n)) in r.rec_counts.iter().enumerate() {
        let _ = writeln!(s, "  {:<32} {b} -> {n}", REC_LABELS[i]);
    }
    let _ = writeln!(s, "\ncompleteness (base -> new):");
    for (i, (b, n)) in r.comp_counts.iter().enumerate() {
        let _ = writeln!(s, "  {:<32} {b} -> {n}", COMP_LABELS[i]);
    }
    if !r.rule_rows.is_empty() {
        let _ = writeln!(s, "\nfiles per rule, changed only (base -> new):");
        for (id, b, n) in &r.rule_rows {
            let _ = writeln!(s, "  {id:<40} {b} -> {n}");
        }
    }
    let _ = writeln!(
        s,
        "\nchanged files: {} ({} regression(s): recommendation or completeness worse)",
        r.changes.len(),
        r.regressions()
    );
    let cap = if all { usize::MAX } else { DEFAULT_LIST_CAP };
    if !r.only_base.is_empty() {
        let _ = writeln!(
            s,
            "\nmissing from new: {} (new build crashed or skipped them?)",
            r.only_base.len()
        );
        for p in r.only_base.iter().take(cap) {
            let _ = writeln!(s, "  {}", p.display());
        }
        if r.only_base.len() > cap {
            let _ = writeln!(s, "  ... {} more (use --all)", r.only_base.len() - cap);
        }
    }
    for c in r.changes.iter().take(cap) {
        let base = c
            .base
            .as_ref()
            .map_or_else(|| "(absent)".to_string(), Verdict::render);
        let _ = writeln!(s, "  {base} -> {}  {}", c.new.render(), c.path.display());
    }
    if r.changes.len() > cap {
        let _ = writeln!(s, "  ... {} more (use --all)", r.changes.len() - cap);
    }
    s
}

#[cfg(test)]
mod tests;
