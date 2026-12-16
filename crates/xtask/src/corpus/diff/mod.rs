//! Comparing two scans of the same corpus, keyed by path.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nav_core::model::{Recommendation, ScanCompleteness, ScanResult};

use super::parse::Scan;

mod coverage;
pub use coverage::CoverageChange;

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
            self.recommendation.label(),
            self.completeness.label(),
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
    /// Rows beyond the first for a path, identical or not.
    pub duplicates_base: usize,
    pub duplicates_new: usize,
    /// Paths with rows whose verdicts differ; fail the gate.
    pub conflicts_base: Vec<PathBuf>,
    pub conflicts_new: Vec<PathBuf>,
    /// Per recommendation, `(base, new)` counts, indexed by [`rec_rank`].
    pub rec_counts: [(usize, usize); 3],
    /// Per completeness, `(base, new)` counts, indexed by [`comp_rank`].
    pub comp_counts: [(usize, usize); 3],
    /// `(rule id, base files, new files)` for rules whose count changed.
    pub rule_rows: Vec<(String, usize, usize)>,
    /// Worst first.
    pub changes: Vec<Change>,
    /// Targets complete in base and incomplete, unknown or absent in new;
    /// fails the gate.
    pub coverage_lost: Vec<CoverageChange>,
    /// Targets with known coverage on both sides, plus targets complete in
    /// base with none known in new.
    pub targets_compared: usize,
    /// Targets incomplete in base and complete in new.
    pub coverage_regained: usize,
    /// Targets with no known coverage in base, or partial in base and
    /// unknown in new.
    pub targets_not_compared: usize,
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
    /// nothing went missing, no target lost coverage, no path has
    /// conflicting rows.
    pub fn passed(&self) -> bool {
        self.base_files > 0
            && self.regressions() == 0
            && self.conflicts_base.is_empty()
            && self.conflicts_new.is_empty()
            && self.only_base.is_empty()
            && self.coverage_lost.is_empty()
    }

    /// [`REGRESSION_EXIT`] unless [`passed`](Self::passed).
    pub fn exit_code(&self) -> ExitCode {
        gate_exit(self.passed())
    }
}

/// Severity rank of `r`: its index in [`Recommendation::ALL`].
pub(crate) fn rec_rank(r: Recommendation) -> usize {
    rank_in(&Recommendation::ALL, r)
}

/// Severity rank of `c`: its index in [`ScanCompleteness::ALL`].
pub(crate) fn comp_rank(c: ScanCompleteness) -> usize {
    rank_in(&ScanCompleteness::ALL, c)
}

fn rank_in<T: PartialEq>(all: &[T], v: T) -> usize {
    all.iter()
        .position(|x| *x == v)
        .expect("ALL lists every value")
}

/// The recommendation whose [`Recommendation::label`] is `s`.
pub(crate) fn parse_rec(s: &str) -> Option<Recommendation> {
    Recommendation::ALL.into_iter().find(|r| r.label() == s)
}

/// The completeness whose [`ScanCompleteness::label`] is `s`.
pub(crate) fn parse_comp(s: &str) -> Option<ScanCompleteness> {
    ScanCompleteness::ALL.into_iter().find(|c| c.label() == s)
}

/// A verdict's total severity order: the worst sorts last.
fn severity(v: &Verdict) -> (usize, usize, i32, &[(String, i32)]) {
    (
        rec_rank(v.recommendation),
        comp_rank(v.completeness),
        v.score,
        &v.signals,
    )
}

/// Rows for one path: the smallest spelling seen, the row count and the
/// distinct verdicts.
struct Group<'a> {
    path: &'a PathBuf,
    rows: usize,
    verdicts: Vec<Verdict>,
}

/// Keys results by path, independent of row order. Returns the map (a path
/// with differing rows keeps its worst verdict), the number of rows beyond
/// the first per path, and the paths whose rows differ.
fn index(results: &[ScanResult]) -> (BTreeMap<&PathBuf, Verdict>, usize, Vec<PathBuf>) {
    let mut groups: BTreeMap<&Path, Group> = BTreeMap::new();
    for r in results {
        let v = Verdict::of(r);
        let g = groups.entry(&r.path).or_insert(Group {
            path: &r.path,
            rows: 0,
            verdicts: Vec::new(),
        });
        if r.path.as_os_str() < g.path.as_os_str() {
            g.path = &r.path;
        }
        g.rows += 1;
        if !g.verdicts.contains(&v) {
            g.verdicts.push(v);
        }
    }
    let mut map = BTreeMap::new();
    let mut dups = 0;
    let mut conflicts = Vec::new();
    for g in groups.into_values() {
        dups += g.rows - 1;
        if g.verdicts.len() > 1 {
            conflicts.push(g.path.clone());
        }
        let worst = g
            .verdicts
            .into_iter()
            .max_by(|x, y| severity(x).cmp(&severity(y)))
            .expect("a group has a row");
        map.insert(g.path, worst);
    }
    (map, dups, conflicts)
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
    let (b, duplicates_base, conflicts_base) = index(base);
    let (n, duplicates_new, conflicts_new) = index(new);
    let mut report = DiffReport {
        base_files: b.len(),
        new_files: n.len(),
        duplicates_base,
        duplicates_new,
        conflicts_base,
        conflicts_new,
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

/// [`diff`] of the file rows, plus the target coverage comparison.
pub fn diff_scans(base: &Scan, new: &Scan) -> DiffReport {
    let mut report = diff(&base.results, &new.results);
    let c = coverage::compare(&base.targets, &new.targets);
    report.targets_compared = c.compared;
    report.coverage_lost = c.lost;
    report.coverage_regained = c.regained;
    report.targets_not_compared = c.not_compared;
    report
}

/// Human-readable report; the changed-file list is capped at 200 lines
/// unless `all`.
pub fn render(r: &DiffReport, all: bool) -> String {
    let mut s = String::new();
    if r.base_files == 0 {
        let _ = writeln!(s, "FAIL: the base scan has no file rows");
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
            let _ = writeln!(s, "warning: {d} duplicate row(s) in {name}");
        }
    }
    let _ = writeln!(s, "\nrecommendation (base -> new):");
    for rec in Recommendation::ALL {
        let (b, n) = r.rec_counts[rec_rank(rec)];
        let _ = writeln!(s, "  {:<32} {b} -> {n}", rec.label());
    }
    let _ = writeln!(s, "\ncompleteness (base -> new):");
    for comp in ScanCompleteness::ALL {
        let (b, n) = r.comp_counts[comp_rank(comp)];
        let _ = writeln!(s, "  {:<32} {b} -> {n}", comp.label());
    }
    if r.targets_compared + r.targets_not_compared + r.coverage_lost.len() == 0 {
        let _ = writeln!(s, "\ntargets: no coverage data (no target summaries)");
    } else {
        let _ = writeln!(
            s,
            "\ntargets: {} compared, {} lost coverage, {} regained, {} not compared",
            r.targets_compared,
            r.coverage_lost.len(),
            r.coverage_regained,
            r.targets_not_compared
        );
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
    for (name, paths) in [("base", &r.conflicts_base), ("new", &r.conflicts_new)] {
        if paths.is_empty() {
            continue;
        }
        let _ = writeln!(
            s,
            "\nFAIL: {} path(s) with conflicting rows in {name} (worst kept above):",
            paths.len()
        );
        for p in paths.iter().take(cap) {
            let _ = writeln!(s, "  {}", p.display());
        }
        if paths.len() > cap {
            let _ = writeln!(s, "  ... {} more (use --all)", paths.len() - cap);
        }
    }
    for c in r.coverage_lost.iter().take(cap) {
        let mut parts = c.causes.clone();
        if !c.context.is_empty() {
            parts.push(format!("context: {}", c.context.join("; ")));
        }
        let why = if parts.is_empty() {
            String::new()
        } else {
            format!("  ({})", parts.join("; "))
        };
        let _ = writeln!(s, "  complete -> partial  {}{why}", c.target);
    }
    if r.coverage_lost.len() > cap {
        let _ = writeln!(s, "  ... {} more (use --all)", r.coverage_lost.len() - cap);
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
