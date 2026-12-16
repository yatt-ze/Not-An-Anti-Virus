//! Reading `navctl scan --json` output back into [`ScanResult`]s.

use std::io::BufRead;
use std::path::Path;

use anyhow::{bail, Context, Result};
use nav_core::model::ScanResult;
use nav_core::SCAN_JSON_SCHEMA_VERSION;

/// One `scan --json` object line: a per-file row or the target summary (§8),
/// the only object with a top-level `kind` key.
pub enum Line {
    Row(Box<ScanResult>),
    Summary(serde_json::Value),
}

/// Parses one line that starts with `{`, returning its `schema_version` and
/// content. Errors on malformed JSON, a `schema_version` that is missing or
/// outside 1..=[`SCAN_JSON_SCHEMA_VERSION`], or a row that isn't a
/// [`ScanResult`].
pub fn parse_line(line: &str) -> Result<(u64, Line)> {
    let value: serde_json::Value = serde_json::from_str(line).context("invalid JSON")?;
    let version = value.get("schema_version").and_then(|v| v.as_u64());
    let Some(version) = version.filter(|v| (1..=u64::from(SCAN_JSON_SCHEMA_VERSION)).contains(v))
    else {
        bail!(
            "schema_version {version:?}, expected 1..={SCAN_JSON_SCHEMA_VERSION}; \
             rebuild both navctl binaries from compatible revisions"
        );
    };
    if value.get("kind").is_some() {
        return Ok((version, Line::Summary(value)));
    }
    let row = serde_json::from_value(value).context("not a ScanResult")?;
    Ok((version, Line::Row(Box::new(row))))
}

/// Calls `f` with the line number, schema version and [`parse_line`] content
/// of every line of `reader` that starts with `{`; other lines are skipped.
/// Errors carry the line number.
fn each_line(
    reader: impl BufRead,
    mut f: impl FnMut(usize, u64, Line) -> Result<()>,
) -> Result<()> {
    for (i, line) in reader.lines().enumerate() {
        let n = i + 1;
        let line = line.with_context(|| format!("reading line {n}"))?;
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let (version, parsed) = parse_line(line).with_context(|| format!("line {n}"))?;
        f(n, version, parsed)?;
    }
    Ok(())
}

/// Parses JSONL from `reader` with [`parse_line`], skipping lines that don't
/// start with `{` and the target summary. Per-file lines are unchanged across
/// schema versions, so an older base build still compares.
#[cfg(test)]
pub fn parse_jsonl(reader: impl BufRead) -> Result<Vec<ScanResult>> {
    let mut out = Vec::new();
    each_line(reader, |_, _, line| {
        if let Line::Row(row) = line {
            out.push(*row);
        }
        Ok(())
    })?;
    Ok(out)
}

/// Coverage fields of one target summary (§8), read leniently: a missing or
/// oddly typed field counts as empty. `complete` is `None` when the summary
/// has no boolean `coverage_complete` (schema v1 or an older build).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetCoverage {
    /// The summary's `target`, as navctl wrote it (lossy path).
    pub target: String,
    pub complete: Option<bool>,
    /// Budget limit labels, including a v1 summary's singular `budget_limit`.
    pub budget_limits: Vec<String>,
    pub unreadable: usize,
    pub skipped_resources: usize,
    pub subdirs_not_entered: usize,
    pub links_and_special_not_followed: usize,
    pub links_outside_target: usize,
    pub mount_gaps: usize,
    pub images_not_mounted: usize,
}

impl TargetCoverage {
    /// Reads a schema `version` summary. From schema v2, errors if `target`
    /// is not a string or `coverage_complete` not a boolean; a v1 summary
    /// without a string `target` is `None` (not comparable).
    fn from_summary(summary: &serde_json::Value, version: u64) -> Result<Option<Self>> {
        let Some(target) = summary.get("target").and_then(|t| t.as_str()) else {
            if version < 2 {
                return Ok(None);
            }
            bail!("target summary has no string `target`");
        };
        let complete = summary.get("coverage_complete").and_then(|c| c.as_bool());
        if complete.is_none() && version >= 2 {
            bail!("target summary has no boolean `coverage_complete`");
        }
        let mut budget_limits: Vec<String> = summary
            .get("budget_limits")
            .and_then(|l| l.as_array())
            .into_iter()
            .flatten()
            .filter_map(|l| l.as_str().map(str::to_string))
            .collect();
        if complete.is_some() {
            if let Some(one) = summary.get("budget_limit").and_then(|l| l.as_str()) {
                budget_limits.push(one.to_string());
            }
        }
        let count = |key: &str| match summary.get(key) {
            Some(serde_json::Value::Array(a)) => a.len(),
            Some(v) => v.as_u64().map_or(0, |n| usize::try_from(n).unwrap_or(0)),
            None => 0,
        };
        Ok(Some(Self {
            target: target.to_string(),
            complete,
            budget_limits,
            unreadable: count("unreadable"),
            skipped_resources: count("skipped_resources"),
            subdirs_not_entered: count("subdirs_not_entered"),
            links_and_special_not_followed: count("links_and_special_not_followed"),
            links_outside_target: count("links_outside_target"),
            mount_gaps: count("mount_gaps"),
            images_not_mounted: count("images_not_mounted"),
        }))
    }
}

/// A parsed scan: the per-file rows and the target summaries.
#[derive(Debug, Default)]
pub struct Scan {
    pub results: Vec<ScanResult>,
    pub targets: Vec<TargetCoverage>,
}

/// Parses JSONL from `reader` with [`parse_line`] into its file rows and
/// each target summary as a [`TargetCoverage`]. A v2+ summary without a
/// string `target` or boolean `coverage_complete` is an error; a targetless
/// v1 summary is skipped.
pub fn parse_scan(reader: impl BufRead) -> Result<Scan> {
    let mut scan = Scan::default();
    each_line(reader, |n, version, line| {
        match line {
            Line::Row(row) => scan.results.push(*row),
            Line::Summary(v) => scan.targets.extend(
                TargetCoverage::from_summary(&v, version).with_context(|| format!("line {n}"))?,
            ),
        }
        Ok(())
    })?;
    Ok(scan)
}

/// [`parse_scan`] over the file at `path`.
pub fn load_scan(path: &Path) -> Result<Scan> {
    let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    parse_scan(std::io::BufReader::new(f)).with_context(|| path.display().to_string())
}

/// [`parse_jsonl`] over the file at `path`.
#[cfg(test)]
pub fn load(path: &Path) -> Result<Vec<ScanResult>> {
    let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    parse_jsonl(std::io::BufReader::new(f)).with_context(|| path.display().to_string())
}

#[cfg(test)]
mod tests;
