//! Reading `navctl scan --json` output back into [`ScanResult`]s.

use std::io::BufRead;
use std::path::Path;

use anyhow::{bail, Context, Result};
use nav_core::model::ScanResult;
use nav_core::SCAN_JSON_SCHEMA_VERSION;

/// Whether a stdout line is the `scan --json` target summary (§8), the only
/// object with a top-level `kind` key, rather than a per-file result.
pub fn is_summary(line: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(line).is_ok_and(|v| v.get("kind").is_some())
}

/// One `scan --json` object line: a per-file row or the target summary.
pub enum Line {
    Row(Box<ScanResult>),
    Summary,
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
        return Ok((version, Line::Summary));
    }
    let row = serde_json::from_value(value).context("not a ScanResult")?;
    Ok((version, Line::Row(Box::new(row))))
}

/// Parses JSONL from `reader` with [`parse_line`], skipping lines that don't
/// start with `{` and the target summary. Per-file lines are unchanged across
/// schema versions, so an older base build still compares.
pub fn parse_jsonl(reader: impl BufRead) -> Result<Vec<ScanResult>> {
    let mut out = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let n = i + 1;
        let line = line.with_context(|| format!("reading line {n}"))?;
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        if let (_, Line::Row(row)) = parse_line(line).with_context(|| format!("line {n}"))? {
            out.push(*row);
        }
    }
    Ok(out)
}

/// [`parse_jsonl`] over the file at `path`.
pub fn load(path: &Path) -> Result<Vec<ScanResult>> {
    let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    parse_jsonl(std::io::BufReader::new(f)).with_context(|| path.display().to_string())
}

#[cfg(test)]
mod tests;
