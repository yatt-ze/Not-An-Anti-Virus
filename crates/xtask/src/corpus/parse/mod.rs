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

/// Parses JSONL from `reader`, skipping lines that don't start with `{` and
/// the target summary. Errors on malformed JSON or a `schema_version` that is
/// missing or outside 1..=[`SCAN_JSON_SCHEMA_VERSION`]; per-file lines are
/// unchanged across those versions, so an older base build still compares.
pub fn parse_jsonl(reader: impl BufRead) -> Result<Vec<ScanResult>> {
    let mut out = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let n = i + 1;
        let line = line.with_context(|| format!("reading line {n}"))?;
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let value: serde_json::Value =
            serde_json::from_str(line).with_context(|| format!("line {n}: invalid JSON"))?;
        let version = value.get("schema_version").and_then(|v| v.as_u64());
        if !version.is_some_and(|v| (1..=u64::from(SCAN_JSON_SCHEMA_VERSION)).contains(&v)) {
            bail!(
                "line {n}: schema_version {version:?}, expected 1..={SCAN_JSON_SCHEMA_VERSION}; \
                 rebuild both navctl binaries from compatible revisions"
            );
        }
        if value.get("kind").is_some() {
            continue;
        }
        out.push(
            serde_json::from_value(value).with_context(|| format!("line {n}: not a ScanResult"))?,
        );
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
