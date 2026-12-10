//! Checks and loading shared by the malware and benign manifests.

use std::path::Path;

use anyhow::{Context, Result};

/// True if `s` is exactly `len` lowercase hex digits.
pub fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// True if `id` is non-empty and matches `[a-z0-9-]+`.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Reads `path` and runs `parse` on its text. Errors read `reading
/// <label><path>` and `<label><path>`.
pub fn load<T>(path: &Path, label: &str, parse: impl FnOnce(&str) -> Result<T>) -> Result<T> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading {label}{}", path.display()))?;
    parse(&text).with_context(|| format!("{label}{}", path.display()))
}
