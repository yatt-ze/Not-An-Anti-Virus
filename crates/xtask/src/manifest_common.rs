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
/// [<noun> ]<path>` and `[<noun> ]<path>`.
pub fn load<T>(
    path: &Path,
    noun: Option<&str>,
    parse: impl FnOnce(&str) -> Result<T>,
) -> Result<T> {
    let what = match noun {
        Some(n) => format!("{n} {}", path.display()),
        None => path.display().to_string(),
    };
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {what}"))?;
    parse(&text).with_context(|| what)
}
