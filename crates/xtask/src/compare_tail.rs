//! Steps shared by the `corpus`, `malware` and `benign` compare commands.

use std::path::Path;

use anyhow::{Context, Result};

use crate::corpus::scan::Target;

/// Runs `scan` once over a throwaway target (`warmup.jsonl` in `out_dir`)
/// with the base navctl. codesign's revocation answer depends on its cache,
/// so without this base and new disagree on revoked binaries (§11.1a, #150).
pub fn warm_up<T>(
    navctl_base: &Path,
    out_dir: &Path,
    scan: impl FnOnce(&[Target]) -> Result<T>,
) -> Result<()> {
    println!("warm-up pass (results discarded)");
    let warm = [Target {
        navctl: navctl_base,
        out: &out_dir.join("warmup.jsonl"),
    }];
    scan(&warm)?;
    Ok(())
}

/// Writes `text` to `out_dir/<file>` and prints it and the path.
pub fn write_report(out_dir: &Path, file: &str, text: &str) -> Result<()> {
    let path = out_dir.join(file);
    std::fs::write(&path, text).with_context(|| path.display().to_string())?;
    println!("\n{text}");
    println!("report: {}", path.display());
    Ok(())
}
