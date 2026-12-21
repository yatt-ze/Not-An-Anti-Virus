//! The `--json` envelope: target-level coverage fields, the multi-target
//! `rules test` object and the `scan` summary line (§8).

use std::path::PathBuf;
use std::process::ExitCode;

use nav_core::model::lossy_path;
use nav_core::{TargetKind, TargetScan, SCAN_JSON_SCHEMA_VERSION};

use crate::diskimage::ImageReport;
use crate::exit;
use crate::walk_images::WalkImages;

use crate::render::budget_labels;

/// Report a JSON serialization failure as an operational error (§8).
pub(super) fn json_error(e: &serde_json::Error) -> ExitCode {
    nav_core::safe_eprintln!("navctl: cannot serialize JSON output: {e}");
    exit::code(exit::OPERATIONAL_ERROR)
}

pub(super) fn print_multi_json(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
) -> Result<(), serde_json::Error> {
    nav_core::raw_println!(
        "{}",
        serde_json::to_string_pretty(&multi_json(scan, image, walk)?)?
    );
    Ok(())
}

/// Print the final `scan --json` line: [`scan_summary_json`] on one line.
pub(super) fn print_scan_summary_json(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
) -> Result<(), serde_json::Error> {
    nav_core::raw_println!("{}", scan_summary_json(scan, image, walk)?);
    Ok(())
}

/// The `scan --json` target summary: [`target_json`] plus `files`, the
/// number of per-file lines before it. Only this line has a top-level `kind` key.
pub(super) fn scan_summary_json(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut v = target_json(scan, image, walk)?;
    if let serde_json::Value::Object(map) = &mut v {
        map.insert("files".into(), scan.results.len().into());
    }
    Ok(v)
}

/// The multi-target `rules test --json` envelope: [`target_json`] plus
/// `results`.
pub(super) fn multi_json(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut v = target_json(scan, image, walk)?;
    if let serde_json::Value::Object(map) = &mut v {
        map.insert("results".into(), serde_json::to_value(&scan.results)?);
    }
    Ok(v)
}

/// Target-level coverage fields, without per-file results. An image adds
/// `volumes` and `mount_gaps`, which also clear `coverage_complete`; a walk
/// that mounts adds `images_mounted`, `images_not_mounted` and `mount_gaps`,
/// and either of the last two non-empty clears it too.
pub(super) fn target_json(
    scan: &TargetScan,
    image: Option<&ImageReport>,
    walk: Option<&WalkImages>,
) -> Result<serde_json::Value, serde_json::Error> {
    let kind = match (image, scan.kind) {
        (Some(_), _) => "disk-image",
        (None, TargetKind::Bundle) => "bundle",
        _ => "directory",
    };
    let gaps_ok = image.is_none_or(|r| r.gaps.is_empty())
        && walk.is_none_or(|w| w.gaps.is_empty() && w.unmounted.is_empty());
    let paths = |ps: &[PathBuf]| ps.iter().map(lossy_path::to_value).collect::<Vec<_>>();
    let mut v = serde_json::json!({
        "schema_version": SCAN_JSON_SCHEMA_VERSION,
        "target": lossy_path::to_value(&scan.root),
        "kind": kind,
        "primary": scan.primary.as_ref().map(lossy_path::to_value),
        "skipped_resources": paths(&scan.skipped),
        "coverage_complete": scan.coverage_complete() && gaps_ok,
        "budget_limits": budget_labels(scan),
        "unreadable": paths(&scan.unreadable),
        "subdirs_not_entered": scan.not_walked.subdirs,
        "links_and_special_not_followed": scan.not_walked.links_and_special,
        "links_outside_target": scan.not_walked.links_outside,
        "recommendation": serde_json::to_value(scan.recommendation())?,
    });
    if let (Some(report), serde_json::Value::Object(map)) = (image, &mut v) {
        map.insert("volumes".into(), report.volumes.into());
        map.insert("mount_gaps".into(), report.gaps.clone().into());
    }
    if let (Some(walk), serde_json::Value::Object(map)) = (walk, &mut v) {
        map.insert("images_mounted".into(), paths(&walk.mounted).into());
        let unmounted: Vec<_> = walk
            .unmounted
            .iter()
            .map(|(p, why)| serde_json::json!({"path": lossy_path::to_value(p), "reason": why}))
            .collect();
        map.insert("images_not_mounted".into(), unmounted.into());
        let gaps: Vec<_> = walk
            .gaps
            .iter()
            .map(|(p, gap)| format!("{}: {gap}", p.display()))
            .collect();
        map.insert("mount_gaps".into(), gaps.into());
    }
    Ok(v)
}
