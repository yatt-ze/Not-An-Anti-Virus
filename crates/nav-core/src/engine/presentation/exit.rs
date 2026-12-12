//! The exit-code taxonomy for a verdict.

use std::process::ExitCode;

use crate::engine::target::TargetScan;
use crate::model::{Recommendation, ScanCompleteness, ScanResult};

pub const CLEAN: u8 = 0;
pub const SUSPICIOUS: u8 = 1;
pub const HIGH_RISK: u8 = 2;
pub const INDETERMINATE: u8 = 3;
pub const OPERATIONAL_ERROR: u8 = 4;

/// Exit code for one file's [`ScanResult`] (§8): a real finding (`Notify` or
/// `NotifyAndSuggestQuarantine`) always reports its severity regardless of
/// completeness. `NoAction` maps to `CLEAN` only when `completeness` is
/// `Complete`; otherwise `INDETERMINATE` — incompleteness never reads as
/// `CLEAN` (§10/§11.8).
pub fn for_result(result: &ScanResult) -> u8 {
    match result.recommendation {
        Recommendation::NotifyAndSuggestQuarantine => HIGH_RISK,
        Recommendation::Notify => SUSPICIOUS,
        Recommendation::NoAction => {
            if matches!(result.completeness, ScanCompleteness::Complete) {
                CLEAN
            } else {
                INDETERMINATE
            }
        }
    }
}

/// Exit code for a whole-target scan (§8): the worst file's, per
/// [`TargetScan::worst`] (`CLEAN` when `results` is empty), raised to
/// `INDETERMINATE` if coverage was cut short (§11.12) and that severity was
/// `CLEAN` — a real finding still outranks "couldn't finish," but
/// incompleteness is never `CLEAN`.
pub fn for_target(scan: &TargetScan) -> u8 {
    let worst = scan.worst().map(for_result).unwrap_or(CLEAN);
    if !scan.coverage_complete() && worst == CLEAN {
        INDETERMINATE
    } else {
        worst
    }
}

/// Converts a taxonomy code into a process [`ExitCode`].
pub fn exit_code(value: u8) -> ExitCode {
    ExitCode::from(value)
}
