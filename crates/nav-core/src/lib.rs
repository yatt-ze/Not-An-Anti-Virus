//! `nav-core` — NAV's heuristics/scoring engine.
//!
//! Its own crate so `navctl scan` / `navctl rules test` can run a full static
//! analysis in-process, with no `navd`, root, or socket (§2, §12 Phase 0a).
//! `navd` links the same crate for the privileged cases.
//!
//! Knows nothing about event sources, the daemon, sockets, or notifications —
//! it turns a file path into a `ScanResult` and owns that result's canonical
//! presentation: the versioned `--json` envelope and the §8 exit-code
//! mapping, so `navctl` and `navd` render one contract instead of two.
//!
//! Unix-only (macOS product, Linux CI): it uses `std::os::unix` and `libc`
//! directly and does not build elsewhere.

#![forbid(unsafe_code)]

#[cfg(not(unix))]
compile_error!("nav-core is unix-only");

pub mod engine;
pub mod formats;
pub mod model;
pub mod rules;
#[cfg(test)]
pub(crate) mod test_support;

pub use engine::bundle::BundleLayout;
pub use engine::context::{ContentSource, MemberLabel, ScanContext};
pub use engine::evaluate::{scan_context, scan_embedded_bytes, Rule, RuleOutcome, ENGINE_VERSION};
pub use engine::presentation::{
    exit_code, for_result, for_target, gap_notes, not_walked_notes, reason_clauses,
    scan_result_json, short_reason, terminal_safe, with_schema_version, Reason, CLEAN, HIGH_RISK,
    INDETERMINATE, OPERATIONAL_ERROR, SCAN_JSON_SCHEMA_VERSION, SUSPICIOUS,
};
pub use engine::scan::{
    scan_file, scan_file_with_rules, scan_target, scan_target_with_budget, scan_volumes,
};
pub use engine::target::{
    BudgetLimit, BudgetLimits, BudgetOutcome, NotWalked, ScanBudget, TargetKind, TargetScan,
};
pub use formats::cpio::{CpioArchive, CpioEntry, CpioHalt, CpioLimits};
pub use formats::inflate::{
    gzip_decompress, gzip_decompress_consumed, gzip_decompress_partial, inflate, zlib_decompress,
    zlib_decompress_partial, InflateError,
};
pub use formats::plist::PlistValue;
pub use formats::xar::{XarArchive, XarFile, XarHalt, XarLimits};
pub use model::{
    CoverageGap, EvidenceConfidence, MatchedSignal, Recommendation, ScanCompleteness, ScanResult,
    SignalCategory, HIGH_SCORE_THRESHOLD, MEDIUM_SCORE_THRESHOLD,
};
pub use rules::{
    default_ruleset, disk_image_format_of_file, embedded_content_ruleset,
    is_mountable_image_signal, UNINSPECTED_CONTAINER_ID,
};
