//! Canonical presentation contract for a [`ScanResult`](crate::model::ScanResult): the versioned
//! `--json` envelope and the `ScanResult`/`TargetScan` → exit-code mapping
//! (§8). `navctl` and `navd` both render a verdict through here so they
//! can't drift on schema or exit taxonomy.

mod clauses;
mod exit;
mod json;
mod terminal;

pub use clauses::{reason_clauses, short_reason, Reason};
pub use exit::{
    exit_code, for_result, for_target, CLEAN, HIGH_RISK, INDETERMINATE, OPERATIONAL_ERROR,
    SUSPICIOUS,
};
pub use json::{scan_result_json, with_schema_version, SCAN_JSON_SCHEMA_VERSION};
#[doc(hidden)]
pub use terminal::emit;
pub use terminal::{gap_notes, not_walked_notes, terminal_safe};

#[cfg(test)]
mod tests;
