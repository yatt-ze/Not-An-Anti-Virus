pub(crate) mod credential_phish;
mod credential_stores;
pub(crate) mod quarantine_strip_exec;
pub(crate) mod suspicious_strings;
pub(crate) mod terminal_kill;

use crate::engine::context::ScanContext;
use crate::rules::embedded_content_ruleset;
use crate::rules::helpers::text_scan::credential_phish::PhishHits;
use crate::rules::helpers::text_scan::{scan_hits, Hits};

/// The shared text scan of `ctx`; a zip's members are scored with the
/// embedded-content ruleset.
fn text_hits(ctx: &ScanContext) -> Option<&(Hits, bool)> {
    scan_hits(ctx, embedded_content_ruleset)
}

/// Distinct target groups a file must name, besides a phish trait.
const PHISH_MIN_GROUPS: usize = 2;

/// Whether `hits` hold a phish trait and enough target groups.
fn phish_matched(hits: &PhishHits) -> bool {
    hits.traits.iter().any(|&t| t) && hits.group_count() >= PHISH_MIN_GROUPS
}

pub use credential_phish::CredentialPhishRule;
pub use credential_stores::CredentialStoresRule;
pub use quarantine_strip_exec::QuarantineStripRule;
pub use suspicious_strings::SuspiciousStringsRule;
pub use terminal_kill::TerminalKillRule;

#[cfg(test)]
mod tests;
