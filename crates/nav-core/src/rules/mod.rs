//! The rule trait and the built-in ruleset.
//!
//! Every rule reports one of three outcomes, never a bare bool — "didn't fire"
//! and "couldn't be evaluated" must not collapse together (§10, §11.8).

use crate::context::ScanContext;
use crate::model::{MatchedSignal, SignalCategory};

mod codesign;
mod container;
mod credential_phish;
mod credential_stores;
mod entropy;
mod helpers;
mod image_root;
mod macho_structure;
mod package;
mod persistence;
mod quarantine_strip;
mod quarantine_xattr;
mod shared_stream;
mod strings;
mod terminal_kill;
mod text_scan;
mod zip_member;

pub(crate) use codesign::signing_summary;
pub use codesign::{
    AdHocSignedRule, InvalidSignatureRule, NotarizedRule, RevokedSignatureRule,
    UnanchoredIdentityRule, UnnotarizedSignedRule, UnsignedBinaryRule,
};
pub use container::{
    disk_image_format_of_file, is_mountable_image_signal, UninspectedContainerRule,
    UNINSPECTED_CONTAINER_ID,
};
pub use credential_phish::CredentialPhishRule;
pub use credential_stores::CredentialStoresRule;
pub use entropy::HighEntropyRule;
pub(crate) use helpers::zip_inspection::ZipInspection;
pub use image_root::DiskImageRootRule;
pub use macho_structure::MachOStructureRule;
pub use package::{InstallerScriptRule, UnsignedPackageRule};
pub use persistence::LaunchdPersistenceRule;
pub use quarantine_strip::QuarantineStripRule;
pub use quarantine_xattr::QuarantineXattrRule;
pub(crate) use shared_stream::SharedStream;
pub use strings::SuspiciousStringsRule;
pub use terminal_kill::TerminalKillRule;
pub(crate) use text_scan::Hits as StringHits;
pub use zip_member::{ZipMemberRule, ZipMemberUnsignedRule};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOutcome {
    /// The rule fired: `true` if it contributed a signal, `false` if it ran
    /// cleanly and found nothing.
    Evaluated(bool),
    /// The rule couldn't be evaluated here (macOS-only check on Linux,
    /// unreadable file, …). Must degrade `ScanCompleteness`, not silently pass.
    NotApplicable,
}

pub trait Rule: Send + Sync {
    /// Stable id, used in output and by the false-positive harness.
    fn id(&self) -> &'static str;

    fn category(&self) -> SignalCategory;

    /// Evaluate against the given context. Implementations return
    /// `Ok(Some(signal))` when the rule matched, `Ok(None)` when it ran but
    /// found nothing, and `Err(RuleOutcome::NotApplicable)` when the rule
    /// itself couldn't run here. A rule that matched but could not cover
    /// everything returns `Ok(Some(signal))` and calls
    /// `ctx.mark_incomplete(self.id())`; with nothing matched it returns
    /// `Err(NotApplicable)` as before.
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome>;

    /// True only when this rule's result for `ctx` doesn't depend on bytes
    /// past `ctx.content` — it doesn't read content, or it read what it
    /// needed itself (`read_at`/`for_each_window`). A failed read must
    /// return `NotApplicable` or be recorded with
    /// `ScanContext::mark_incomplete` so this returns `false`; it is
    /// called after `evaluate`. Only consulted when `ctx` is truncated; the
    /// default keeps "truncated ⇒ Partial" (§5.5).
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        false
    }
}

/// The default built-in ruleset. Small for Phase 0a (§12) — the goal is
/// proving the scanner produces useful, low-noise verdicts, not coverage.
pub fn default_ruleset() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(HighEntropyRule),
        Box::new(SuspiciousStringsRule),
        Box::new(CredentialPhishRule),
        Box::new(CredentialStoresRule),
        Box::new(QuarantineStripRule),
        Box::new(TerminalKillRule),
        Box::new(UnsignedBinaryRule),
        Box::new(AdHocSignedRule),
        Box::new(UnanchoredIdentityRule),
        Box::new(InvalidSignatureRule),
        Box::new(RevokedSignatureRule),
        Box::new(UnnotarizedSignedRule),
        Box::new(NotarizedRule),
        Box::new(QuarantineXattrRule),
        Box::new(LaunchdPersistenceRule),
        Box::new(InstallerScriptRule),
        Box::new(UnsignedPackageRule),
        Box::new(MachOStructureRule),
        Box::new(UninspectedContainerRule),
        Box::new(ZipMemberRule),
        Box::new(ZipMemberUnsignedRule),
        Box::new(DiskImageRootRule),
    ]
}

/// Rules that make sense against container-extracted content (§6.1): the
/// content-only ones. Excludes anything needing a file on disk, and the
/// package rules — so a `.pkg` in a `.pkg`'s scripts can't loop the scanner.
pub fn embedded_content_ruleset() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(HighEntropyRule),
        Box::new(SuspiciousStringsRule),
        Box::new(CredentialPhishRule),
        Box::new(CredentialStoresRule),
        Box::new(QuarantineStripRule),
        Box::new(TerminalKillRule),
        Box::new(LaunchdPersistenceRule),
    ]
}
