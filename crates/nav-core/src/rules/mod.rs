//! The built-in rulesets and the rule families (§2.1).

use crate::engine::evaluate::Rule;

mod codesign;
mod container;
mod entropy;
mod helpers;
mod macho;
mod package;
mod persistence;
mod quarantine;
mod text;
mod zip_member;

pub(crate) use codesign::signing_summary;
pub use codesign::{
    AdHocSignedRule, InvalidSignatureRule, NotarizedRule, RevokedSignatureRule,
    UnanchoredIdentityRule, UnnotarizedSignedRule, UnsignedBinaryRule,
};
pub use container::{
    disk_image_format_of_file, is_mountable_image_signal, DiskImageRootRule,
    UninspectedContainerRule, UNINSPECTED_CONTAINER_ID,
};
pub use entropy::HighEntropyRule;
pub(crate) use helpers::stream::SharedStream;
pub(crate) use helpers::text_scan::Hits as StringHits;
pub(crate) use helpers::zip_inspection::ZipInspection;
pub use macho::MachOStructureRule;
pub use package::{InstallerScriptRule, UnsignedPackageRule};
pub use persistence::LaunchdPersistenceRule;
pub use quarantine::QuarantineXattrRule;
pub use text::{
    CredentialPhishRule, CredentialStoresRule, QuarantineStripRule, SuspiciousStringsRule,
    TerminalKillRule,
};
pub use zip_member::{ZipMemberRule, ZipMemberUnsignedRule};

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
