//! The built-in rulesets and the rule families (§2.1).

use crate::engine::context::ScanContext;
use crate::engine::evaluate::Rule;
use crate::model::SignalCategory;

pub(crate) mod bundle;
mod codesign;
mod container;
mod entropy;
pub(crate) mod helpers;
mod macho;
mod package;
mod persistence;
mod quarantine;
mod text;
mod zip_member;

pub use codesign::{
    AdHocSignedRule, InvalidSignatureRule, NotarizedRule, RevokedSignatureRule,
    UnanchoredIdentityRule, UnnotarizedSignedRule, UnsignedBinaryRule,
};
pub use container::{
    is_mountable_image_signal, DiskImageRootRule, UninspectedContainerRule,
    UNINSPECTED_CONTAINER_ID,
};
pub use entropy::HighEntropyRule;
pub use macho::MachOStructureRule;
pub use package::{InstallerScriptRule, UnsignedPackageRule};
pub use persistence::{LaunchdPersistenceRule, LAUNCHD_PERSISTENCE_ID};
pub use quarantine::QuarantineXattrRule;
pub use text::{
    CredentialPhishRule, CredentialStoresRule, QuarantineStripRule, SuspiciousStringsRule,
    TerminalKillRule,
};
pub use zip_member::{ZipMemberRule, ZipMemberUnsignedRule};

/// What the bundle rules need to know about the member `ctx` scanned. Call
/// after the ruleset has run on `ctx`: it reads the Mach-O cache, not parses.
pub(crate) fn member_facts(ctx: &ScanContext) -> bundle::MemberFacts {
    bundle::MemberFacts::from_context(ctx, codesign::signing_summary(ctx))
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

/// Each rule's id and category: the default ruleset in order, then the
/// bundle rules (§5.8). The other rulesets are subsets of the default one.
pub fn rule_catalog() -> Vec<(&'static str, SignalCategory)> {
    default_ruleset()
        .iter()
        .map(|rule| (rule.id(), rule.category()))
        .chain(bundle::RULES)
        .collect()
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

/// The ZIP-member rule alone, for a zip read inside a package: scored through
/// its members, as a standalone zip's are (§6.1).
pub(crate) fn zip_member_ruleset() -> Vec<Box<dyn Rule>> {
    vec![Box::new(ZipMemberRule)]
}

/// The uninspected-container rule alone, for a package member: any result
/// but a clean one means a container left unread (§6.2).
pub(crate) fn uninspected_container_ruleset() -> Vec<Box<dyn Rule>> {
    vec![Box::new(UninspectedContainerRule)]
}
