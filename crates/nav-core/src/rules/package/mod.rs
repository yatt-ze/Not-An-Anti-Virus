//! Installer-package (`.pkg`) heuristics (§5.2, §6.1). Two rules, kept in
//! different categories so a package that is both unsigned *and* fetches remote
//! code corroborates across §5.1's two-category requirement:
//!
//! - `installer-script-suspicious` (`StaticSuspicion`) scores the install
//!   scripts' contents and the JavaScript in the `Distribution` file;
//! - `unsigned-installer-package` (`ProvenanceConcern`) notes a missing signature.
//!
//! The script rule mostly buys reach: it extracts the script text (xar TOC →
//! heap → gzip → cpio, or `Distribution` XML) and hands the bytes to the
//! existing content rules. The one heuristic of its own is a narrow marker for
//! a `Distribution` that launches an interpreter. Only the named metadata
//! entries are read; `Payload` is left for §6.2's Phase 0b path.

use super::zip_member::{inspection_with, ZipInspection};
use super::{
    embedded_content_ruleset, LaunchdPersistenceRule, Rule, RuleOutcome, UninspectedContainerRule,
    ZipMemberRule,
};
use crate::context::{MemberLabel, ScanContext};
use crate::model::{CoverageGap, MatchedSignal, SignalCategory};
use crate::rules::helpers::container_kind::unread_container_reasons;
use crate::rules::helpers::shown::shown_text;
use crate::scan::{scan_context, scan_embedded_bytes};
use crate::source::ByteSource;
use crate::zip::ZipLimits;
use crate::{cpio, xar, xml};
use std::collections::{HashMap, HashSet};

mod distribution;
mod installer_script_suspicious;
mod scripts;
mod unsigned_installer_package;

use distribution::*;
pub use installer_script_suspicious::InstallerScriptRule;
use scripts::*;
pub use unsigned_installer_package::UnsignedPackageRule;

/// [`xar::parse`] with the TOC capped at `ctx`'s allowance, its inflate
/// work charged to `ctx`.
pub(super) fn parse_within(
    ctx: &ScanContext,
    content: &[u8],
    limits: &xar::XarLimits,
) -> Option<xar::XarArchive> {
    let (max_toc_bytes, lowered) = ctx.decode_cap(limits.max_toc_bytes);
    let limits = xar::XarLimits {
        max_toc_bytes,
        ..*limits
    };
    let archive = xar::parse(content, &limits)?;
    ctx.add_decoded(archive.toc_bytes);
    if lowered && !archive.is_complete() {
        ctx.note_allowance_hit();
    }
    Some(archive)
}

/// A `Scripts` or `Distribution` TOC entry; `nested` if it is read with
/// `read_entry_nested`, and `cost` is the allowance needed to read its input
/// in full (`xar::entry_allowance`), `None` if unreadable.
struct Wanted<'a> {
    toc_index: usize,
    entry: &'a xar::XarFile,
    nested: bool,
    cost: Option<usize>,
}

/// Identity of an entry's heap bytes: entries sharing one are read once.
fn range_key(entry: &xar::XarFile) -> (bool, Option<u64>, Option<u64>) {
    (entry.name == "Scripts", entry.offset, entry.length)
}

/// Signal descriptions and summed weight collected across scanned script text.
#[derive(Default)]
struct ScriptFindings {
    descriptions: Vec<String>,
    total: i32,
}

impl ScriptFindings {
    /// Scans `bytes` with the embedded-content rules; each signal is recorded
    /// as `"{prefix}: {description}"`. `truncated` if `bytes` is a prefix.
    fn scan(&mut self, label: MemberLabel, bytes: Vec<u8>, prefix: &str, truncated: bool) {
        let result = scan_embedded_bytes(label, bytes, truncated, &embedded_content_ruleset());
        self.record(prefix, &result.signals);
    }

    /// Records each signal as `"{prefix}: {description}"`.
    fn record(&mut self, prefix: &str, signals: &[MatchedSignal]) {
        for signal in signals {
            self.total = self.total.saturating_add(signal.weight);
            self.descriptions
                .push(format!("{prefix}: {}", signal.description));
        }
    }

    /// Records a finding that did not come from a content-rule signal.
    fn add(&mut self, weight: i32, description: String) {
        self.total = self.total.saturating_add(weight);
        self.descriptions.push(description);
    }

    /// Appends `other`'s findings after these.
    fn absorb(&mut self, other: ScriptFindings) {
        self.total = self.total.saturating_add(other.total);
        self.descriptions.extend(other.descriptions);
    }
}

/// The gap the launchd rule leaves on a plist-named member it could not parse.
fn launchd_gap() -> CoverageGap {
    CoverageGap::RuleNotApplicable {
        rule: LaunchdPersistenceRule.id().to_string(),
    }
}

/// The ZIP read budget of one package scan. Every ZIP among its `Scripts`
/// members is read from what is left, so together they spend at most one
/// standalone zip's `max_read_back_bytes`; one read once it is gone is a gap
/// (§6.2, §11.12).
struct ZipAllowance {
    limits: ZipLimits,
    left: usize,
    /// Bytes decoded under members' contexts, still to charge the package.
    decoded: usize,
}

impl ZipAllowance {
    fn new(limits: &ZipLimits) -> Self {
        ZipAllowance {
            limits: *limits,
            left: limits.max_read_back_bytes,
            decoded: 0,
        }
    }

    fn take_decoded(&mut self) -> usize {
        std::mem::take(&mut self.decoded)
    }

    /// Reads `ctx` as a zip under what is left and charges what it spent.
    /// `None` if it is not one that is read. Call before any zip rule
    /// evaluates `ctx`, so they use this read.
    fn inspect<'c>(&mut self, ctx: &'c ScanContext) -> Option<&'c ZipInspection> {
        // Already read: charged then.
        if let Some(read) = ctx.zip_cache.get() {
            return read.as_ref();
        }
        let limits = ZipLimits {
            max_read_back_bytes: self.left,
            ..self.limits
        };
        let read = inspection_with(ctx, &limits)?;
        self.left = self.left.saturating_sub(read.spent);
        Some(read)
    }
}

#[cfg(test)]
mod tests;
