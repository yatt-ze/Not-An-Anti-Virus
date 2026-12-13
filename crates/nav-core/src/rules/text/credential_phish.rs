//! `credential-phish` (§5.2, #305): a password-phish trait plus names from at
//! least two credential-store groups in one file. Matched on the
//! `suspicious-strings` scan, so the file is read once.

use super::phish_matched;
use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::apple_anchor::{apple_own_check, AnchorCheck};
use crate::rules::helpers::sip::sip_protected;
use crate::rules::helpers::text_scan::credential_phish::{GROUP_NAMES, TRAIT_NOTES};
use crate::rules::helpers::text_scan::{can_stream, scan_hits};

pub struct CredentialPhishRule;

impl Rule for CredentialPhishRule {
    fn id(&self) -> &'static str {
        "credential-phish"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    /// Fires on a phish trait plus at least two target groups in one file,
    /// unless Apple itself signed it or it is SIP-protected. Not capped for
    /// Mach-O (§5.2).
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let (hits, ok) = scan_hits(ctx).ok_or(RuleOutcome::NotApplicable)?;
        if !ok {
            ctx.mark_incomplete(self.id());
        }
        let hits = &hits.phish;
        if !phish_matched(hits) {
            return if *ok {
                Ok(None)
            } else {
                Err(RuleOutcome::NotApplicable)
            };
        }
        if sip_protected(ctx) {
            return Ok(None);
        }
        // Only a match pays for the codesign spawn. An unchecked exclusion
        // (allowance, non-macOS, embedded) still reports the match.
        match apple_own_check(ctx) {
            AnchorCheck::Verified => return Ok(None),
            AnchorCheck::Skipped => ctx.mark_incomplete(self.id()),
            AnchorCheck::NotVerified => {}
        }
        let list = |names: &[&str], flags: &[bool]| {
            names
                .iter()
                .zip(flags)
                .filter(|(_, &f)| f)
                .map(|(n, _)| *n)
                .collect::<Vec<_>>()
                .join(", ")
        };
        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight: crate::model::MEDIUM_SCORE_THRESHOLD,
            description: format!(
                "asks for the user's password ({}) and names credential stores ({})",
                list(&TRAIT_NOTES, &hits.traits),
                list(&GROUP_NAMES, &hits.groups)
            ),
            category: self.category(),
        }))
    }

    /// As `suspicious-strings`: the shared scan streams the whole file.
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        can_stream(ctx) && !ctx.marked_incomplete(self.id())
    }
}
