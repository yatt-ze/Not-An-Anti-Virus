//! `credential-stores` (§5.2, #481): one file names credential-store targets
//! from at least three `credential-phish` groups but has no phish trait.
//! Corroboration only: DFIR collectors and privacy cleaners look the same.
//! Reuses the `credential-phish` groups from the shared string scan.

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::text_scan::{can_stream, scan_hits};

const WEIGHT: i32 = 10;
const MIN_GROUPS: usize = 3;
// Corroboration only (§5.2): never Notify alone.
const _: () = assert!(WEIGHT < crate::model::MEDIUM_SCORE_THRESHOLD);

pub struct CredentialStoresRule;

impl Rule for CredentialStoresRule {
    fn id(&self) -> &'static str {
        "credential-stores"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    /// Fires on three or more target groups when `credential-phish` did not
    /// fire. No Apple-signature exclusion: at weight 10 it is not worth the
    /// codesign spawn. Skips SIP-protected files (§5.2, #482).
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let (hits, ok) = scan_hits(ctx).ok_or(RuleOutcome::NotApplicable)?;
        if !ok {
            ctx.mark_incomplete(self.id());
        }
        let hits = &hits.phish;
        if hits.group_count() < MIN_GROUPS || super::phish_matched(hits) {
            return if *ok {
                Ok(None)
            } else {
                Err(RuleOutcome::NotApplicable)
            };
        }
        if crate::rules::helpers::sip::sip_protected(ctx) {
            return Ok(None);
        }
        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight: WEIGHT,
            description: format!(
                "names credential stores from {} groups ({}), with no password-phish trait",
                hits.group_count(),
                hits.group_names().join(", ")
            ),
            category: self.category(),
        }))
    }

    /// As `suspicious-strings`: the shared scan streams the whole file.
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        can_stream(ctx) && !ctx.marked_incomplete(self.id())
    }
}
