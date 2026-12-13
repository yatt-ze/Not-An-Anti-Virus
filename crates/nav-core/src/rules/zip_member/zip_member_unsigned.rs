use super::*;
use crate::rules::helpers::member_signature::MemberSigning;

/// A member's weight and wording: those `unsigned-binary` and
/// `adhoc-signed-binary` give a file (§6.2); a test pins them equal.
pub(super) const UNSIGNED_WEIGHT: i32 = 4;
pub(super) const UNSIGNED_DESCRIPTION: &str = "binary is not code-signed";
pub(super) const ADHOC_MANUAL_WEIGHT: i32 = 3;
pub(super) const ADHOC_MANUAL_DESCRIPTION: &str =
    "binary carries a hand-applied ad-hoc signature (no identity)";

/// Notes unsigned and hand-signed ad-hoc Mach-O members of a ZIP-format
/// file, weighted as the strongest one alone: provenance, corroboration-only
/// however many members there are (§5.1, §6.2).
pub struct ZipMemberUnsignedRule;

impl Rule for ZipMemberUnsignedRule {
    fn id(&self) -> &'static str {
        "zip-member-unsigned"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::ProvenanceConcern
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        let Some(inspection) = inspection(ctx) else {
            return Ok(None);
        };
        if inspection.unsigned.is_empty() {
            return Ok(None);
        }
        // The strongest kind present; `unsigned` is non-empty here.
        let weight = if inspection.any_unsigned {
            UNSIGNED_WEIGHT
        } else {
            ADHOC_MANUAL_WEIGHT
        };
        let description = inspection.unsigned.map(|(shown, signing)| {
            let what = match signing {
                MemberSigning::Unsigned => UNSIGNED_DESCRIPTION,
                MemberSigning::AdHocManual => ADHOC_MANUAL_DESCRIPTION,
            };
            format!("{shown}: {what}")
        });
        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight,
            description: description.join(MAX_LISTED),
            category: self.category(),
        }))
    }

    /// A truncated capture is never read; `uninspected-container` flags it.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}
