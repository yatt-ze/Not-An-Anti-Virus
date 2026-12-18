use super::*;
use crate::model::{MatchedSignal, SignalCategory};

/// Negative: notarization is a *contributing* negative signal (§5.2), not an
/// automatic benign override, so it nudges the score down rather than
/// zeroing or capping it.
pub(super) const NOTARIZED_WEIGHT: i32 = -3;

/// Notes a binary that Apple has notarized — a contributing negative signal
/// (§5.2), not an automatic benign override, so a notarized binary exhibiting
/// otherwise-suspicious behavior is still scoreable.
pub struct NotarizedRule;

impl Default for NotarizedRule {
    fn default() -> Self {
        NotarizedRule
    }
}

impl Rule for NotarizedRule {
    fn id(&self) -> &'static str {
        "notarized-binary"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::Informational
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if !ctx.is_file_backed() {
            return Err(RuleOutcome::NotApplicable);
        }
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        if !ctx.macho().is_macho {
            return Ok(None);
        }
        if run_codesign_dv(ctx)? != DvStatus::Signed {
            return Ok(None);
        }

        match run_spctl_notarization(ctx)? {
            Some(true) => Ok(Some(MatchedSignal {
                id: "notarized-binary".to_string(),
                weight: NOTARIZED_WEIGHT,
                description: "binary is signed and notarized by Apple".to_string(),
                category: SignalCategory::Informational,
            })),
            _ => Ok(None),
        }
    }

    /// Same as `UnsignedBinaryRule`: `ctx.macho()` only gates.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}
