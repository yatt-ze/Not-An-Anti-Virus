use super::*;
use crate::model::{MatchedSignal, SignalCategory};

/// Weight for a real-identity-signed binary that hasn't been notarized.
/// Small — plenty of legitimate CLI tools and direct-distribution software
/// (most of the Homebrew/Rust/Go corpus §12 tests against) never goes
/// through notarization at all.
pub(super) const UNNOTARIZED_WEIGHT: i32 = 2;

/// Notes a real-identity-signed binary that has not been notarized by Apple.
pub struct UnnotarizedSignedRule;

impl Default for UnnotarizedSignedRule {
    fn default() -> Self {
        UnnotarizedSignedRule
    }
}

impl Rule for UnnotarizedSignedRule {
    fn id(&self) -> &'static str {
        "signed-not-notarized"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::ProvenanceConcern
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
        // Notarization presupposes a real identity to submit for notarization.
        if run_codesign_dv(ctx)? != DvStatus::Signed {
            return Ok(None);
        }

        match run_spctl_notarization(ctx)? {
            Some(false) => Ok(Some(MatchedSignal {
                id: "signed-not-notarized".to_string(),
                weight: UNNOTARIZED_WEIGHT,
                description: "binary is signed but has not been notarized by Apple".to_string(),
                category: SignalCategory::ProvenanceConcern,
            })),
            _ => Ok(None),
        }
    }

    /// Same as `UnsignedBinaryRule`: `ctx.macho()` only gates.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}
