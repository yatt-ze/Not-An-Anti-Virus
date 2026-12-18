use super::*;
use crate::model::{MatchedSignal, SignalCategory};

/// Weight for a signature that does not chain to an Apple anchor. Corroboration-only (§5.1, §5.2).
pub(super) const UNANCHORED_IDENTITY_WEIGHT: i32 = 5;

/// Notes a signature in any slice that does not chain to an Apple anchor.
/// Runs only when some slice carries a real (non-ad-hoc) identity.
pub struct UnanchoredIdentityRule;

impl Default for UnanchoredIdentityRule {
    fn default() -> Self {
        UnanchoredIdentityRule
    }
}

impl Rule for UnanchoredIdentityRule {
    fn id(&self) -> &'static str {
        "unanchored-signing-identity"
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
        let native = run_codesign_dv(ctx)?;
        if !unanchored_fires(ctx, native)? {
            return Ok(None);
        }
        Ok(Some(MatchedSignal {
            id: "unanchored-signing-identity".to_string(),
            weight: UNANCHORED_IDENTITY_WEIGHT,
            description:
                "binary carries a signature that does not chain to an Apple anchor (self-signed, private CA, or a mixed-signer slice)"
                    .to_string(),
            category: SignalCategory::ProvenanceConcern,
        }))
    }

    /// As for `AdHocSignedRule`.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}
