use super::*;
use crate::model::{MatchedSignal, SignalCategory};

/// Weight for a signature that fails verification. Corroboration-only (§5.1, §5.2).
pub(super) const INVALID_SIGNATURE_WEIGHT: i32 = 5;

/// Notes a binary that carries a signature (ad-hoc or real) that fails
/// verification in some slice: code patched after signing, or a corrupt
/// signature blob.
pub struct InvalidSignatureRule;

impl Default for InvalidSignatureRule {
    fn default() -> Self {
        InvalidSignatureRule
    }
}

impl Rule for InvalidSignatureRule {
    fn id(&self) -> &'static str {
        "invalid-code-signature"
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
        if run_codesign_dv(ctx)? == DvStatus::Unsigned {
            return Ok(None);
        }

        match run_signer_check(ctx)? {
            SignerCheck::Invalid => Ok(Some(MatchedSignal {
                id: "invalid-code-signature".to_string(),
                weight: INVALID_SIGNATURE_WEIGHT,
                description:
                    "binary's code signature does not verify (modified after signing, corrupt, or its certificate chain is not trusted)"
                        .to_string(),
                category: SignalCategory::ProvenanceConcern,
            })),
            SignerCheck::Anchored | SignerCheck::Unanchored => Ok(None),
            // A universal build often leaves one slice unsigned. With one
            // signed slice, the native one (`-dv` saw it), `codesign` reports
            // that slice's failure ahead of the unsigned one; with more, it
            // may stop before checking them all.
            SignerCheck::UnsignedSlice if is_one_signed_slice_beside_unsigned(ctx) => Ok(None),
            SignerCheck::UnsignedSlice => Err(RuleOutcome::NotApplicable),
        }
    }

    /// As for `AdHocSignedRule`.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}
