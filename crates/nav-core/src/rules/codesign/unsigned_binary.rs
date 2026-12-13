use super::*;
use crate::model::{MatchedSignal, SignalCategory};

/// Weight for a binary with no code signature: small and generic (§5.1).
/// `zip-member-unsigned` gives a member the same.
pub(crate) const UNSIGNED_WEIGHT: i32 = 4;
pub(crate) const UNSIGNED_DESCRIPTION: &str = "binary is not code-signed";

pub struct UnsignedBinaryRule;

impl Default for UnsignedBinaryRule {
    fn default() -> Self {
        UnsignedBinaryRule
    }
}

impl Rule for UnsignedBinaryRule {
    fn id(&self) -> &'static str {
        "unsigned-binary"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::ProvenanceConcern
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        // Signing is a property of a file on disk; container-extracted content
        // has none, and its `ctx.path` is a label this crate invented.
        if !ctx.is_file_backed() {
            return Err(RuleOutcome::NotApplicable);
        }
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }

        // `codesign -dv` says "not signed at all" for anything it doesn't
        // recognize (text, tarball, `.pkg` — whose xar signature it can't
        // read), so gate on `ctx.macho()` first or the rule calls a README
        // an unsigned binary (§10/§11.8).
        if !ctx.macho().is_macho {
            return Ok(None);
        }

        if run_codesign_dv(ctx)? == DvStatus::Unsigned {
            Ok(Some(MatchedSignal {
                id: "unsigned-binary".to_string(),
                weight: UNSIGNED_WEIGHT,
                description: UNSIGNED_DESCRIPTION.to_string(),
                category: SignalCategory::ProvenanceConcern,
            }))
        } else {
            Ok(None) // signed (ad-hoc or real) — other rules' concern
        }
    }

    /// `ctx.macho()` is only consulted for the Mach-O gate; the verdict
    /// itself comes from `codesign` run on the whole file.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}
