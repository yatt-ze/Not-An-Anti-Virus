use super::*;
use crate::model::{MatchedSignal, SignalCategory};

/// Weight for a binary carrying a hand-applied ad-hoc signature — no real
/// identity, but not as bare as `unsigned-binary`'s "no signature at all".
/// `zip-member-unsigned` gives a member the same.
pub(crate) const ADHOC_MANUAL_WEIGHT: i32 = 3;
pub(crate) const ADHOC_MANUAL_DESCRIPTION: &str =
    "binary carries a hand-applied ad-hoc signature (no identity)";

/// Notes a binary signed ad-hoc *by hand* (`codesign -s -`), as distinct
/// from the linker-applied ad-hoc signature every Apple Silicon binary
/// carries by default. The latter is scored nowhere — see `DvStatus`.
pub struct AdHocSignedRule;

impl Default for AdHocSignedRule {
    fn default() -> Self {
        AdHocSignedRule
    }
}

impl Rule for AdHocSignedRule {
    fn id(&self) -> &'static str {
        "adhoc-signed-binary"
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
        if !any_slice_is(ctx, native, DvStatus::AdHocManual) {
            return if has_unclassified_fat_slice(ctx, native) {
                Err(RuleOutcome::NotApplicable)
            } else {
                Ok(None)
            };
        }
        // One provenance signal per file: an unanchored finding replaces ad-hoc.
        if unanchored_fires(ctx, native) == Ok(true) {
            return Ok(None);
        }
        Ok(Some(MatchedSignal {
            id: "adhoc-signed-binary".to_string(),
            weight: ADHOC_MANUAL_WEIGHT,
            description: ADHOC_MANUAL_DESCRIPTION.to_string(),
            category: SignalCategory::ProvenanceConcern,
        }))
    }

    /// `codesign` reads the whole file, and `ctx.macho()` reads each slice
    /// from the file by offset, not from the held prefix.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}
