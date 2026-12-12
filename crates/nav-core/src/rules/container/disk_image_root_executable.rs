//! A Mach-O executable loose at the top level of a disk image volume (§5.2, §6.2).

use crate::engine::context::ScanContext;
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::member_signature::has_signing_identity;
use crate::rules::{Rule, RuleOutcome};

/// Weight for a Mach-O file at an image volume root with a real signature.
const ROOT_WEIGHT: i32 = 10;
/// Weight otherwise (ad-hoc, unsigned, or unreadable): reaches Notify alone,
/// never quarantine (§5.1).
pub(super) const ROOT_UNSIGNED_WEIGHT: i32 = 15;

const _: () = assert!(
    ROOT_UNSIGNED_WEIGHT >= crate::engine::scan::MEDIUM_SCORE_THRESHOLD
        && ROOT_UNSIGNED_WEIGHT < crate::engine::scan::HIGH_SCORE_THRESHOLD,
    "an unsigned root binary alone must reach Notify but not quarantine (#462)"
);

/// Fires on a regular Mach-O file (thin or fat) directly in a mounted disk
/// image volume, where a legitimate image holds an `.app`. One signal: weight
/// 10 when `codesign` reads a real signing identity, else 15. An unreadable
/// signature scores 15, since the file's author can force one. Needs
/// [`ScanContext::image_root`], so it never fires outside `navctl`'s image
/// mounts; elsewhere it reports no match, not a gap.
pub struct DiskImageRootRule;

impl Rule for DiskImageRootRule {
    fn id(&self) -> &'static str {
        "disk-image-root-executable"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::ProvenanceConcern
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if !ctx.image_root {
            return Ok(None);
        }
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        if !ctx.macho().is_macho {
            return Ok(None);
        }
        Ok(Some(signal(has_signing_identity(ctx))))
    }

    /// `ctx.macho()` reads slices from the file, and `codesign` the whole file.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}

/// The signal for a root binary; `signed` means a real signing identity.
pub(super) fn signal(signed: bool) -> MatchedSignal {
    let (weight, case) = if signed {
        (ROOT_WEIGHT, "signed")
    } else {
        (
            ROOT_UNSIGNED_WEIGHT,
            "ad-hoc signed, unsigned or unreadable",
        )
    };
    MatchedSignal {
        id: "disk-image-root-executable".to_string(),
        weight,
        description: format!(
            "executable at the disk image root instead of in an app bundle ({case})"
        ),
        category: SignalCategory::ProvenanceConcern,
    }
}
