//! A Mach-O executable loose at the top level of a disk image volume (§5.2, §6.2).

use super::codesign::unsigned_or_adhoc;
use super::{Rule, RuleOutcome};
use crate::context::ScanContext;
use crate::model::{MatchedSignal, SignalCategory};

/// Weight for a Mach-O file at an image volume root.
const ROOT_WEIGHT: i32 = 10;
/// Weight when that file is also ad-hoc signed or unsigned: reaches Notify
/// alone, never quarantine (§5.1).
const ROOT_UNSIGNED_WEIGHT: i32 = 15;

const _: () = assert!(
    ROOT_UNSIGNED_WEIGHT >= crate::scan::MEDIUM_SCORE_THRESHOLD
        && ROOT_UNSIGNED_WEIGHT < crate::scan::HIGH_SCORE_THRESHOLD,
    "an unsigned root binary alone must reach Notify but not quarantine (#462)"
);

/// Fires on a regular Mach-O file (thin or fat) directly in a mounted disk
/// image volume, where a legitimate image holds an `.app`. One signal: weight
/// 10, or 15 when `codesign` reports the file ad-hoc signed or unsigned. A
/// signing state that could not be read counts as signed. Needs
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
        Ok(Some(signal(unsigned_or_adhoc(ctx))))
    }

    /// `ctx.macho()` reads slices from the file, and `codesign` the whole file.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}

/// The signal for a root binary; `unsigned` is `None` if signing is unknown.
fn signal(unsigned: Option<bool>) -> MatchedSignal {
    let (weight, case) = if unsigned == Some(true) {
        (ROOT_UNSIGNED_WEIGHT, "ad-hoc signed or unsigned")
    } else {
        (ROOT_WEIGHT, "signed or signing not checked")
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::write_temp_file;

    /// A 64-bit thin Mach-O header, enough for the parser to accept.
    const MACHO: &[u8] = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01\x03\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

    fn at(root: bool, body: &[u8]) -> ScanContext {
        let path = write_temp_file("image-root", body);
        let ctx = ScanContext::load(&path);
        let _ = std::fs::remove_file(&path);
        ScanContext {
            image_root: root,
            ..ctx
        }
    }

    #[test]
    fn outside_an_image() {
        assert!(matches!(
            DiskImageRootRule.evaluate(&at(false, MACHO)),
            Ok(None)
        ));
    }

    #[test]
    fn root_binary_fires() {
        let s = DiskImageRootRule
            .evaluate(&at(true, MACHO))
            .unwrap()
            .expect("a Mach-O at a volume root matches");
        assert!([ROOT_WEIGHT, ROOT_UNSIGNED_WEIGHT].contains(&s.weight));
        assert_eq!(s.category, SignalCategory::ProvenanceConcern);
    }

    #[test]
    fn root_script_is_not_macho() {
        let ctx = at(true, b"#!/bin/sh\necho hi\n");
        assert!(matches!(DiskImageRootRule.evaluate(&ctx), Ok(None)));
    }

    #[test]
    fn weight_by_signing() {
        assert_eq!(signal(Some(true)).weight, 15);
        assert_eq!(signal(Some(false)).weight, 10);
        assert_eq!(signal(None).weight, 10);
        assert!(signal(Some(true))
            .description
            .contains("ad-hoc signed or unsigned"));
    }
}
