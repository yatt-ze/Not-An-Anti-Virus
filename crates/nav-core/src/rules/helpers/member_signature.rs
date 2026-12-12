//! How a Mach-O is signed: parser-only for container members, `codesign -dv`
//! for files.

use crate::engine::context::ScanContext;
use crate::rules::helpers::codesign_dv::{run_codesign_dv, slice_status, DvStatus};

/// Weight for a binary with no code signature: small and generic (§5.1).
pub(crate) const UNSIGNED_WEIGHT: i32 = 4;
pub(crate) const UNSIGNED_DESCRIPTION: &str = "binary is not code-signed";

/// Weight for a binary carrying a hand-applied ad-hoc signature — no real
/// identity, but not as bare as `unsigned-binary`'s "no signature at all".
pub(crate) const ADHOC_MANUAL_WEIGHT: i32 = 3;
pub(crate) const ADHOC_MANUAL_DESCRIPTION: &str =
    "binary carries a hand-applied ad-hoc signature (no identity)";

/// How a Mach-O held only as bytes (a container member) is signed, from the
/// parser alone: `codesign` cannot run on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MemberSignature {
    /// Some slice is unsigned, else hand-signed ad-hoc: the weight and
    /// wording `unsigned-binary` / `adhoc-signed-binary` give a file.
    /// Linker-signed scores nothing, as for a file.
    pub(crate) finding: Option<(i32, &'static str)>,
    /// Some slice carries a real (CMS) signature, which only `codesign` can
    /// verify, or could not be classified.
    pub(crate) unverified: bool,
}

/// [`MemberSignature`] of a parsed member. Unlike the file rules, every
/// slice counts: there is no native slice to prefer.
pub(crate) fn member_signature(scan: &crate::formats::macho::MachOScan) -> MemberSignature {
    let statuses: Vec<Option<DvStatus>> = scan.images.iter().map(slice_status).collect();
    let any = |status| statuses.contains(&Some(status));
    let finding = if any(DvStatus::Unsigned) {
        Some((UNSIGNED_WEIGHT, UNSIGNED_DESCRIPTION))
    } else if any(DvStatus::AdHocManual) {
        Some((ADHOC_MANUAL_WEIGHT, ADHOC_MANUAL_DESCRIPTION))
    } else {
        None
    };
    let unverified = statuses.is_empty()
        || scan.skipped_slices > 0
        || statuses
            .iter()
            .any(|s| matches!(s, None | Some(DvStatus::Signed)));
    MemberSignature {
        finding,
        unverified,
    }
}

/// Whether `codesign -dv` (memoized, shared with the signing rules) reads a
/// real signing identity. False for ad-hoc, unsigned, or an unreadable status.
pub(crate) fn has_signing_identity(ctx: &ScanContext) -> bool {
    matches!(run_codesign_dv(ctx), Ok(DvStatus::Signed))
}
