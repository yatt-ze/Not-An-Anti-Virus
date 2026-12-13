//! How a Mach-O is signed: parser-only for container members, `codesign -dv`
//! for files.

use crate::engine::context::ScanContext;
use crate::rules::helpers::codesign_dv::{run_codesign_dv, slice_status, DvStatus};

/// The weakest signing a member's slices show. Linker-signed is not listed:
/// it scores nothing, as for a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberSigning {
    /// Some slice has no signature.
    Unsigned,
    /// No slice is unsigned, and some slice is hand-signed ad-hoc.
    AdHocManual,
}

/// How a Mach-O held only as bytes (a container member) is signed, from the
/// parser alone: `codesign` cannot run on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MemberSignature {
    pub(crate) signing: Option<MemberSigning>,
    /// Some slice carries a real (CMS) signature, which only `codesign` can
    /// verify, or could not be classified.
    pub(crate) unverified: bool,
}

/// [`MemberSignature`] of a parsed member. Unlike the file rules, every
/// slice counts: there is no native slice to prefer.
pub(crate) fn member_signature(scan: &crate::formats::macho::MachOScan) -> MemberSignature {
    let statuses: Vec<Option<DvStatus>> = scan.images.iter().map(slice_status).collect();
    let any = |status| statuses.contains(&Some(status));
    let signing = if any(DvStatus::Unsigned) {
        Some(MemberSigning::Unsigned)
    } else if any(DvStatus::AdHocManual) {
        Some(MemberSigning::AdHocManual)
    } else {
        None
    };
    let unverified = statuses.is_empty()
        || scan.skipped_slices > 0
        || statuses
            .iter()
            .any(|s| matches!(s, None | Some(DvStatus::Signed)));
    MemberSignature {
        signing,
        unverified,
    }
}

/// Whether `codesign -dv` (memoized, shared with the signing rules) reads a
/// real signing identity. False for ad-hoc, unsigned, or an unreadable status.
pub(crate) fn has_signing_identity(ctx: &ScanContext) -> bool {
    matches!(run_codesign_dv(ctx), Ok(DvStatus::Signed))
}
