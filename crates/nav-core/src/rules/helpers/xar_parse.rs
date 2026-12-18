//! Allowance-aware xar parsing shared by the package and code-signing rules.

use crate::engine::context::ScanContext;
use crate::formats::xar;

/// [`xar::parse`] with the TOC capped at `ctx`'s allowance, its inflate
/// work charged to `ctx`.
pub(crate) fn parse_within(
    ctx: &ScanContext,
    content: &[u8],
    limits: &xar::XarLimits,
) -> Option<xar::XarArchive> {
    let (max_toc_bytes, lowered) = ctx.decode_cap(limits.max_toc_bytes);
    let limits = xar::XarLimits {
        max_toc_bytes,
        ..*limits
    };
    let archive = xar::parse(content, &limits)?;
    ctx.add_decoded(archive.toc_bytes);
    if lowered && !archive.is_complete() {
        ctx.note_allowance_hit();
    }
    Some(archive)
}
