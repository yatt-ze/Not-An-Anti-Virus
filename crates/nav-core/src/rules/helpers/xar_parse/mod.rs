//! Allowance-aware xar parsing shared by the package and code-signing rules.

use std::borrow::Cow;

use crate::engine::context::ScanContext;
use crate::formats::xar;

/// [`xar::parse`] of `ctx`'s own content with the TOC's inflate work capped
/// at `ctx`'s allowance and charged to `ctx`. At the default `limits`
/// the parse is made and charged once per scan and later calls share it
/// (§11.12); other limits parse and charge afresh every call.
///
/// `content` must be `ctx.content`: the cache is not keyed on it.
pub(crate) fn parse_within<'c>(
    ctx: &'c ScanContext,
    content: &[u8],
    limits: &xar::XarLimits,
) -> Option<Cow<'c, xar::XarArchive>> {
    if *limits == xar::XarLimits::default() {
        debug_assert!(
            ctx.content
                .as_deref()
                .is_some_and(|c| std::ptr::eq(c, content)),
            "parse_within caches ctx's own content only"
        );
        return ctx
            .xar_cache
            .get_or_init(|| parse_charged(ctx, content, limits))
            .as_ref()
            .map(Cow::Borrowed);
    }
    parse_charged(ctx, content, limits).map(Cow::Owned)
}

fn parse_charged(
    ctx: &ScanContext,
    content: &[u8],
    limits: &xar::XarLimits,
) -> Option<xar::XarArchive> {
    // One allowance read for both caps.
    let (left, _) = ctx.decode_cap(usize::MAX);
    let (max_toc_bytes, lowered) = (limits.max_toc_bytes.min(left), left < limits.max_toc_bytes);
    let limits = xar::XarLimits {
        max_toc_bytes,
        ..*limits
    };
    let (archive, work_capped) = xar::parse_metered(content, &limits, left)?;
    ctx.add_decoded(archive.toc_bytes);
    if (lowered || work_capped) && !archive.is_complete() {
        ctx.note_allowance_hit();
    }
    Some(archive)
}

#[cfg(test)]
mod tests;
