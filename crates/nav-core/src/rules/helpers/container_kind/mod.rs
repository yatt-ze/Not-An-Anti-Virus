//! What kind of container a file is, read through a [`ScanContext`]: disk
//! image, ZIP, and the reasons a container member is left unread (§6.2).

use crate::engine::context::ScanContext;
use crate::formats::disk_image::probe_format;
use crate::formats::{xar, zip};

/// Start of a disk-image `uninspected-container` description.
pub(crate) const DISK_IMAGE_PREFIX: &str = "disk image (";

/// The disk-image format of `ctx`. Outer `None`: length unknown or an
/// in-range probe could not be read. Inner `None`: not a disk image. A probe
/// that falls outside the file is "not this format", not a read failure.
pub(crate) fn disk_image_format(ctx: &ScanContext) -> Option<Option<&'static str>> {
    probe_format(ctx.file_len?, |offset, len| ctx.read_at(offset, len))
}

/// Why `ctx`, as a member of another container, is not inspected: one reason
/// per kind nothing here reads (a disk image, an installer package). Empty
/// otherwise.
pub(crate) fn unread_container_reasons(ctx: &ScanContext) -> Vec<String> {
    let mut reasons = Vec::new();
    if let Some(Some(format)) = disk_image_format(ctx) {
        reasons.push(format!("{DISK_IMAGE_PREFIX}{format}) not inspected"));
    }
    if ctx.content.as_deref().is_some_and(xar::has_xar_magic) {
        reasons.push("installer package not inspected".to_string());
    }
    reasons
}

/// Whether `ctx` is ZIP-format ([`zip::is_zip_format`], read through the
/// file), memoized per scan. `None` if the length is unknown or a read
/// failed.
pub(crate) fn is_zip(ctx: &ScanContext) -> Option<bool> {
    *ctx.zip_format_cache
        .get_or_init(|| ctx.file_len.and_then(|_| zip::is_zip_format(ctx)))
}

#[cfg(test)]
mod tests;
