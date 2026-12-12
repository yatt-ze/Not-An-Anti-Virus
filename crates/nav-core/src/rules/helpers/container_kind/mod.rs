//! What kind of container a file is: disk-image probing, ZIP detection, and
//! the reasons a container member is left unread (§6.2).

use crate::engine::context::ScanContext;
use crate::formats::{xar, zip};

/// Start of a disk-image `uninspected-container` description.
pub(crate) const DISK_IMAGE_PREFIX: &str = "disk image (";

/// Format name of an encrypted disk image.
pub(crate) const ENCRYPTED: &str = "encrypted";

/// Where a disk-image magic sits.
#[derive(Clone, Copy)]
pub(crate) enum Anchor {
    Start(u64),
    /// Offset back from the end of the file.
    End(u64),
}

/// Mountable disk-image formats and their magics, probed in order. UDIF's
/// 4-byte `koly` is deliberately not version-checked; HFS+/HFSX include the
/// version word because the bare signature false-matches other files. An
/// encrypted image's `koly` is inside the ciphertext; `hdiutil` writes only
/// the v2 `encrcdsa` header.
pub(crate) const IMAGE_FORMATS: &[(&str, Anchor, &[u8])] = &[
    ("UDIF", Anchor::End(512), b"koly"),
    (ENCRYPTED, Anchor::Start(0), b"encrcdsa"),
    ("sparse", Anchor::Start(0), b"sprs"),
    ("raw GPT", Anchor::Start(512), b"EFI PART"),
    ("raw APFS", Anchor::Start(32), b"NXSB"),
    ("raw HFS+", Anchor::Start(1024), b"H+\x00\x04"),
    ("raw HFS+", Anchor::Start(1024), b"HX\x00\x05"),
    ("ISO 9660", Anchor::Start(0x8001), b"CD001"),
];

/// The disk-image format of `ctx`. Outer `None`: length unknown or an
/// in-range probe could not be read. Inner `None`: not a disk image. A probe
/// that falls outside the file is "not this format", not a read failure.
pub(crate) fn disk_image_format(ctx: &ScanContext) -> Option<Option<&'static str>> {
    probe_image_format(ctx.file_len?, |offset, len| ctx.read_at(offset, len))
}

/// [`IMAGE_FORMATS`] probed against a source of `len` bytes; `read_at`
/// returns `None` when an in-range read fails.
pub(crate) fn probe_image_format(
    len: u64,
    mut read_at: impl FnMut(u64, usize) -> Option<Vec<u8>>,
) -> Option<Option<&'static str>> {
    for &(name, anchor, magic) in IMAGE_FORMATS {
        let offset = match anchor {
            Anchor::Start(o) => o,
            Anchor::End(back) => match len.checked_sub(back) {
                Some(o) => o,
                None => continue,
            },
        };
        if offset.saturating_add(magic.len() as u64) > len {
            continue;
        }
        if read_at(offset, magic.len())? == magic {
            return Some(Some(name));
        }
    }
    Some(None)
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
