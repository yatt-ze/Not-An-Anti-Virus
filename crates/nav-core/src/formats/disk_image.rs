//! Disk-image format detection by magic (§6.2).

use std::io;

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

/// [`IMAGE_FORMATS`] probed against a source of `len` bytes; `read_at`
/// returns `None` when an in-range read fails.
pub(crate) fn probe_format(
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

/// The disk-image format of the open `file`, as the `uninspected-container`
/// rule detects it, or `None` if it is not one. Errors if a probe cannot be
/// read.
pub fn format_of_file(file: &std::fs::File) -> io::Result<Option<&'static str>> {
    use std::os::unix::fs::FileExt;
    let len = file.metadata()?.len();
    let mut err = None;
    let found = probe_format(len, |offset, n| {
        let mut buf = vec![0u8; n];
        match file.read_exact_at(&mut buf, offset) {
            Ok(()) => Some(buf),
            Err(e) => {
                err = Some(e);
                None
            }
        }
    });
    match (found, err) {
        (Some(format), _) => Ok(format),
        (None, Some(e)) => Err(e),
        (None, None) => Err(io::Error::other("disk-image probe failed")),
    }
}
