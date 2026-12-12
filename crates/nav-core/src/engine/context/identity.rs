//! `ObjectIdentity` and the boot-volume SIP check, both taken from an opened file.

use std::path::Path;
#[cfg(target_os = "macos")]
use std::sync::OnceLock;

/// A best-effort stable identity for a file on disk, captured at load so an
/// external check (codesign/spctl), which must run by path, can confirm the
/// path still names the object read (§11.7). The re-check runs *after* the
/// tool, so it narrows, not closes, that window. ctime catches an in-place
/// rewrite with mtime restored and a rename swap-and-back (#380), down to the
/// filesystem's timestamp granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectIdentity {
    pub dev: u64,
    pub inode: u64,
    pub size: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub ctime_secs: i64,
    pub ctime_nanos: i64,
}

impl ObjectIdentity {
    /// Snapshot the identity of the file at `path`, or `None` if it can't be
    /// stat'd (missing, permission, race).
    pub fn of_path(path: &Path) -> Option<Self> {
        Some(Self::from_metadata(&std::fs::metadata(path).ok()?))
    }

    pub(super) fn from_metadata(md: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: md.dev(),
            inode: md.ino(),
            size: md.size(),
            mtime_secs: md.mtime(),
            mtime_nanos: md.mtime_nsec(),
            ctime_secs: md.ctime(),
            ctime_nanos: md.ctime_nsec(),
        }
    }
}

/// Whether an opened file carries `SF_RESTRICTED` (SIP-protected) and lives
/// on the same volume as `/`: a foreign volume's flags prove nothing.
#[cfg(target_os = "macos")]
pub(super) fn restricted_on_boot_volume(md: &std::fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    const SF_RESTRICTED: u32 = 0x0008_0000;
    static ROOT_DEV: OnceLock<Option<u64>> = OnceLock::new();
    md.st_flags() & SF_RESTRICTED != 0
        && *ROOT_DEV.get_or_init(|| std::fs::metadata("/").ok().map(|m| m.st_dev()))
            == Some(md.st_dev())
}

#[cfg(not(target_os = "macos"))]
pub(super) fn restricted_on_boot_volume(_md: &std::fs::Metadata) -> bool {
    false
}
