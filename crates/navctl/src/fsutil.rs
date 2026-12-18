//! Private files and directories the CLI creates (0600 / 0700).

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Creates directory `path` with mode 0700; errs if it already exists.
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}

/// Creates `path` exclusively with mode 0600, writes `data`, sets `mode`
/// if given, and syncs. The caller renames it into place and removes it on
/// error.
pub(crate) fn write_new_file(path: &Path, data: &[u8], mode: Option<u32>) -> io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    if let Some(mode) = mode {
        f.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    f.sync_all()
}
