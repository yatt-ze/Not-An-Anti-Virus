//! Cloning the image file into the run directory.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// Under a run directory: the clone's file stem.
const CLONE_STEM: &str = "image";

/// Clones `file` into `run` as `image[.ext]`, keeping `label`'s extension
/// for hdiutil. Never copies: an image on another volume is not mounted.
pub(super) fn clone_into(file: &File, label: &Path, run: &Path) -> Result<PathBuf, String> {
    let name = match label.extension().and_then(OsStr::to_str) {
        Some(ext) if ext.len() <= 32 && !ext.contains('/') => format!("{CLONE_STEM}.{ext}"),
        _ => CLONE_STEM.to_string(),
    };
    match clone_file(file, run, &name) {
        Ok(()) => Ok(run.join(name)),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => Err(
            "image is on a different volume from the scratch directory and is not copied".into(),
        ),
        Err(e) if e.raw_os_error() == Some(libc::ENOTSUP) => {
            Err("the image's filesystem does not support cloning; image not copied".into())
        }
        Err(e) => Err(format!("could not clone the image: {e}")),
    }
}

#[cfg(target_os = "macos")]
fn clone_file(file: &File, dir: &Path, name: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // <sys/clonefile.h>; not in the libc crate.
    const CLONE_NOFOLLOW: u32 = 0x0001;
    const CLONE_NOOWNERCOPY: u32 = 0x0002;
    let dir = File::open(dir)?;
    let name = std::ffi::CString::new(name).map_err(io::Error::other)?;
    // SAFETY: both descriptors are open for the call and `name` is a valid
    // NUL-terminated string.
    let r = unsafe {
        libc::fclonefileat(
            file.as_raw_fd(),
            dir.as_raw_fd(),
            name.as_ptr(),
            CLONE_NOFOLLOW | CLONE_NOOWNERCOPY,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Clears the user immutable and append-only flags on `file`, which we
/// own, keeping every other flag (`UF_COMPRESSED` must stay).
#[cfg(target_os = "macos")]
pub(super) fn clear_flags(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::macos::fs::MetadataExt;
    let blocking = libc::UF_IMMUTABLE | libc::UF_APPEND;
    let flags = file.metadata()?.st_flags();
    if flags & blocking == 0 {
        return Ok(());
    }
    // SAFETY: fchflags on a descriptor we own.
    if unsafe { libc::fchflags(file.as_raw_fd(), flags & !blocking) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
pub(super) fn clear_flags(_: &File) -> io::Result<()> {
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn clone_file(_: &File, _: &Path, _: &str) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
