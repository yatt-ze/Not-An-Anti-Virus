//! Unpacking the download and writing the receipt and new files into place.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;

use crate::lifecycle::{io_text, san, Failure};

use super::leftovers::SCRATCH_PREFIX;
use super::verify::bad_download;

const TAR: &str = "/usr/bin/tar";

/// The receipt as `install.sh` writes it: this field order and
/// `to_string_pretty` layout are a contract (§13).
#[derive(Serialize)]
pub(super) struct ReceiptOut<'a> {
    pub(super) schema: u32,
    pub(super) version: &'a str,
    pub(super) target: &'a str,
    pub(super) binary_path: &'a str,
    pub(super) binary_sha256: &'a str,
    pub(super) path_edit: Option<&'a str>,
}

/// The receipt file's exact bytes.
pub(super) fn render_receipt(r: &ReceiptOut) -> String {
    let mut s = serde_json::to_string_pretty(r).unwrap_or_default();
    s.push('\n');
    s
}

/// A temp directory inside the binary's own directory (same filesystem, so
/// the final rename is atomic), removed on drop.
pub(super) struct Scratch(pub(super) PathBuf);

impl Scratch {
    pub(super) fn create(dir: &Path) -> std::io::Result<Scratch> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let p = dir.join(format!("{SCRATCH_PREFIX}{}.{nanos}", std::process::id()));
        let mut b = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&p)?;
        Ok(Scratch(p))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Unpacks `navctl` from the archive into `stage` and returns its path.
pub(super) fn extract(archive: &Path, stage: &Path, asset: &str) -> Result<PathBuf, Failure> {
    let list = Command::new(TAR)
        .arg("-tzf")
        .arg(archive)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    match list {
        Ok(o) if o.status.success() && o.stdout.trim_ascii_end() == b"navctl" => {}
        _ => return Err(bad_download(format!("unexpected contents in {asset}"))),
    }
    fs::create_dir(stage).map_err(|e| {
        Failure::new(
            format!("could not extract {asset}: {}", san(&io_text(&e))),
            "Nothing was changed.",
        )
    })?;
    let ok = Command::new(TAR)
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(stage)
        .arg("navctl")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        return Err(Failure::new(
            format!("could not extract {asset}"),
            "Nothing was changed.",
        ));
    }
    let bin = stage.join("navctl");
    match fs::symlink_metadata(&bin) {
        Ok(m) if m.file_type().is_file() => Ok(bin),
        _ => Err(bad_download(format!(
            "navctl in {asset} is not a regular file"
        ))),
    }
}

/// Writes `data` to `path` through a new file with mode 0600; the caller
/// renames it into place.
pub(super) fn write_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}
