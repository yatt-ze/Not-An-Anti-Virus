//! Unpacking the download and writing the receipt and new files into place.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde::Serialize;

use crate::fsutil::{create_private_dir, write_new_file};
use crate::lifecycle::{denied, io_text, san, sha256_file, Failure};

use super::channel::Channel;
use super::ctx::{Ctx, Managed};
use super::leftovers::{RECEIPT_TMP_PREFIX, SCRATCH_PREFIX};
use super::quiet;
use super::verify::{bad_download, reported_version};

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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) channel: Option<&'a str>,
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
        create_private_dir(&p)?;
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
    let list = quiet(TAR).arg("-tzf").arg(archive).output();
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
    let ok = quiet(TAR)
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(stage)
        .arg("navctl")
        .stdout(Stdio::null())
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

/// Creates the staging directory in `dir`, with the failure `update` shows
/// when it cannot.
pub(super) fn make_scratch(ctx: &Ctx, dir: &Path) -> Result<Scratch, Failure> {
    Scratch::create(dir).map_err(|e| {
        let next = if denied(&e) {
            format!(
                "Nothing was changed. Fix the permissions on {}, then run:",
                ctx.who.show(dir)
            )
        } else {
            "Nothing was changed. Fix that, then run:".into()
        };
        Failure::new(
            format!(
                "cannot write to {}: {}",
                ctx.who.show(dir),
                san(&io_text(&e))
            ),
            next,
        )
        .cmd(ctx.rerun(false))
    })
}

/// Unpacks the archive under `scratch/stage`, checks the binary reports
/// `navctl {latest}`, and returns its path and SHA-256. Nothing outside
/// `scratch` is touched.
pub(super) fn stage_binary(
    archive: &Path,
    scratch: &Path,
    asset: &str,
    latest: &str,
) -> Result<(PathBuf, String), Failure> {
    let staged = extract(archive, &scratch.join("stage"), asset)?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).map_err(|e| {
        Failure::new(
            format!("could not prepare the download: {}", san(&io_text(&e))),
            "Nothing was changed.",
        )
    })?;
    let reported = reported_version(&staged);
    if reported.as_deref() != Some(&format!("navctl {latest}")) {
        return Err(match reported {
            Some(got) => bad_download(format!(
                "downloaded navctl reports '{}', expected 'navctl {latest}'",
                san(&got)
            )),
            None => Failure::new("the downloaded navctl does not run", "Nothing was changed."),
        });
    }
    let sha = sha256_file(&staged).map_err(|e| {
        Failure::new(
            format!("could not read the download: {}", san(&io_text(&e))),
            "Nothing was changed.",
        )
    })?;
    Ok((staged, sha))
}

/// Writes `text` to a staged file beside the receipt, removed again on
/// failure, and returns its path; renaming it over the receipt commits it.
pub(super) fn stage_receipt(ctx: &Ctx, text: &str) -> Result<PathBuf, Failure> {
    let receipt_path = ctx.who.receipt_path();
    let receipt_tmp =
        receipt_path.with_file_name(format!("{RECEIPT_TMP_PREFIX}{}", std::process::id()));
    write_new_file(&receipt_tmp, text.as_bytes(), None).map_err(|e| {
        let _ = fs::remove_file(&receipt_tmp);
        let shown = ctx.who.show(receipt_path.parent().unwrap_or(&receipt_path));
        let next = if denied(&e) {
            format!("Nothing was changed. Fix the permissions on {shown}, then run:")
        } else {
            "Nothing was changed. Fix that, then run:".into()
        };
        Failure::new(
            format!("cannot write the install receipt: {}", san(&io_text(&e))),
            next,
        )
        .cmd(ctx.rerun(false))
    })?;
    Ok(receipt_tmp)
}

/// The receipt for this install at `version` with `sha` and `channel`; the
/// target and `path_edit` are carried over.
fn receipt_text(
    ctx: &Ctx,
    managed: &Managed,
    version: &str,
    sha: &str,
    channel: Channel,
) -> String {
    let binary_path = ctx.exe.to_string_lossy();
    render_receipt(&ReceiptOut {
        schema: 1,
        version,
        target: managed.target,
        binary_path: &binary_path,
        binary_sha256: sha,
        channel: channel.recorded(),
        path_edit: managed.receipt.path_edit.as_deref(),
    })
}

/// Rewrites only the receipt, for a channel change with nothing to install:
/// the running `version` and the recorded hash stay. Staged, then renamed.
pub(super) fn switch_receipt(
    ctx: &Ctx,
    managed: &Managed,
    version: &str,
    channel: Channel,
) -> Result<(), Failure> {
    let sha = &managed.receipt.binary_sha256;
    let tmp = stage_receipt(ctx, &receipt_text(ctx, managed, version, sha, channel))?;
    fs::rename(&tmp, ctx.who.receipt_path()).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        Failure::new(
            format!("could not write the install receipt: {}", san(&io_text(&e))),
            "Nothing was changed. Fix that, then run:",
        )
        .cmd(ctx.rerun(false))
    })
}

/// Swaps `staged` in for the running binary and rewrites the receipt last,
/// keeping the old binary in `scratch` until the receipt is in place; on a
/// failed receipt rename the old binary is put back.
pub(super) fn replace_binary(
    ctx: &Ctx,
    managed: &Managed,
    latest: &str,
    channel: Channel,
    staged: &Path,
    sha: &str,
    scratch: &Path,
) -> Result<(), Failure> {
    let exe = &ctx.exe;
    let dir = exe.parent().unwrap_or(exe);
    // The new receipt is staged first so that nothing after the binary
    // rename can fail for want of space or permission.
    let receipt_path = ctx.who.receipt_path();
    let text = receipt_text(ctx, managed, latest, sha, channel);
    let receipt_tmp = stage_receipt(ctx, &text)?;
    let drop_tmp = |_: &Failure| {
        let _ = fs::remove_file(&receipt_tmp);
    };

    // Keep the old binary reachable until the receipt is in place.
    let backup = scratch.join("old");
    if let Err(e) = fs::hard_link(exe, &backup).or_else(|_| fs::copy(exe, &backup).map(|_| ())) {
        let f = Failure::new(
            format!(
                "could not back up the current navctl: {}",
                san(&io_text(&e))
            ),
            "Nothing was changed. Fix that, then run:",
        )
        .cmd(ctx.rerun(false));
        drop_tmp(&f);
        return Err(f);
    }
    if let Err(e) = fs::rename(staged, exe) {
        let next = if denied(&e) {
            format!(
                "Nothing was changed. Fix the permissions on {}, then run:",
                ctx.who.show(dir)
            )
        } else {
            "Nothing was changed. Fix that, then run:".into()
        };
        let f = Failure::new(
            format!(
                "could not replace {}: {}",
                ctx.who.show(exe),
                san(&io_text(&e))
            ),
            next,
        )
        .cmd(ctx.rerun(false));
        drop_tmp(&f);
        return Err(f);
    }
    if let Err(e) = fs::rename(&receipt_tmp, &receipt_path) {
        let _ = fs::remove_file(&receipt_tmp);
        let restored = fs::rename(&backup, exe).is_ok();
        let msg = format!("could not write the install receipt: {}", san(&io_text(&e)));
        return Err(if restored {
            Failure::new(msg, "The old navctl was restored. Fix that, then run:")
                .cmd(ctx.rerun(false))
        } else {
            Failure::new(
                msg,
                "The new navctl is in place but the receipt is stale. Reinstall with:",
            )
            .cmd(ctx.reinstall_cmd())
        });
    }
    Ok(())
}
