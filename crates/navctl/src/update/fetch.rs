//! Network side of `update`: curl, the release URL and the latest version.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::lifecycle::Failure;
use crate::ui::Ui;

use super::ctx::Ctx;
use super::{parse_version, REPO, SCRIPT_URL};

const CURL: &str = "/usr/bin/curl";
const ARCHIVE_MAX: u64 = 256 * 1024 * 1024;
const SUMS_MAX: u64 = 1024 * 1024;

/// Download base for `version`, and the curl `--proto` allowing it.
fn release_base(version: &str) -> (String, &'static str) {
    #[cfg(debug_assertions)]
    if let Ok(b) = std::env::var("NAV_TEST_RELEASE_BASE") {
        return (b, "=https,file");
    }
    (
        format!("https://github.com/{REPO}/releases/download/v{version}"),
        "=https",
    )
}

/// Runs curl by absolute path, ignoring `.curlrc`; `Err` carries nothing
/// worth showing, since curl's own text is for terminals.
fn curl(args: &[&str], proto: &str) -> Result<Vec<u8>, ()> {
    let out = Command::new(CURL)
        .args(["-q", "--proto", proto, "--tlsv1.2", "-fsSL"])
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| ())?;
    out.status.success().then_some(out.stdout).ok_or(())
}

/// The newest published version, from the `releases/latest` redirect.
pub(super) fn latest_version(ctx: &Ctx, check: bool) -> Result<String, Failure> {
    #[cfg(debug_assertions)]
    if let Ok(v) = std::env::var("NAV_TEST_LATEST") {
        return Ok(v);
    }
    let url = format!("https://github.com/{REPO}/releases/latest");
    let out = curl(
        &[
            "--connect-timeout",
            "20",
            "--max-time",
            "60",
            "-I",
            "-o",
            "/dev/null",
            "-w",
            "%{url_effective}",
            &url,
        ],
        "=https",
    )
    .map_err(|()| {
        Failure::new(
            "could not look up the latest release",
            "Nothing was changed. Check your connection, then run:",
        )
        .cmd(ctx.rerun(check))
    })?;
    let url = String::from_utf8_lossy(&out).into_owned();
    let tag = url.rsplit('/').next().unwrap_or("");
    let ver = tag.strip_prefix('v').unwrap_or(tag);
    if parse_version(ver).is_none() {
        return Err(Failure::new(
            "unexpected latest-release URL",
            "Nothing was changed. Install a specific version with:",
        )
        .cmd(format!("curl -fsSL {SCRIPT_URL} | NAV_VERSION=X.Y.Z sh")));
    }
    Ok(ver.to_string())
}

/// Downloads `asset` and `SHA256SUMS` for `latest` into `dir`, returning
/// their paths in that order.
pub(super) fn download_release(
    ctx: &Ctx,
    ui: &Ui,
    dir: &Path,
    asset: &str,
    latest: &str,
) -> Result<(PathBuf, PathBuf), Failure> {
    let (base, proto) = release_base(latest);
    let archive = dir.join(asset);
    let sums = dir.join("SHA256SUMS");
    let fetch = |name: &str, dest: &Path, max: u64| {
        let max = max.to_string();
        curl(
            &[
                "--connect-timeout",
                "20",
                "--max-time",
                "900",
                "--max-filesize",
                &max,
                "-o",
                &dest.to_string_lossy(),
                &format!("{base}/{name}"),
            ],
            proto,
        )
        .map(|_| ())
        .map_err(|()| {
            Failure::new(
                format!("could not download {name}"),
                "Nothing was changed. Check your connection, then run:",
            )
            .cmd(ctx.rerun(false))
        })
    };
    fetch(asset, &archive, ARCHIVE_MAX)?;
    fetch("SHA256SUMS", &sums, SUMS_MAX)?;
    let size = fs::metadata(&archive).map_or(0, |m| m.len());
    ui.step(&format!(
        "Downloaded {}",
        Ui::paint(ui.out_color, "2", &format!("({:.1} MB)", size as f64 / 1e6))
    ));
    Ok((archive, sums))
}
