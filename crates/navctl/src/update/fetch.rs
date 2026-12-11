//! Network side of `update`: curl, the release URL and the latest version.

use std::process::{Command, Stdio};

use crate::lifecycle::Failure;

use super::ctx::Ctx;
use super::{parse_version, REPO, SCRIPT_URL};

const CURL: &str = "/usr/bin/curl";
pub(super) const ARCHIVE_MAX: u64 = 256 * 1024 * 1024;
pub(super) const SUMS_MAX: u64 = 1024 * 1024;

/// Download base for `version`, and the curl `--proto` allowing it.
pub(super) fn release_base(version: &str) -> (String, &'static str) {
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
pub(super) fn curl(args: &[&str], proto: &str) -> Result<Vec<u8>, ()> {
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
