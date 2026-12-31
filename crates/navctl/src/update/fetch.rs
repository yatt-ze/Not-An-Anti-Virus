//! Network side of `update`: curl, the release URL and the latest version.

use std::fs;
use std::path::{Path, PathBuf};

use crate::lifecycle::Failure;
use crate::ui::Ui;

use super::channel::Channel;
use super::ctx::{pinned_cmd, Ctx};
use super::quiet;
use super::version::Version;
use super::REPO;

const CURL: &str = "/usr/bin/curl";
const ARCHIVE_MAX: u64 = 256 * 1024 * 1024;
const SUMS_MAX: u64 = 1024 * 1024;
const RELEASES_MAX: u64 = 4 * 1024 * 1024;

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
    let out = quiet(CURL)
        .args(["-q", "--proto", proto, "--tlsv1.2", "-fsSL"])
        .args(args)
        .output()
        .map_err(|_| ())?;
    out.status.success().then_some(out.stdout).ok_or(())
}

/// The channel's offered version, as the original string and parsed.
pub(super) type Offer = (String, Version);

/// The newest version on `channel`.
pub(super) fn latest_version(ctx: &Ctx, check: bool, channel: Channel) -> Result<Offer, Failure> {
    match channel {
        Channel::Stable => latest_stable(ctx, check),
        Channel::Nightly => latest_nightly(ctx, check),
    }
}

/// `s` as an offered stable version; a nightly or other shape is refused.
fn stable_offer(s: &str) -> Option<Offer> {
    let v = Version::parse(s).filter(|v| !v.is_nightly())?;
    Some((s.to_string(), v))
}

/// The stable channel's version, from the `releases/latest` redirect.
fn latest_stable(ctx: &Ctx, check: bool) -> Result<Offer, Failure> {
    #[cfg(debug_assertions)]
    if let Ok(v) = std::env::var("NAV_TEST_LATEST") {
        return stable_offer(&v).ok_or_else(|| {
            Failure::new(
                "unexpected latest-release version",
                "Nothing was changed. Try again later.",
            )
        });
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
    redirect_offer(ctx, &String::from_utf8_lossy(&out))
}

/// The version a `releases/latest` redirect to `url` names; it must be stable.
pub(super) fn redirect_offer(ctx: &Ctx, url: &str) -> Result<Offer, Failure> {
    let tag = url.rsplit('/').next().unwrap_or("");
    let ver = tag.strip_prefix('v').unwrap_or(tag);
    stable_offer(ver).ok_or_else(|| {
        Failure::new(
            "unexpected latest-release URL",
            "Nothing was changed. Install a specific version with:",
        )
        .cmd(pinned_cmd(ctx.flag))
    })
}

/// The newest nightly, release candidate or stable release in the recent
/// releases GitHub lists.
fn latest_nightly(ctx: &Ctx, check: bool) -> Result<Offer, Failure> {
    let lookup_failed = || {
        Failure::new(
            "could not look up releases on GitHub (it limits lookups to 60 an hour)",
            "Nothing was changed. Check your connection, wait a while if it keeps failing, then run:",
        )
        .cmd(ctx.rerun(check))
    };
    let body = releases_body(lookup_failed)?;
    if body.len() as u64 > RELEASES_MAX {
        return Err(Failure::new(
            "GitHub's release list is too large",
            "Nothing was changed. Try again later.",
        ));
    }
    newest_release(&body)
}

/// The release list, from the API (a debug build may read `NAV_TEST_RELEASES`,
/// a file path or `file://` URL, instead).
fn releases_body(failed: impl Fn() -> Failure) -> Result<Vec<u8>, Failure> {
    #[cfg(debug_assertions)]
    if let Ok(p) = std::env::var("NAV_TEST_RELEASES") {
        let path = p.strip_prefix("file://").unwrap_or(&p);
        return fs::read(path).map_err(|_| failed());
    }
    let url = format!("https://api.github.com/repos/{REPO}/releases?per_page=30");
    let max = RELEASES_MAX.to_string();
    curl(
        &[
            "--connect-timeout",
            "20",
            "--max-time",
            "60",
            "--max-filesize",
            &max,
            "-H",
            "Accept: application/vnd.github+json",
            &url,
        ],
        "=https",
    )
    .map_err(|()| failed())
}

/// The highest `v`-prefixed version among the published releases in `body`.
pub(super) fn newest_release(body: &[u8]) -> Result<Offer, Failure> {
    let unreadable = || {
        Failure::new(
            "GitHub's release list could not be read",
            "Nothing was changed. Try again later.",
        )
    };
    let list: Vec<serde_json::Value> = serde_json::from_slice(body).map_err(|_| unreadable())?;
    list.iter()
        .filter(|r| matches!(r.get("draft"), None | Some(serde_json::Value::Bool(false))))
        .filter_map(|r| {
            let ver = r.get("tag_name")?.as_str()?.strip_prefix('v')?;
            Some((ver.to_string(), Version::parse(ver)?))
        })
        .max_by_key(|(_, v)| *v)
        .ok_or_else(|| {
            Failure::new(
                "GitHub lists no release this navctl can use",
                "Nothing was changed. Try again later.",
            )
        })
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
