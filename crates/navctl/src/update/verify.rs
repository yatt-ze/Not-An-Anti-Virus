//! Checks on a download: checksum, build attestation, the new binary's version.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::lifecycle::{io_text, san, sha256_file, Failure};
use crate::ui::Ui;

use super::quiet;
use super::version::{parse_version, Version};
use super::{REPO, REPORT_URL};

/// Exact `--cert-identity` for `gh attestation verify` of a stable release (§13).
const SIGNER: &str =
    "https://github.com/yatt-ze/Not-An-Anti-Virus/.github/workflows/release.yml@refs/heads/main";
/// The same for a nightly, which only the nightly workflow on `staging` signs.
const NIGHTLY_SIGNER: &str =
    "https://github.com/yatt-ze/Not-An-Anti-Virus/.github/workflows/nightly.yml@refs/heads/staging";

/// The `--cert-identity` the version being installed must carry.
pub(super) fn signer_for(v: &Version) -> &'static str {
    if v.is_nightly() {
        NIGHTLY_SIGNER
    } else {
        SIGNER
    }
}
/// `gh` older than this matched `--signer-workflow` as a prefix (§13).
const MIN_GH: (u64, u64, u64) = (2, 102, 0);

/// A release asset that failed a check: nothing was changed and the user
/// should report it.
pub(super) fn bad_download(msg: String) -> Failure {
    Failure::new(
        msg,
        "Nothing was changed. Don't use this download; please report it at:",
    )
    .cmd(REPORT_URL.into())
}

fn is_hex_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks the archive against the one `SHA256SUMS` line naming `asset`.
fn verify_checksum(sums: &Path, archive: &Path, asset: &str) -> Result<(), Failure> {
    let text =
        fs::read_to_string(sums).map_err(|_| bad_download("SHA256SUMS is not text".into()))?;
    let mut wants = text.lines().filter_map(|l| {
        let mut f = l.split_whitespace();
        match (f.next(), f.next(), f.next()) {
            (Some(h), Some(n), None) if n == asset => Some(h),
            _ => None,
        }
    });
    let (Some(want), None) = (wants.next(), wants.next()) else {
        return Err(bad_download(format!(
            "SHA256SUMS must list {asset} exactly once"
        )));
    };
    let got = sha256_file(archive).map_err(|e| {
        Failure::new(
            format!("could not read the download: {}", san(&io_text(&e))),
            "Nothing was changed. Check the disk, then rerun.",
        )
    })?;
    if !is_hex_digest(want) || !want.eq_ignore_ascii_case(&got) {
        return Err(Failure::new(
            format!("checksum mismatch for {asset}"),
            "Nothing was changed. Try again, and if it keeps happening, report it at:",
        )
        .cmd(REPORT_URL.into()));
    }
    Ok(())
}

/// What the attestation check did.
enum Attest {
    Verified,
    /// Not run; the text says what would enable it.
    Skipped(String),
}

fn attest(archive: &Path, signer: &str) -> Result<Attest, Failure> {
    let skip = |why: &str| Ok(Attest::Skipped(why.to_string()));
    let version = quiet("gh").arg("--version").output();
    let Ok(version) = version else {
        return skip(&format!(
            "install gh {}.{}.{}+ to also verify the build attestation",
            MIN_GH.0, MIN_GH.1, MIN_GH.2
        ));
    };
    let text = String::from_utf8_lossy(&version.stdout).into_owned();
    let mut words = text.lines().next().unwrap_or("").split_whitespace();
    let ghver = match (words.next(), words.next(), words.next()) {
        (Some("gh"), Some("version"), Some(v)) if version.status.success() => parse_version(v),
        _ => None,
    };
    let Some(ghver) = ghver else {
        return skip(&format!(
            "install a stable gh {}.{}.{}+ to also verify the build attestation",
            MIN_GH.0, MIN_GH.1, MIN_GH.2
        ));
    };
    if ghver < MIN_GH {
        return skip(&format!(
            "gh {}.{}.{} is older than {}.{}.{}; install a newer one to also verify the build attestation",
            ghver.0, ghver.1, ghver.2, MIN_GH.0, MIN_GH.1, MIN_GH.2
        ));
    }
    let logged_in = quiet("gh")
        .args(["auth", "status"])
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !logged_in {
        return skip("run gh auth login to also verify the build attestation");
    }
    let ok = quiet("gh")
        .args(["attestation", "verify"])
        .arg(archive)
        .args(["--repo", REPO, "--cert-identity", signer])
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        let name = archive.file_name().unwrap_or_default().to_string_lossy();
        return Err(Failure::new(
            format!("could not verify the build attestation for {}", san(&name)),
            "Nothing was changed. Check gh auth status and your network, then try again; if it keeps failing, report it at:",
        )
        .cmd(REPORT_URL.into()));
    }
    Ok(Attest::Verified)
}

/// Runs the new binary's `--version` (4 KiB of output, 10 s for the whole
/// run) and returns what it printed; `None` if it failed or ran over.
pub(super) fn reported_version(bin: &Path) -> Option<String> {
    #[allow(unused_mut)]
    let mut limit = Duration::from_secs(10);
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("NAV_TEST_VERSION_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        limit = Duration::from_millis(ms);
    }
    let deadline = Instant::now() + limit;
    let mut child = quiet(bin)
        .arg("--version")
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stdout).take(4096).read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let left = deadline.saturating_duration_since(Instant::now());
    let buf = rx.recv_timeout(left.max(Duration::from_millis(100))).ok()?;
    status
        .success()
        .then(|| String::from_utf8_lossy(&buf).trim_end().to_string())
}

/// Checks the archive against `SHA256SUMS`, then its build attestation when
/// `gh` can, reporting each step on `ui`.
pub(super) fn verify_download(
    ui: &Ui,
    archive: &Path,
    sums: &Path,
    asset: &str,
    signer: &str,
) -> Result<(), Failure> {
    verify_checksum(sums, archive, asset)?;
    ui.step("Verified SHA-256 checksum");
    match attest(archive, signer)? {
        Attest::Verified => ui.step("Verified build attestation"),
        Attest::Skipped(why) => ui.note(&format!("Only the checksum was checked ({why})")),
    }
    Ok(())
}
