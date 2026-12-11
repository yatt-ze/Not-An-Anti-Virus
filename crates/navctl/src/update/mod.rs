//! `navctl update [--check] [--json]` (§8, §13): replaces a NAV-managed CLI
//! with the latest release, never downgrades, and rewrites the install
//! receipt last.
//!
//! Debug builds read test-only overrides: `NAV_TEST_ROOT` (act as root),
//! `NAV_TEST_LATEST` (the latest version, skipping the lookup) and
//! `NAV_TEST_RELEASE_BASE` (download from this `https` or `file` URL) and
//! `NAV_TEST_VERSION_MS` (the new binary's `--version` time limit).

mod ctx;
mod fetch;
mod install;
mod leftovers;
#[cfg(test)]
mod tests;
mod verify;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::ExitCode;

use crate::exit;
use crate::lifecycle::{denied, io_text, load_receipt, san, sha256_file, Failure};
use crate::ui::Ui;

use ctx::{require_current, resolve_ctx, Ctx};
use fetch::{curl, latest_version, release_base, ARCHIVE_MAX, SUMS_MAX};
use install::{extract, render_receipt, write_new, ReceiptOut, Scratch};
pub(crate) use leftovers::sweep_update_leftovers;
use leftovers::RECEIPT_TMP_PREFIX;
use verify::{attest, bad_download, reported_version, verify_checksum, Attest};

const REPO: &str = "yatt-ze/Not-An-Anti-Virus";
const SCRIPT_URL: &str =
    "https://raw.githubusercontent.com/yatt-ze/Not-An-Anti-Virus/main/install.sh";
const REPORT_URL: &str = "https://github.com/yatt-ze/Not-An-Anti-Virus/security/advisories/new";

type Ver = (u64, u64, u64);

/// Parses exactly `X.Y.Z`, digits only.
fn parse_version(s: &str) -> Option<Ver> {
    let mut it = s.split('.');
    let mut next = || {
        let p = it.next()?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<u64>().ok()
    };
    let v = (next()?, next()?, next()?);
    it.next().is_none().then_some(v)
}

fn arrow(ui: &Ui) -> &'static str {
    if ui.out_tty {
        "→"
    } else {
        "->"
    }
}

/// `--check`: reports the versions and, when newer, how to update.
fn run_check(ctx: &Ctx, ui: &Ui, json: bool, cur: Ver, latest: &str, lv: Ver) {
    let version = env!("CARGO_PKG_VERSION");
    let available = lv > cur;
    if json {
        nav_core::raw_println!(
            "{}",
            serde_json::json!({
                "current": version,
                "latest": latest,
                "update_available": available,
            })
        );
        return;
    }
    if available {
        let state = load_receipt(&ctx.who);
        let (next, cmd) = match require_current(ctx, &state) {
            Ok(_) => ("Update with:".to_string(), ctx.rerun(false)),
            Err(f) => (f.next, f.cmd.unwrap_or_default()),
        };
        ui.head(&format!(
            "navctl {latest} is available (you have {version})"
        ));
        ui.out(&format!("{next} {}", ui.cmd(&cmd)));
    } else {
        up_to_date(ui, version, cur, latest, lv);
    }
}

fn up_to_date(ui: &Ui, version: &str, cur: Ver, latest: &str, lv: Ver) {
    if lv == cur {
        ui.out(&format!("navctl {version} is already up to date."));
    } else {
        ui.out(&format!(
            "navctl {version} is newer than the latest release ({latest})."
        ));
    }
}

fn execute(ui: &Ui, check: bool, json: bool) -> Result<(), Failure> {
    let ctx = resolve_ctx()?;
    let version = env!("CARGO_PKG_VERSION");
    let cur = parse_version(version).ok_or_else(|| {
        Failure::new(
            format!("this navctl's version ({version}) isn't X.Y.Z"),
            "Nothing was changed. Reinstall with:",
        )
        .cmd(ctx.reinstall_cmd())
    })?;
    let latest = latest_version(&ctx, check)?;
    let lv = parse_version(&latest).ok_or_else(|| {
        Failure::new(
            "unexpected latest-release version",
            "Nothing was changed. Try again later.",
        )
    })?;
    if check {
        run_check(&ctx, ui, json, cur, &latest, lv);
        return Ok(());
    }
    if lv <= cur {
        up_to_date(ui, version, cur, &latest, lv);
        return Ok(());
    }

    let state = load_receipt(&ctx.who);
    let managed = require_current(&ctx, &state)?;
    let r = managed.receipt;
    let exe = &ctx.exe;
    let dir = exe.parent().unwrap_or(exe);
    sweep_update_leftovers(&ctx.who, dir);
    let scratch = Scratch::create(dir).map_err(|e| {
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
    })?;

    ui.head(&format!("Updating navctl {version} {} {latest}", arrow(ui)));
    let asset = format!("navctl-{latest}-{}.tar.gz", managed.target);
    let (base, proto) = release_base(&latest);
    let archive = scratch.0.join(&asset);
    let sums = scratch.0.join("SHA256SUMS");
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
    fetch(&asset, &archive, ARCHIVE_MAX)?;
    fetch("SHA256SUMS", &sums, SUMS_MAX)?;
    let size = fs::metadata(&archive).map_or(0, |m| m.len());
    ui.step(&format!(
        "Downloaded {}",
        Ui::paint(ui.out_color, "2", &format!("({:.1} MB)", size as f64 / 1e6))
    ));
    verify_checksum(&sums, &archive, &asset)?;
    ui.step("Verified SHA-256 checksum");
    match attest(&archive)? {
        Attest::Verified => ui.step("Verified build attestation"),
        Attest::Skipped(why) => ui.note(&format!("Only the checksum was checked ({why})")),
    }
    let staged = extract(&archive, &scratch.0.join("stage"), &asset)?;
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

    // The new receipt is staged first so that nothing after the binary
    // rename can fail for want of space or permission.
    let receipt_path = ctx.who.receipt_path();
    let binary_path = exe.to_string_lossy();
    let text = render_receipt(&ReceiptOut {
        schema: 1,
        version: &latest,
        target: managed.target,
        binary_path: &binary_path,
        binary_sha256: &sha,
        path_edit: r.path_edit.as_deref(),
    });
    let receipt_tmp =
        receipt_path.with_file_name(format!("{RECEIPT_TMP_PREFIX}{}", std::process::id()));
    write_new(&receipt_tmp, text.as_bytes()).map_err(|e| {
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
    let drop_tmp = |_: &Failure| {
        let _ = fs::remove_file(&receipt_tmp);
    };

    // Keep the old binary reachable until the receipt is in place.
    let backup = scratch.0.join("old");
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
    if let Err(e) = fs::rename(&staged, exe) {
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
    ui.step(&format!("Replaced {}", ctx.who.show(exe)));
    ui.out("");
    ui.head(&format!("Updated navctl {version} {} {latest}", arrow(ui)));
    Ok(())
}

pub fn run(check: bool, json: bool) -> ExitCode {
    let ui = Ui::detect();
    match execute(&ui, check, json) {
        Ok(()) => exit::code(exit::CLEAN),
        Err(f) => {
            ui.error(&f);
            exit::code(exit::OPERATIONAL_ERROR)
        }
    }
}
