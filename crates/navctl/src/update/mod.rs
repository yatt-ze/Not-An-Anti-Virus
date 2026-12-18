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

use std::ffi::OsStr;
use std::process::{Command, ExitCode, Stdio};

use crate::exit;
use crate::lifecycle::{load_receipt, Failure};
use crate::ui::Ui;

use ctx::{require_current, resolve_ctx, Ctx};
use fetch::{download_release, latest_version};
use install::{make_scratch, replace_binary, stage_binary};
pub(crate) use leftovers::sweep_update_leftovers;
use verify::verify_download;

/// A command with stdin and stderr closed, so nothing it prints reaches the
/// terminal; callers set stdout.
fn quiet(program: impl AsRef<OsStr>) -> Command {
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null()).stderr(Stdio::null());
    cmd
}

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
    let exe = &ctx.exe;
    let dir = exe.parent().unwrap_or(exe);
    sweep_update_leftovers(&ctx.who, dir);
    let scratch = make_scratch(&ctx, dir)?;

    ui.head(&format!("Updating navctl {version} {} {latest}", arrow(ui)));
    let asset = format!("navctl-{latest}-{}.tar.gz", managed.target);
    let (archive, sums) = download_release(&ctx, ui, &scratch.0, &asset, &latest)?;
    verify_download(ui, &archive, &sums, &asset)?;
    let (staged, sha) = stage_binary(&archive, &scratch.0, &asset, &latest)?;
    replace_binary(&ctx, &managed, &latest, &staged, &sha, &scratch.0)?;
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
