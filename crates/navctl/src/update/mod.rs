//! `navctl update [--check] [--json] [--nightly | --stable]` (§8, §13):
//! replaces a NAV-managed CLI with the newest release on its channel, never
//! downgrades, and rewrites the install receipt last.
//!
//! Debug builds read test-only overrides: `NAV_TEST_ROOT` (act as root),
//! `NAV_TEST_LATEST` (the stable channel's version, skipping the lookup),
//! `NAV_TEST_RELEASES` (a file holding the release list the nightly channel
//! reads), `NAV_TEST_CURRENT` (the running version),
//! `NAV_TEST_RELEASE_BASE` (download from this `https` or `file` URL) and
//! `NAV_TEST_VERSION_MS` (the new binary's `--version` time limit).

mod channel;
mod ctx;
mod fetch;
mod install;
mod leftovers;
#[cfg(test)]
mod tests;
mod verify;
mod version;

use std::ffi::OsStr;
use std::process::{Command, ExitCode, Stdio};

use serde::Serialize;

use crate::exit;
use crate::lifecycle::{load_receipt, Failure, ReceiptState};
use crate::ui::Ui;

use channel::{decide, Action, Channel};
use ctx::{recorded_channel, require_current, resolve_ctx, run_channel, Ctx};
use fetch::{download_release, latest_version};
use install::{make_scratch, replace_binary, stage_binary, switch_receipt};
pub(crate) use leftovers::sweep_update_leftovers;
use verify::{signer_for, verify_download};
use version::Version;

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

fn arrow(ui: &Ui) -> &'static str {
    if ui.out_tty {
        "→"
    } else {
        "->"
    }
}

/// The running version; a debug build honours `NAV_TEST_CURRENT`.
fn running_version() -> String {
    #[cfg(debug_assertions)]
    if let Ok(v) = std::env::var("NAV_TEST_CURRENT") {
        return v;
    }
    env!("CARGO_PKG_VERSION").to_string()
}

#[derive(Serialize)]
struct CheckOut<'a> {
    current: &'a str,
    latest: &'a str,
    update_available: bool,
    channel: &'a str,
}

/// The offered version against the running one, and what to do about it.
struct Found<'a> {
    version: &'a str,
    /// The running version is newer than the offered one.
    ahead: bool,
    latest: &'a str,
    channel: Channel,
    action: Action,
}

/// `--check`: reports the versions and, when newer, how to update.
fn run_check(ctx: &Ctx, ui: &Ui, json: bool, state: &ReceiptState, f: &Found) {
    let available = f.action == Action::Update;
    if json {
        let out = CheckOut {
            current: f.version,
            latest: f.latest,
            update_available: available,
            channel: f.channel.name(),
        };
        nav_core::raw_println!("{}", serde_json::to_string(&out).unwrap_or_default());
        return;
    }
    if available {
        let (next, cmd) = match require_current(ctx, state) {
            Ok(_) => ("Update with:".to_string(), ctx.rerun(false)),
            Err(f) => (f.next, f.cmd.unwrap_or_default()),
        };
        ui.head(&format!(
            "navctl {} is available (you have {})",
            f.latest, f.version
        ));
        ui.out(&format!("{next} {}", ui.cmd(&cmd)));
    } else {
        up_to_date(ui, f);
        if f.action == Action::Switch {
            let (next, cmd) = match require_current(ctx, state) {
                Ok(_) => (
                    format!("To switch to {}, run:", f.channel.label()),
                    ctx.rerun(false),
                ),
                Err(f) => (f.next, f.cmd.unwrap_or_default()),
            };
            ui.out(&format!("{next} {}", ui.cmd(&cmd)));
        }
        go_back_hint(ctx, ui, state, f);
    }
}

fn up_to_date(ui: &Ui, f: &Found) {
    let (version, latest) = (f.version, f.latest);
    let line = match (f.channel, f.ahead) {
        (Channel::Stable, true) => {
            format!("navctl {version} is newer than the latest release ({latest}).")
        }
        (Channel::Stable, false) => format!("navctl {version} is already up to date."),
        (Channel::Nightly, true) => {
            format!("navctl {version} is newer than the nightly channel's newest ({latest}).")
        }
        (Channel::Nightly, false) => {
            format!("navctl {version} is already up to date on the nightly channel.")
        }
    };
    ui.out(&line);
}

/// Under `--stable` on a newer managed nightly, which `update` never
/// downgrades: the installer command that does.
fn go_back_hint(ctx: &Ctx, ui: &Ui, state: &ReceiptState, f: &Found) {
    let nightly = Version::parse(f.version).is_some_and(|v| v.is_nightly());
    if ctx.flag == Some(Channel::Stable)
        && f.ahead
        && nightly
        && require_current(ctx, state).is_ok()
    {
        ui.out(&format!(
            "To go back to the latest stable release now, run: {}",
            ui.cmd(&ctx.reinstall_cmd())
        ));
    }
}

/// A channel change with nothing newer to install: rewrites the receipt only.
fn switch(ctx: &Ctx, ui: &Ui, state: &ReceiptState, f: &Found) -> Result<(), Failure> {
    let managed = require_current(ctx, state)?;
    let dir = ctx.exe.parent().unwrap_or(&ctx.exe);
    sweep_update_leftovers(&ctx.who, dir);
    switch_receipt(ctx, &managed, f.version, f.channel)?;
    let label = f.channel.label();
    let (head, why) = match f.channel {
        Channel::Nightly => (
            "Switched to the nightly channel",
            format!("the newest on the nightly channel is {}", f.latest),
        ),
        Channel::Stable => (
            "Switched to stable releases",
            format!("the latest stable release is {}", f.latest),
        ),
    };
    ui.head(head);
    ui.out(&format!("navctl {} stays installed; {why}.", f.version));
    ui.out(&format!("Later updates follow {label}."));
    go_back_hint(ctx, ui, state, f);
    Ok(())
}

/// Downloads, verifies and installs `f.latest`, keeping `f.channel`.
fn install(
    ctx: &Ctx,
    ui: &Ui,
    state: &ReceiptState,
    f: &Found,
    lv: &Version,
) -> Result<(), Failure> {
    let managed = require_current(ctx, state)?;
    let exe = &ctx.exe;
    let dir = exe.parent().unwrap_or(exe);
    sweep_update_leftovers(&ctx.who, dir);
    let scratch = make_scratch(ctx, dir)?;
    let (version, latest) = (f.version, f.latest);

    ui.head(&format!("Updating navctl {version} {} {latest}", arrow(ui)));
    let asset = format!("navctl-{latest}-{}.tar.gz", managed.target);
    let (archive, sums) = download_release(ctx, ui, &scratch.0, &asset, latest)?;
    verify_download(ui, &archive, &sums, &asset, signer_for(lv))?;
    let (staged, sha) = stage_binary(&archive, &scratch.0, &asset, latest)?;
    replace_binary(ctx, &managed, latest, f.channel, &staged, &sha, &scratch.0)?;
    ui.step(&format!("Replaced {}", ctx.who.show(exe)));
    ui.out("");
    ui.head(&format!("Updated navctl {version} {} {latest}", arrow(ui)));
    Ok(())
}

fn execute(ui: &Ui, check: bool, json: bool, flag: Option<Channel>) -> Result<(), Failure> {
    let ctx = resolve_ctx(check, flag)?;
    let state = load_receipt(&ctx.who);
    let channel = run_channel(&ctx, &state)?;
    let version = running_version();
    let cur = Version::parse(&version).ok_or_else(|| {
        Failure::new(
            format!("this navctl's version ({version}) isn't a release version"),
            "Nothing was changed. Reinstall with:",
        )
        .cmd(ctx.reinstall_cmd())
    })?;
    let (latest, lv) = latest_version(&ctx, check, channel)?;
    let action = decide(&cur, &lv, recorded_channel(&ctx, &state), flag);
    let found = Found {
        version: &version,
        ahead: cur > lv,
        latest: &latest,
        channel,
        action,
    };
    if check {
        run_check(&ctx, ui, json, &state, &found);
        return Ok(());
    }
    match action {
        Action::Update => install(&ctx, ui, &state, &found, &lv),
        Action::Switch => switch(&ctx, ui, &state, &found),
        Action::Keep => {
            up_to_date(ui, &found);
            go_back_hint(&ctx, ui, &state, &found);
            Ok(())
        }
    }
}

/// Runs `navctl update`; `nightly` and `stable` are the channel options.
pub fn run(check: bool, json: bool, nightly: bool, stable: bool) -> ExitCode {
    let flag = match (nightly, stable) {
        (true, _) => Some(Channel::Nightly),
        (_, true) => Some(Channel::Stable),
        _ => None,
    };
    let ui = Ui::detect();
    match execute(&ui, check, json, flag) {
        Ok(()) => exit::code(exit::CLEAN),
        Err(f) => {
            ui.error(&f);
            exit::code(exit::OPERATIONAL_ERROR)
        }
    }
}
