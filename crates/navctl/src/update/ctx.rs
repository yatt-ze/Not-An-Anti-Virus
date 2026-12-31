//! The update run's context and the managed-install checks.

use std::fs;
use std::path::{Path, PathBuf};

use crate::lifecycle::{
    acts_as_root, io_text, san, sha256_file, Failure, Receipt, ReceiptState, RecordedChannel, Who,
};

use crate::shellquote::shell_word;

use super::channel::Channel;
use super::SCRIPT_URL;

const TARGETS: [&str; 2] = ["aarch64-apple-darwin", "x86_64-apple-darwin"];

/// Everything one run knows: who, where the binary is, and how to print it.
pub(super) struct Ctx {
    pub(super) who: Who,
    pub(super) exe: PathBuf,
    /// The channel option this run was given, kept in every command it prints.
    pub(super) flag: Option<Channel>,
}

/// The command that reruns `navctl update` by name (the install puts navctl
/// on `PATH`), keeping `--check` and the channel option.
fn rerun_cmd(check: bool, flag: Option<Channel>) -> String {
    let check = if check { " --check" } else { "" };
    let flag = flag.map_or(String::new(), |c| format!(" {}", c.flag()));
    format!("navctl update{check}{flag}")
}

/// `NAV_CHANNEL=<channel> ` for an installer command line, or nothing.
fn channel_env(channel: Option<Channel>) -> String {
    channel.map_or(String::new(), |c| format!("NAV_CHANNEL={} ", c.name()))
}

/// The installer command that installs exactly `X.Y.Z`.
pub(super) fn pinned_cmd(flag: Option<Channel>) -> String {
    format!(
        "curl -fsSL {SCRIPT_URL} | NAV_VERSION=X.Y.Z {}sh",
        channel_env(flag)
    )
}

impl Ctx {
    pub(super) fn rerun(&self, check: bool) -> String {
        rerun_cmd(check, self.flag)
    }

    pub(super) fn install_dir_is_default(&self) -> bool {
        let dir = self.exe.parent();
        [&self.who.home, &self.who.home_canon]
            .iter()
            .any(|h| dir == Some(h.join(".local/bin").as_path()))
    }

    /// The install script one-liner, aimed at `dir` when it is not the default.
    pub(super) fn script_cmd(&self, dir: Option<&Path>, force: bool) -> String {
        self.script_cmd_for(dir, force, self.flag)
    }

    /// `script_cmd` with `channel` as `NAV_CHANNEL`.
    fn script_cmd_for(&self, dir: Option<&Path>, force: bool, channel: Option<Channel>) -> String {
        let mut env = String::new();
        if force {
            env.push_str("NAV_FORCE=1 ");
        }
        if let Some(d) = dir {
            env.push_str(&format!(
                "NAV_INSTALL_DIR={} ",
                shell_word(&d.to_string_lossy())
            ));
        }
        env.push_str(&channel_env(channel));
        format!("curl -fsSL {SCRIPT_URL} | {env}sh")
    }

    /// The refusal for a receipt whose channel this navctl doesn't know.
    pub(super) fn unknown_channel(&self) -> Failure {
        let dir = (!self.install_dir_is_default()).then(|| self.exe.parent().unwrap_or(&self.exe));
        let mut f = Failure::new(
            "the install receipt names a channel this navctl doesn't know",
            "Nothing was changed. Reinstall on the stable channel with:",
        )
        .cmd(self.script_cmd_for(dir, false, Some(Channel::Stable)));
        f.detail.push(
            "To keep this copy, run navctl update --stable or navctl update --nightly instead."
                .into(),
        );
        f
    }

    /// Reinstalling a managed copy in place.
    pub(super) fn reinstall_cmd(&self) -> String {
        let dir = (!self.install_dir_is_default()).then(|| self.exe.parent().unwrap_or(&self.exe));
        self.script_cmd(dir, false)
    }

    /// How to update a navctl this installer doesn't manage: its package
    /// manager, else the script (`NAV_FORCE=1` first where it would refuse).
    pub(super) fn unmanaged_hint(&self) -> (String, String) {
        if let Some(name) = crate::lifecycle::brew_formula(&self.exe) {
            return ("Update it with:".into(), format!("brew upgrade {name}"));
        }
        if self.install_dir_is_default() {
            return (
                "Replace it with the latest release:".into(),
                self.script_cmd(None, true),
            );
        }
        // The script refuses to overwrite an unmanaged navctl in its target.
        let taken = fs::symlink_metadata(self.who.home.join(".local/bin/navctl")).is_ok();
        (
            format!(
                "To install the latest release in {} instead, run:",
                self.who.show(&self.who.home.join(".local/bin"))
            ),
            self.script_cmd(None, taken),
        )
    }
}

pub(super) fn resolve_ctx(check: bool, flag: Option<Channel>) -> Result<Ctx, Failure> {
    let exe_raw = std::env::current_exe().map_err(|e| {
        Failure::new(
            format!("cannot locate navctl: {}", san(&io_text(&e))),
            "Nothing was changed. Rerun it by its full path.",
        )
    })?;
    let exe = fs::canonicalize(&exe_raw).unwrap_or(exe_raw);
    if acts_as_root() {
        return Err(Failure::new(
            "update must not run as root",
            "Nothing was changed. Run it as your normal user:",
        )
        .cmd(rerun_cmd(check, flag)));
    }
    Ok(Ctx {
        who: Who::from_home()?,
        exe,
        flag,
    })
}

/// The channel the receipt records, when it names the running binary;
/// otherwise stable.
pub(super) fn recorded_channel(ctx: &Ctx, state: &ReceiptState) -> RecordedChannel {
    match state {
        ReceiptState::Found(r) if Path::new(&r.binary_path) == ctx.exe => r.channel,
        _ => RecordedChannel::Stable,
    }
}

/// The channel this run follows: the option, else the receipt's. An unknown
/// recorded channel is refused unless an option overrides it.
pub(super) fn run_channel(ctx: &Ctx, state: &ReceiptState) -> Result<Channel, Failure> {
    match (ctx.flag, recorded_channel(ctx, state)) {
        (Some(c), _) => Ok(c),
        (None, RecordedChannel::Stable) => Ok(Channel::Stable),
        (None, RecordedChannel::Nightly) => Ok(Channel::Nightly),
        (None, RecordedChannel::Unknown) => Err(ctx.unknown_channel()),
    }
}

/// The managed install this run would replace.
pub(super) struct Managed<'a> {
    pub(super) receipt: &'a Receipt,
    pub(super) target: &'a str,
}

/// Why `exe` is not managed by the receipt state, as a failure with the
/// command that would update it instead.
fn require_managed<'a>(ctx: &Ctx, state: &'a ReceiptState) -> Result<Managed<'a>, Failure> {
    let (why, hint) = match state {
        ReceiptState::Found(r) if Path::new(&r.binary_path) == ctx.exe => {
            if !TARGETS.contains(&r.target.as_str()) {
                return Err(Failure::new(
                    format!(
                        "the install receipt names an unsupported target ({})",
                        san(&r.target)
                    ),
                    "Nothing was changed. Reinstall with:",
                )
                .cmd(ctx.reinstall_cmd()));
            }
            return Ok(Managed {
                receipt: r,
                target: &r.target,
            });
        }
        ReceiptState::Found(r) => {
            let other = Path::new(&r.binary_path);
            if fs::symlink_metadata(other).is_ok_and(|m| m.file_type().is_file()) {
                return Err(Failure::new(
                    format!(
                        "this navctl isn't the one the NAV installer manages ({})",
                        ctx.who.show(other)
                    ),
                    "Update that one with:",
                )
                .cmd(format!(
                    "{} update{}",
                    ctx.who.shell_arg(other),
                    ctx.flag.map_or(String::new(), |c| format!(" {}", c.flag()))
                )));
            }
            (
                format!(
                    "the install receipt is for {}, which is gone",
                    ctx.who.show(other)
                ),
                ctx.unmanaged_hint(),
            )
        }
        ReceiptState::Unreadable(w) => (
            format!(
                "{} couldn't be read ({})",
                ctx.who.show(&ctx.who.receipt_path()),
                san(w)
            ),
            ctx.unmanaged_hint(),
        ),
        ReceiptState::Missing => (
            "navctl wasn't installed by the NAV installer".to_string(),
            ctx.unmanaged_hint(),
        ),
    };
    Err(Failure::new(format!("{why}, so update can't replace it"), hint.0).cmd(hint.1))
}

/// `require_managed`, then the receipt's hash must match the binary: the
/// checks `update` makes before touching anything.
pub(super) fn require_current<'a>(
    ctx: &Ctx,
    state: &'a ReceiptState,
) -> Result<Managed<'a>, Failure> {
    let managed = require_managed(ctx, state)?;
    let exe = &ctx.exe;
    match sha256_file(exe) {
        Ok(h) if h == managed.receipt.binary_sha256 => Ok(managed),
        Ok(_) => Err(Failure::new(
            format!("{} was modified since it was installed", ctx.who.show(exe)),
            "Nothing was changed. Reinstall it with:",
        )
        .cmd(ctx.reinstall_cmd())),
        Err(e) => Err(Failure::new(
            format!(
                "could not read {}: {}",
                ctx.who.show(exe),
                san(&io_text(&e))
            ),
            "Nothing was changed. Fix that, then run:",
        )
        .cmd(ctx.rerun(false))),
    }
}
