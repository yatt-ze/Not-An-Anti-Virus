//! The update run's context and the managed-install checks.

use std::fs;
use std::path::{Path, PathBuf};

use crate::lifecycle::{io_text, is_root, san, sha256_file, Failure, Receipt, ReceiptState, Who};

use crate::shellquote::shell_word;

use super::SCRIPT_URL;

const TARGETS: [&str; 2] = ["aarch64-apple-darwin", "x86_64-apple-darwin"];

/// Everything one run knows: who, where the binary is, and how to print it.
pub(super) struct Ctx {
    pub(super) who: Who,
    pub(super) exe: PathBuf,
}

impl Ctx {
    /// The command that reruns this subcommand, by name: the install puts
    /// navctl on `PATH`.
    pub(super) fn rerun(&self, check: bool) -> String {
        let flag = if check { " --check" } else { "" };
        format!("navctl update{flag}")
    }

    pub(super) fn install_dir_is_default(&self) -> bool {
        let dir = self.exe.parent();
        [&self.who.home, &self.who.home_canon]
            .iter()
            .any(|h| dir == Some(h.join(".local/bin").as_path()))
    }

    /// The install script one-liner, aimed at `dir` when it is not the default.
    pub(super) fn script_cmd(&self, dir: Option<&Path>, force: bool) -> String {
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
        format!("curl -fsSL {SCRIPT_URL} | {env}sh")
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

pub(super) fn resolve_ctx() -> Result<Ctx, Failure> {
    let exe_raw = std::env::current_exe().map_err(|e| {
        Failure::new(
            format!("cannot locate navctl: {}", san(&io_text(&e))),
            "Nothing was changed. Rerun it by its full path.",
        )
    })?;
    let exe = fs::canonicalize(&exe_raw).unwrap_or(exe_raw);
    if is_root() {
        return Err(Failure::new(
            "update must not run as root",
            "Nothing was changed. Run it as your normal user:",
        )
        .cmd("navctl update".into()));
    }
    let home = match std::env::var_os("HOME").map(PathBuf::from) {
        Some(h) if h.is_absolute() => h,
        _ => {
            return Err(Failure::new(
                "HOME is not set to an absolute path",
                "Set HOME to your home directory and rerun.",
            ))
        }
    };
    let home_canon = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
    Ok(Ctx {
        who: Who {
            root: false,
            uid: None,
            home,
            home_canon,
        },
        exe,
    })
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
                .cmd(format!("{} update", ctx.who.shell_arg(other))));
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
