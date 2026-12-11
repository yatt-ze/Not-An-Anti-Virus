//! `navctl uninstall` (§8, §11.5): the `navd` service, then a NAV-managed CLI,
//! its PATH line and its install receipt (§13).
//!
//! Debug builds read three test-only overrides: `NAV_TEST_ROOT` (act as
//! root), `NAV_TEST_SUDO_HOME` (the home `SUDO_UID` resolves to) and
//! `NAV_TEST_SERVICE_ROOT` (a fake service layout and no launchd).

mod rc_edit;
#[cfg(test)]
mod tests;

use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nav_service::{
    on_disk, residue, uninstall, FakeSystemOps, Layout, RealSystemOps, SystemOps, LABEL,
};

use crate::exit;
use crate::lifecycle::{
    brew_formula, denied, io_text, is_root, load_receipt, san, sha256_file, Failure, Receipt,
    ReceiptState, Who,
};
use crate::shellquote::shell_word;
use crate::ui::Ui;
use crate::update::sweep_update_leftovers;

use rc_edit::remove_path_block;

/// Who is being uninstalled and where the service lives.
struct Env {
    who: Who,
    gid: Option<u32>,
    layout: Layout,
    fake_service: bool,
}

impl std::ops::Deref for Env {
    type Target = Who;
    fn deref(&self) -> &Who {
        &self.who
    }
}

impl Env {
    fn ops(&self) -> Box<dyn SystemOps> {
        if self.fake_service {
            Box::new(FakeSystemOps::new())
        } else {
            Box::new(RealSystemOps)
        }
    }
}

/// The user behind `sudo` as (uid, gid, home): `SUDO_UID` resolved through
/// the password database.
fn sudo_user() -> Result<(u32, u32, PathBuf), String> {
    let uid: u32 = std::env::var("SUDO_UID")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|u| *u != 0)
        .ok_or("SUDO_UID is missing or invalid, so NAV can't tell whose files to remove")?;
    #[cfg(debug_assertions)]
    let over = std::env::var_os("NAV_TEST_SUDO_HOME").map(PathBuf::from);
    #[cfg(not(debug_assertions))]
    let over: Option<PathBuf> = None;
    let (gid, dir) = match over {
        // SAFETY: getgid takes no arguments and never fails.
        Some(d) => (unsafe { libc::getgid() }, d),
        None => {
            // SAFETY: getpwuid returns null or a pointer into static
            // storage; read before any other passwd call, one thread.
            let pw = unsafe { libc::getpwuid(uid) };
            if pw.is_null() {
                return Err(format!("SUDO_UID {uid} is not a known user"));
            }
            // SAFETY: pw is non-null; pw_dir is a NUL-terminated string.
            let (gid, d) = unsafe { ((*pw).pw_gid, std::ffi::CStr::from_ptr((*pw).pw_dir)) };
            (
                gid,
                PathBuf::from(std::ffi::OsStr::from_bytes(d.to_bytes())),
            )
        }
    };
    if !dir.is_absolute() {
        return Err(format!("SUDO_UID {uid} has no usable home directory"));
    }
    Ok((uid, gid, dir))
}

/// Under real root, permanently becomes the sudo user, so the home-directory
/// steps can't be redirected (swapped symlinks) to anything that user
/// couldn't already change. A no-op otherwise.
fn drop_to_user(env: &Env) -> Result<(), Failure> {
    let (Some(uid), Some(gid)) = (env.uid, env.gid) else {
        return Ok(());
    };
    if !crate::service::is_root() {
        return Ok(());
    }
    // SAFETY: plain credential syscalls on a one-element array; order is
    // groups, gid, then uid, since setuid gives up the right to the others.
    let ok = unsafe {
        libc::setgroups(1, &gid) == 0
            && libc::setgid(gid) == 0
            && libc::setuid(uid) == 0
            && libc::geteuid() == uid
    };
    if ok {
        return Ok(());
    }
    Err(Failure::new(
        format!(
            "could not switch to your user: {}",
            io_text(&std::io::Error::last_os_error())
        ),
        "Your files were left in place. Finish without sudo:",
    )
    .cmd("navctl uninstall".into()))
}

fn resolve_env(exe: &Path) -> Result<Env, Failure> {
    let root = is_root();
    let (uid, gid, home) = if root {
        match sudo_user() {
            Ok((u, g, h)) => (Some(u), Some(g), h),
            Err(m) => {
                return Err(
                    Failure::new(m, "Run it through sudo from your own account:").cmd(format!(
                        "sudo {} uninstall",
                        shell_word(&exe.display().to_string())
                    )),
                )
            }
        }
    } else {
        match std::env::var_os("HOME").map(PathBuf::from) {
            Some(h) if h.is_absolute() => (None, None, h),
            _ => {
                return Err(Failure::new(
                    "HOME is not set to an absolute path",
                    "Set HOME to your home directory and rerun.",
                ))
            }
        }
    };
    let home_canon = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());

    #[cfg(debug_assertions)]
    let fake = std::env::var_os("NAV_TEST_SERVICE_ROOT").map(PathBuf::from);
    #[cfg(not(debug_assertions))]
    let fake: Option<PathBuf> = None;
    let (layout, fake_service) = match fake {
        Some(p) => (Layout::under(p), true),
        None => (Layout::system(), false),
    };
    Ok(Env {
        who: Who {
            root,
            uid,
            home,
            home_canon,
        },
        gid,
        layout,
        fake_service,
    })
}

/// True if any part of the service exists: files, strays or (as root) launchd state.
fn service_present(env: &Env, ops: &dyn SystemOps) -> Result<bool, Failure> {
    let probe = |e: String| {
        Failure::new(
            format!("could not check for the navd service: {}", san(&e)),
            "Nothing was removed. Check launchctl, then rerun.",
        )
    };
    if !on_disk(&env.layout)
        .map_err(|e| probe(format!("{e:#}")))?
        .is_empty()
    {
        return Ok(true);
    }
    match ops.is_loaded(LABEL) {
        Ok(true) => return Ok(true),
        Ok(false) => {}
        Err(e) if env.root => return Err(probe(format!("{e:#}"))),
        Err(_) => {}
    }
    if env.root {
        match ops.is_disabled(LABEL) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(e) => return Err(probe(format!("{e:#}"))),
        }
    }
    Ok(false)
}

fn remove_service(env: &Env, ops: &dyn SystemOps, exe: &Path) -> Result<(), Failure> {
    let report = uninstall(&env.layout, ops);
    let mut problems: Vec<String> = report.errors.iter().map(|e| san(e)).collect();
    match residue(&env.layout, ops) {
        Ok(r) if !r.is_clean() => {
            if problems.is_empty() {
                for p in r.fs_residue.iter().chain(&r.swept_extras) {
                    problems.push(format!("{} is still there", env.show(p)));
                }
            }
            if r.launchd_loaded {
                problems.push(format!("launchd still lists {LABEL}"));
            }
            if r.launchd_disabled {
                problems.push(format!("launchd still has a disable override on {LABEL}"));
            }
        }
        Ok(_) => {}
        Err(e) => problems.push(san(&format!("{e:#}"))),
    }
    if problems.is_empty() {
        return Ok(());
    }
    let mut f = Failure::new(
        "could not fully remove the navd service",
        "Nothing else was removed. Fix that, then rerun:",
    )
    .cmd(format!("sudo {} uninstall", env.shell_arg(exe)));
    f.detail = problems;
    Err(f)
}

/// Removes the installed binary; its failure keeps the receipt.
fn remove_binary(env: &Env, ui: &Ui, r: &Receipt) -> Result<(), Failure> {
    let bin = Path::new(&r.binary_path);
    let shown = env.show(bin);
    let fail = |why: String, next: String| {
        Failure::new(format!("could not remove {shown}: {}", san(&why)), next)
            .cmd("navctl uninstall".into())
    };
    let io_fail = |e: std::io::Error| {
        let next = if denied(&e) {
            format!(
                "Fix the permissions on {}, then run:",
                env.show(bin.parent().unwrap_or(bin))
            )
        } else {
            "Fix that, then run:".into()
        };
        fail(io_text(&e), next)
    };
    match fs::symlink_metadata(bin) {
        Ok(m) if m.file_type().is_file() => {}
        Ok(_) => {
            return Err(fail(
                "not a regular file".into(),
                "Check it, then run:".into(),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ui.note(&format!("{shown} was already gone"));
            return Ok(());
        }
        Err(e) => return Err(io_fail(e)),
    }
    if let Ok(now) = sha256_file(bin) {
        if now != r.binary_sha256 {
            ui.note(&format!(
                "{shown} was modified since it was installed; removing it anyway"
            ));
        }
    }
    fs::remove_file(bin).map_err(io_fail)?;
    ui.step(&format!("Removed {shown}"));
    Ok(())
}

/// A failed removal of `p`, with the `tool` command that finishes it: under
/// `sudo` when permissions were the cause.
fn not_removed(env: &Env, p: &Path, tool: &str, e: &std::io::Error) -> Failure {
    let sudo = if denied(e) { "sudo " } else { "" };
    Failure::new(
        format!("could not remove {}: {}", env.show(p), san(&io_text(e))),
        "To finish, run:",
    )
    .cmd(format!("{sudo}{tool} {}", env.shell_arg(p)))
}

/// Removes the receipt, then its directory if that left it empty.
fn remove_receipt(env: &Env, ui: &Ui) -> Result<(), Failure> {
    let path = env.receipt_path();
    let dir = path.parent().unwrap_or(&path).to_path_buf();
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_file() => {
            fs::remove_file(&path).map_err(|e| not_removed(env, &path, "rm", &e))?
        }
        Ok(_) => {
            return Err(Failure::new(
                format!(
                    "{} is not a regular file, so it was left alone",
                    env.show(&path)
                ),
                "Check it, then delete it.",
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(not_removed(env, &path, "rm", &e)),
    }
    let empty = fs::symlink_metadata(&dir).is_ok_and(|m| m.file_type().is_dir())
        && fs::read_dir(&dir).is_ok_and(|mut d| d.next().is_none());
    if !empty {
        ui.step("Removed the install receipt");
        return Ok(());
    }
    match fs::remove_dir(&dir) {
        Ok(()) => ui.step(&format!(
            "Removed the install receipt and {}",
            env.show(&dir)
        )),
        Err(e) => {
            ui.step("Removed the install receipt");
            return Err(not_removed(env, &dir, "rmdir", &e));
        }
    }
    Ok(())
}

/// The command that removes an unmanaged `navctl` at `exe`: its package
/// manager's, else `rm`.
fn package_hint(env: &Env, exe: &Path) -> String {
    if let Some(name) = brew_formula(exe) {
        return format!("brew uninstall {name}");
    }
    let cargo_bin = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| env.home.join(".cargo"))
        .join("bin");
    let in_cargo = [
        cargo_bin,
        env.home.join(".cargo/bin"),
        env.home_canon.join(".cargo/bin"),
    ]
    .iter()
    .any(|d| exe.parent() == Some(d.as_path()));
    if in_cargo {
        return "cargo uninstall navctl".into();
    }
    format!("rm {}", env.shell_arg(exe))
}

fn execute(ui: &Ui) -> Result<(), Failure> {
    let exe_raw = std::env::current_exe().map_err(|e| {
        Failure::new(
            format!("cannot locate navctl: {}", san(&io_text(&e))),
            "Nothing was removed. Rerun it by its full path.",
        )
    })?;
    let exe = fs::canonicalize(&exe_raw).unwrap_or(exe_raw);
    let env = resolve_env(&exe)?;
    let ops = env.ops();

    let receipt = load_receipt(&env);
    let managed = match &receipt {
        ReceiptState::Found(r) => Path::new(&r.binary_path) == exe,
        _ => false,
    };
    let present = service_present(&env, ops.as_ref())?;

    if present && !env.root {
        return Err(Failure::new(
            "the navd service is installed, and removing it needs root",
            "Nothing was removed. Run:",
        )
        .cmd(format!("sudo {} uninstall", env.shell_arg(&exe))));
    }

    let version = env!("CARGO_PKG_VERSION");
    if managed {
        ui.head(&format!("Uninstalling navctl {version}"));
    } else if present {
        ui.head("Uninstalling the navd service");
    }
    if present {
        remove_service(&env, ops.as_ref(), &exe)?;
        ui.step("Removed the navd service");
        ui.detail("Full Disk Access grant reset is best-effort; check System Settings.");
    }
    drop_to_user(&env)?;

    let ReceiptState::Found(r) = &receipt else {
        return unmanaged(ui, &env, &exe, present, &receipt);
    };
    if !managed {
        return unmanaged(ui, &env, &exe, present, &receipt);
    }

    // A killed update's leftovers would keep the PATH line and the data dir.
    let bin = Path::new(&r.binary_path);
    sweep_update_leftovers(&env, bin.parent().unwrap_or(bin));
    remove_binary(&env, ui, r)?;
    remove_path_block(&env, ui, r)?;
    remove_receipt(&env, ui)?;
    ui.out("");
    ui.head("Uninstalled navctl");
    Ok(())
}

/// Reports a CLI this installer doesn't manage, which stays in place.
fn unmanaged(
    ui: &Ui,
    env: &Env,
    exe: &Path,
    present: bool,
    receipt: &ReceiptState,
) -> Result<(), Failure> {
    if present {
        ui.out("");
    }
    match receipt {
        ReceiptState::Unreadable(why) => ui.out(&format!(
            "Left {} alone: it couldn't be read ({}).",
            env.show(&env.receipt_path()),
            san(why)
        )),
        ReceiptState::Found(r) => ui.out(&format!(
            "The install receipt is for {}, not this navctl, so it was left alone.",
            env.show(Path::new(&r.binary_path))
        )),
        ReceiptState::Missing => {}
    }
    ui.out("navctl wasn't installed by the NAV installer, so it was left in place.");
    ui.out(&format!(
        "Remove it with: {}",
        ui.cmd(&package_hint(env, exe))
    ));
    Ok(())
}

pub fn run() -> ExitCode {
    let ui = Ui::detect();
    match execute(&ui) {
        Ok(()) => exit::code(exit::CLEAN),
        Err(f) => {
            ui.error(&f);
            exit::code(exit::OPERATIONAL_ERROR)
        }
    }
}
