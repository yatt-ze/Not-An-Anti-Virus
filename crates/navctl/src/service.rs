//! `navctl service {install,uninstall,status}` — navd's privileged system
//! lifecycle (§11.10). Install and uninstall drive `nav-service`'s
//! one-manifest orchestration against the real system layout and need root;
//! status is read-only but reports launchd state only when run as root.

use std::process::ExitCode;

use nav_service::{
    install, install_owners, navd_beside_current_exe, uninstall, Layout, RealSystemOps, SystemOps,
    LABEL,
};

use crate::exit;
use crate::lifecycle::{san, Failure};
use crate::shellquote::shell_word;
use crate::ui::Ui;

/// `sudo <this navctl> service <sub>`, by full path: sudo's PATH may lack it.
fn sudo_cmd(sub: &str) -> String {
    let exe = std::env::current_exe().map_or_else(|_| "navctl".into(), |p| p.display().to_string());
    format!("sudo {} service {sub}", shell_word(&exe))
}

/// True when running with effective uid 0.
pub(crate) fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments, has no preconditions, and never fails.
    unsafe { libc::geteuid() == 0 }
}

pub fn run_install() -> ExitCode {
    // Checked before root, so a CLI-only install never asks for sudo (§8).
    let navd_src = match navd_beside_current_exe() {
        Ok(p) => p,
        Err(e) => {
            Ui::detect().error(&Failure::new(
                format!("cannot locate navctl: {}", san(&format!("{e:#}"))),
                "Nothing was changed. Rerun it by its full path.",
            ));
            return exit::code(exit::OPERATIONAL_ERROR);
        }
    };
    if !navd_src.is_file() {
        let dir = navd_src.parent().unwrap_or(&navd_src);
        Ui::detect().error(&Failure::new(
            format!(
                "no navd beside navctl in {}, so there is no service to install",
                san(&dir.display().to_string())
            ),
            "This install has only the navctl CLI, and scanning needs no service.",
        ));
        return exit::code(exit::OPERATIONAL_ERROR);
    }
    if !is_root() {
        Ui::detect().error(
            &Failure::new(
                "`service install` must run as root",
                "Nothing was changed. Run:",
            )
            .cmd(sudo_cmd("install")),
        );
        return exit::code(exit::OPERATIONAL_ERROR);
    }
    match install(
        &Layout::system(),
        &RealSystemOps,
        &navd_src,
        &install_owners(),
    ) {
        Ok(report) => {
            nav_core::safe_println!(
                "installed navd from {} (sha256 {})",
                report.source.display(),
                report.sha256
            );
            nav_core::safe_println!("navd installed and bootstrapped ({LABEL}).");
            exit::code(exit::CLEAN)
        }
        Err(e) => {
            Ui::detect().error(
                &Failure::new(
                    format!("install failed: {}", san(&format!("{e:#}"))),
                    "Install is safe to rerun. Once the cause above is fixed, run:",
                )
                .cmd(sudo_cmd("install")),
            );
            exit::code(exit::OPERATIONAL_ERROR)
        }
    }
}

pub fn run_uninstall() -> ExitCode {
    if !is_root() {
        Ui::detect().error(
            &Failure::new(
                "`service uninstall` must run as root",
                "Nothing was removed. Run:",
            )
            .cmd(sudo_cmd("uninstall")),
        );
        return exit::code(exit::OPERATIONAL_ERROR);
    }
    let report = uninstall(&Layout::system(), &RealSystemOps);
    for path in &report.removed {
        nav_core::safe_println!("removed {}", path.display());
    }
    // The FDA/TCC grant reset is best-effort and can't be asserted clean — say
    // so rather than implying a guarantee (§11.8). But if the reset itself
    // never ran (surfaced as a "tccutil reset " error below), don't claim it did.
    if report
        .errors
        .iter()
        .any(|e| e.starts_with("tccutil reset "))
    {
        nav_core::safe_println!(
            "Full Disk Access grant reset could not be run; check System Settings."
        );
    } else {
        nav_core::safe_println!(
            "Full Disk Access grant reset (best-effort); verify in System Settings if needed."
        );
    }

    if report.is_ok() {
        nav_core::safe_println!("navd uninstalled.");
        exit::code(exit::CLEAN)
    } else {
        let mut failure = Failure::new(
            "uninstall did not remove everything",
            "Uninstall is safe to rerun. Once the causes above are fixed, run:",
        )
        .cmd(sudo_cmd("uninstall"));
        failure.detail = report.errors.iter().map(|e| san(e)).collect();
        Ui::detect().error(&failure);
        exit::code(exit::OPERATIONAL_ERROR)
    }
}

pub fn run_status() -> ExitCode {
    let layout = Layout::system();
    for (label, path) in [
        ("navd binary", layout.helper_binary()),
        ("plist", layout.plist_path()),
        ("config dir", layout.config_dir()),
        ("state dir", layout.state_dir()),
    ] {
        let state = if path.exists() { "present" } else { "absent" };
        nav_core::safe_println!("{label:<12} {state}");
    }

    // launchctl's system domain is only reliably readable as root; without it,
    // report the job state as unknown rather than guessing "not loaded".
    if is_root() {
        let ops = RealSystemOps;
        match ops.is_loaded(LABEL) {
            Ok(true) => nav_core::safe_println!("{:<12} loaded", "launchd job"),
            Ok(false) => nav_core::safe_println!("{:<12} not loaded", "launchd job"),
            Err(e) => nav_core::safe_println!("{:<12} unknown ({e:#})", "launchd job"),
        }
        if matches!(ops.is_disabled(LABEL), Ok(true)) {
            nav_core::safe_println!("{:<12} disable override present", "launchd");
        }
    } else {
        nav_core::safe_println!(
            "{:<12} unknown (run as root to query launchd)",
            "launchd job"
        );
    }
    exit::code(exit::CLEAN)
}
