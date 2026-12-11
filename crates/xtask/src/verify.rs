//! `verify`: drives the install/uninstall/residue orchestration end to end
//! (§11.10). `--fake` uses a temp prefix and `FakeSystemOps` (what CI runs);
//! `--real` uses `/` and `RealSystemOps` under sudo, through the same calls.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};

use nav_service::{
    install, install_owners, navd_beside_current_exe, residue, uninstall, FakeSystemOps, Layout,
    RealSystemOps, CODESIGN_ID, LABEL,
};

pub fn fake() -> Result<()> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let tempdir =
        std::env::temp_dir().join(format!("nav-xtask-verify-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&tempdir).with_context(|| format!("creating {}", tempdir.display()))?;

    let result = run_fake(&tempdir);
    if result.is_ok() {
        let _ = std::fs::remove_dir_all(&tempdir);
    }
    result
}

fn run_fake(tempdir: &std::path::Path) -> Result<()> {
    let placeholder = tempdir.join("navd-placeholder");
    std::fs::write(&placeholder, b"navd")
        .with_context(|| format!("writing {}", placeholder.display()))?;
    // install refuses a group-writable source, which a 002 umask would give.
    std::fs::set_permissions(
        &placeholder,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )?;

    let layout = Layout::under(tempdir);
    let ops = FakeSystemOps::new();

    println!("installing...");
    // SAFETY: getuid takes no arguments and never fails.
    let uid = unsafe { libc::getuid() };
    install(&layout, &ops, &placeholder, &[uid])?;

    ensure!(layout.helper_binary().is_file(), "helper binary missing");
    ensure!(layout.plist_path().is_file(), "plist missing");
    ensure!(layout.config_dir().is_dir(), "config dir missing");
    ensure!(layout.state_dir().is_dir(), "state dir missing");
    ensure!(
        std::fs::read_to_string(layout.plist_path())? == layout.render_plist(),
        "plist contents don't match the golden render"
    );

    let calls = ops.calls();
    for expected in [
        nav_service::Call::Bootstrap(layout.plist_path()),
        nav_service::Call::ChownRoot(layout.helper_binary()),
        nav_service::Call::ChownRoot(layout.helper_dir()),
        nav_service::Call::ChownRoot(layout.config_dir()),
        nav_service::Call::ChownRoot(layout.state_dir()),
        nav_service::Call::CodesignAdhoc {
            path: layout.helper_binary(),
            identifier: CODESIGN_ID.into(),
        },
    ] {
        ensure!(
            calls.contains(&expected),
            "missing expected call: {expected:?}"
        );
    }
    ensure!(
        !calls.contains(&nav_service::Call::Enable(LABEL.into())),
        "a clean install must not write an enable override (zero residue, §11.10)"
    );
    println!("install: OK");

    // Re-install must be idempotent and tear out the now-loaded job first.
    install(&layout, &ops, &placeholder, &[uid])?;
    ensure!(
        ops.calls()
            .contains(&nav_service::Call::Bootout(LABEL.into())),
        "re-install did not bootout the previously loaded job"
    );
    println!("idempotent re-install: OK");

    let report = uninstall(&layout, &ops);
    ensure!(report.is_ok(), "uninstall errors: {:?}", report.errors);
    println!("uninstall: OK");

    ensure!(
        residue(&layout, &ops)?.is_clean(),
        "residue after uninstall is not clean"
    );
    ensure!(
        !layout.helper_dir().exists(),
        "helper dir we created was not reclaimed"
    );
    println!("residue: OK");

    println!("verify (fake): OK");
    Ok(())
}

pub fn real() -> Result<()> {
    // SAFETY: geteuid takes no arguments and never fails.
    let euid = unsafe { libc::geteuid() };
    ensure!(
        euid == 0,
        "verify --real must run as root (try: sudo cargo xtask verify --real)"
    );

    let navd = navd_beside_current_exe()?;
    if !navd.is_file() {
        bail!(
            "navd binary not found at {} — run `cargo build -p navd` first",
            navd.display()
        );
    }

    let layout = Layout::system();
    let ops = RealSystemOps;

    println!("installing...");
    let report = install(&layout, &ops, &navd, &install_owners())?;
    println!(
        "installed navd from {} (sha256 {})",
        report.source.display(),
        report.sha256
    );
    println!("install: OK");

    let report = uninstall(&layout, &ops);
    for path in &report.removed {
        println!("removed: {}", path.display());
    }
    for err in &report.errors {
        println!("error: {err}");
    }
    ensure!(report.is_ok(), "uninstall errors: {:?}", report.errors);
    println!("uninstall: OK");

    let res = residue(&layout, &ops)?;
    ensure!(
        res.is_clean(),
        "residue after uninstall is not clean: {res:?}"
    );
    println!("note: the TCC/FDA grant reset is best-effort and excluded from residue (§11.8)");

    println!("verify (real): OK");
    Ok(())
}
