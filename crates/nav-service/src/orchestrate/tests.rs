use super::*;
use crate::ops::{Call, FakeSystemOps};
use std::sync::atomic::{AtomicU32, Ordering};

/// Unique temp prefix, cleaned up on drop — no external tempdir dep.
struct TempPrefix(PathBuf);

impl TempPrefix {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nav-service-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn layout(&self) -> Layout {
        Layout::under(&self.0)
    }
}

impl Drop for TempPrefix {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fake_navd(tp: &TempPrefix) -> PathBuf {
    let src = tp.0.join("navd-src");
    fs::write(&src, b"#!/bin/sh\nsleep 1\n").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    src
}

/// The current uid, read off a file this process creates.
fn me() -> u32 {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nav-service-uid-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&p, b"").unwrap();
    let uid = fs::metadata(&p).unwrap().uid();
    let _ = fs::remove_file(&p);
    uid
}

fn mode_err(mode: u32) -> String {
    let tp = TempPrefix::new();
    let src = fake_navd(&tp);
    fs::set_permissions(&src, fs::Permissions::from_mode(mode)).unwrap();
    let err = install(&tp.layout(), &FakeSystemOps::new(), &src, &[me()]).unwrap_err();
    format!("{err:#}")
}

#[test]
fn state_dir_private() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    install(&layout, &FakeSystemOps::new(), &fake_navd(&tp), &[me()]).unwrap();
    let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(layout.state_dir()), 0o700);
    assert_eq!(mode(layout.config_dir()), 0o700);
}

#[test]
fn refuses_writable_helper_dir() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    fs::create_dir_all(layout.helper_dir()).unwrap();
    fs::set_permissions(layout.helper_dir(), fs::Permissions::from_mode(0o775)).unwrap();
    let ops = FakeSystemOps::new();
    let err = install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap_err();
    assert!(format!("{err:#}").contains("writable"));
    assert!(!layout.helper_binary().exists());
    assert!(!ops.calls().iter().any(|c| matches!(c, Call::Bootstrap(_))));
}

#[test]
fn refuses_symlinked_helper_dir() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let elsewhere = tp.0.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::create_dir_all(layout.helper_dir().parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, layout.helper_dir()).unwrap();
    let err = install(&layout, &FakeSystemOps::new(), &fake_navd(&tp), &[me()]).unwrap_err();
    assert!(format!("{err:#}").contains("not a directory"));
    assert!(!elsewhere.join("navd").exists());
}

#[test]
fn refuses_group_writable() {
    assert!(mode_err(0o775).contains("writable"));
}

#[test]
fn refuses_world_writable() {
    assert!(mode_err(0o757).contains("writable"));
}

/// An owner outside the allowed list is refused and nothing is installed.
#[test]
fn refuses_other_owner() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let src = fake_navd(&tp);
    let other = me().wrapping_add(1);
    let err = install(&layout, &FakeSystemOps::new(), &src, &[other]).unwrap_err();
    assert!(format!("{err:#}").contains("allowed uids"));
    assert!(!layout.helper_binary().exists());
}

/// A symlinked source (Homebrew style) is followed; the report names the
/// resolved target.
#[test]
fn follows_symlink() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let real = fs::canonicalize(fake_navd(&tp)).unwrap();
    let link = tp.0.join("navd-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let report = install(&layout, &FakeSystemOps::new(), &link, &[me()]).unwrap();
    assert_eq!(report.source, real);
    assert_eq!(
        fs::read(layout.helper_binary()).unwrap(),
        fs::read(&real).unwrap()
    );
}

/// SHA-256 of "abc" is a published test vector.
#[test]
fn reports_sha256() {
    let tp = TempPrefix::new();
    let src = tp.0.join("navd-abc");
    fs::write(&src, b"abc").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o755)).unwrap();
    let report = install(&tp.layout(), &FakeSystemOps::new(), &src, &[me()]).unwrap();
    assert_eq!(
        report.sha256,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn install_creates_every_artifact_and_signs_the_copy() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();

    assert!(layout.helper_binary().is_file());
    assert!(layout.config_dir().is_dir());
    assert!(layout.state_dir().is_dir());
    assert_eq!(
        fs::read_to_string(layout.plist_path()).unwrap(),
        layout.render_plist()
    );

    let calls = ops.calls();
    assert!(calls.contains(&Call::CodesignAdhoc {
        path: layout.helper_binary(),
        identifier: CODESIGN_ID.into(),
    }));
    assert!(calls.contains(&Call::ChownRoot(layout.helper_binary())));
    assert!(calls.contains(&Call::Bootstrap(layout.plist_path())));
}

#[test]
fn install_sets_root_owned_perms_on_a_helper_dir_it_creates() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    assert!(
        ops.calls().contains(&Call::ChownRoot(layout.helper_dir())),
        "a helper dir we create must be chowned root:wheel, not left to umask"
    );
}

#[test]
fn install_does_not_repermission_a_preexisting_shared_helper_dir() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    fs::create_dir_all(layout.helper_dir()).unwrap();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    assert!(
        !ops.calls().contains(&Call::ChownRoot(layout.helper_dir())),
        "must not chown a shared helper dir another installer already owns"
    );
}

#[test]
fn install_is_idempotent_and_rebootstraps() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    let src = fake_navd(&tp);
    install(&layout, &ops, &src, &[me()]).unwrap();
    install(&layout, &ops, &src, &[me()]).unwrap(); // must not error
                                                    // Second install saw a loaded job and tore it out before re-bootstrapping.
    assert!(ops.calls().contains(&Call::Bootout(LABEL.into())));
}

#[test]
fn install_unlinks_a_preexisting_binary_before_copying() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let bin = layout.helper_binary();
    fs::create_dir_all(bin.parent().unwrap()).unwrap();
    fs::write(&bin, b"stale binary").unwrap();
    let ops = FakeSystemOps::new();
    let src = fake_navd(&tp);

    install(&layout, &ops, &src, &[me()]).unwrap();

    assert_eq!(fs::read(&bin).unwrap(), fs::read(&src).unwrap());
}

#[test]
fn install_skips_enable_when_not_disabled() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();

    let calls = ops.calls();
    assert!(
        !calls.contains(&Call::Enable(LABEL.into())),
        "a clean install must not write an enabled record"
    );
    assert!(calls.contains(&Call::Bootstrap(layout.plist_path())));
}

#[test]
fn install_clears_a_disable_override() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::preloaded();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();

    let calls = ops.calls();
    assert!(
        calls.contains(&Call::Enable(LABEL.into())),
        "a real disable override must be cleared"
    );
    assert!(calls.contains(&Call::Bootstrap(layout.plist_path())));
}

#[test]
fn bootout_waits_for_unload() {
    let ops = FakeSystemOps::preloaded();
    ops.set_bootout_lag(3);
    bootout_and_wait(&ops, LABEL, BOOTOUT_WAIT, Duration::ZERO).unwrap();
    assert!(!ops.is_loaded(LABEL).unwrap());
}

#[test]
fn bootout_wait_times_out() {
    let ops = FakeSystemOps::preloaded();
    ops.set_bootout_lag(u32::MAX);
    let err = bootout_and_wait(&ops, LABEL, Duration::ZERO, Duration::ZERO).unwrap_err();
    assert!(err.to_string().contains(LABEL), "{err:#}");
}

#[test]
fn lagging_bootout_still_clean() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    ops.set_bootout_lag(2);
    let src = fake_navd(&tp);
    install(&layout, &ops, &src, &[me()]).unwrap();
    install(&layout, &ops, &src, &[me()]).unwrap();
    let report = uninstall(&layout, &ops);
    assert!(report.is_ok(), "uninstall errors: {:?}", report.errors);
    assert!(residue(&layout, &ops).unwrap().is_clean());
}

#[test]
fn uninstall_then_residue_is_clean() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();

    let report = uninstall(&layout, &ops);
    assert!(report.is_ok(), "uninstall errors: {:?}", report.errors);
    assert!(residue(&layout, &ops).unwrap().is_clean());
    // The empty shared helper dir we created was reclaimed.
    assert!(!layout.helper_dir().exists());
}

#[test]
fn on_disk_without_launchd() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    assert!(on_disk(&layout).unwrap().is_empty());
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    assert!(on_disk(&layout).unwrap().contains(&layout.plist_path()));
    uninstall(&layout, &ops);
    assert!(on_disk(&layout).unwrap().is_empty());
    fs::create_dir_all(layout.state_dir().parent().unwrap()).unwrap();
    let stray = layout.state_dir().with_file_name("navd.out.log");
    fs::write(&stray, "x").unwrap();
    assert_eq!(on_disk(&layout).unwrap(), vec![stray]);
}

#[test]
fn preexisting_empty_helper_dir_survives_install_and_uninstall() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    fs::create_dir_all(layout.helper_dir()).unwrap();
    let ops = FakeSystemOps::new();
    assert!(
        residue(&layout, &ops).unwrap().is_clean(),
        "a pre-existing empty dir is not residue before any install"
    );
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    assert!(!layout.helper_dir_marker().exists());

    let report = uninstall(&layout, &ops);
    assert!(report.is_ok(), "uninstall errors: {:?}", report.errors);
    assert!(
        layout.helper_dir().is_dir(),
        "must not reclaim a dir we didn't create"
    );
    assert!(residue(&layout, &ops).unwrap().is_clean());
}

#[test]
fn install_marks_a_helper_dir_it_creates_and_uninstall_clears_the_marker() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    assert!(layout.helper_dir_marker().is_file());
    // A re-install over our own dir keeps the marker.
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    assert!(layout.helper_dir_marker().is_file());

    uninstall(&layout, &ops);
    assert!(!layout.helper_dir().exists());
    assert!(!layout.helper_dir_marker().exists());
}

#[test]
fn uninstall_crash_after_reclaiming_helper_dir_leaves_the_marker_as_residue() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    // Helper dir gone, marker (in the state dir) not yet removed.
    fs::remove_file(layout.helper_binary()).unwrap();
    fs::remove_dir(layout.helper_dir()).unwrap();

    let report = residue(&layout, &ops).unwrap();
    assert!(report.fs_residue.contains(&layout.state_dir()));
    // Re-running uninstall finishes the job.
    let report = uninstall(&layout, &ops);
    assert!(report.is_ok(), "errors: {:?}", report.errors);
    assert!(residue(&layout, &ops).unwrap().is_clean());
}

#[test]
fn uninstall_tolerates_partial_install() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    // Only the plist exists — install died partway.
    fs::create_dir_all(layout.plist_path().parent().unwrap()).unwrap();
    fs::write(layout.plist_path(), "partial").unwrap();

    let report = uninstall(&layout, &ops);
    assert!(report.is_ok(), "errors: {:?}", report.errors);
    assert!(residue(&layout, &ops).unwrap().is_clean());
}

#[test]
fn uninstall_keeps_the_marker_when_reclaiming_the_helper_dir_fails() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    fs::remove_file(layout.helper_binary()).unwrap();
    let dir = layout.helper_dir();
    // An unreadable dir makes the emptiness check fail.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&dir).is_ok() {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        return; // running as root: permissions don't bite
    }

    let report = uninstall(&layout, &ops);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!report.is_ok());
    assert!(layout.helper_dir_marker().is_file(), "marker must survive");

    let report = uninstall(&layout, &ops);
    assert!(report.is_ok(), "errors: {:?}", report.errors);
    assert!(!dir.exists());
    assert!(residue(&layout, &ops).unwrap().is_clean());
}

#[test]
fn uninstall_leaves_a_nonempty_shared_dir_alone() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    // Another installer's helper lands in the shared dir.
    let foreign = layout.helper_dir().join("other-helper");
    fs::write(&foreign, b"not ours").unwrap();

    uninstall(&layout, &ops);
    assert!(
        layout.helper_dir().is_dir(),
        "must not reclaim a shared dir in use"
    );
    assert!(
        foreign.is_file(),
        "must not delete another installer's file"
    );
    // A non-empty shared dir holding no navd-named file is not our residue.
    assert!(residue(&layout, &ops).unwrap().is_clean());
}

#[test]
fn residue_flags_a_leftover_file() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    // Simulate a teardown that missed the state dir.
    fs::remove_file(layout.helper_binary()).unwrap();
    fs::remove_file(layout.plist_path()).unwrap();
    fs::remove_dir_all(layout.config_dir()).unwrap();

    let report = residue(&layout, &ops).unwrap();
    assert!(!report.is_clean());
    assert!(report.fs_residue.contains(&layout.state_dir()));
}

#[test]
fn residue_name_sweep_catches_unmanaged_artifact() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    // A stray navd-named plist the manifest doesn't know about.
    let dir = layout.plist_path().parent().unwrap().to_path_buf();
    fs::create_dir_all(&dir).unwrap();
    let stray = dir.join("com.nav.navd.helper.plist");
    fs::write(&stray, "stray").unwrap();

    let report = residue(&layout, &ops).unwrap();
    assert!(report.swept_extras.contains(&stray));
    assert!(!report.is_clean());
}

#[test]
fn residue_name_sweep_ignores_an_unrelated_foreign_file() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    // A foreign file that merely contains "navd" as a substring, not ours —
    // keeps the shared helper dir non-empty across uninstall (like the
    // `uninstall_leaves_a_nonempty_shared_dir_alone` case).
    let foreign = layout.helper_dir().join("com.other.mynavdhelper");
    fs::write(&foreign, "not ours").unwrap();
    uninstall(&layout, &ops);

    let report = residue(&layout, &ops).unwrap();
    assert!(
        !report.swept_extras.contains(&foreign),
        "must not sweep an unrelated file that merely contains \"navd\""
    );
    assert!(report.is_clean());
}

#[test]
fn residue_flags_a_dangling_symlink_at_a_managed_path() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();
    // Simulate a teardown that left a broken symlink where the binary was.
    fs::remove_file(layout.helper_binary()).unwrap();
    std::os::unix::fs::symlink("/nonexistent/target", layout.helper_binary()).unwrap();

    let report = residue(&layout, &ops).unwrap();
    assert!(report.fs_residue.contains(&layout.helper_binary()));
    assert!(!report.is_clean());
}

#[test]
fn residue_flags_a_sticky_disable_override() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    // Loaded job cleared, but a disable override lingers.
    let ops = FakeSystemOps::preloaded();
    ops.bootout(LABEL).unwrap();
    let report = residue(&layout, &ops).unwrap();
    assert!(report.launchd_disabled);
    assert!(!report.is_clean());
}

#[test]
fn uninstall_skips_enable_when_not_disabled() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::new();
    install(&layout, &ops, &fake_navd(&tp), &[me()]).unwrap();

    let report = uninstall(&layout, &ops);
    assert!(report.is_ok(), "uninstall errors: {:?}", report.errors);
    assert!(
        !ops.calls().contains(&Call::Enable(LABEL.into())),
        "uninstall must not write an enabled record when none was disabled"
    );
    assert!(residue(&layout, &ops).unwrap().is_clean());
}

#[test]
fn uninstall_clears_a_real_disable_override() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::preloaded();

    uninstall(&layout, &ops);
    assert!(
        ops.calls().contains(&Call::Enable(LABEL.into())),
        "a real disable override must be cleared"
    );
    assert!(!residue(&layout, &ops).unwrap().launchd_disabled);
}

#[test]
fn uninstall_leaves_a_benign_enabled_record_that_stays_clean() {
    let tp = TempPrefix::new();
    let layout = tp.layout();
    let ops = FakeSystemOps::preloaded();

    uninstall(&layout, &ops);
    let report = residue(&layout, &ops).unwrap();
    assert!(
        report.launchd_enabled_record,
        "clearing a real override leaves a benign enabled record"
    );
    assert!(
        report.is_clean(),
        "a benign enabled record must not defeat clean"
    );
}
