use super::*;

#[test]
fn paths_join_the_prefix() {
    let l = Layout::under("/tmp/navtest");
    assert_eq!(
        l.helper_binary(),
        PathBuf::from("/tmp/navtest/Library/PrivilegedHelperTools/navd")
    );
    assert_eq!(
        l.plist_path(),
        PathBuf::from("/tmp/navtest/Library/LaunchDaemons/com.nav.navd.plist")
    );
    assert_eq!(l.config_dir(), PathBuf::from("/tmp/navtest/etc/navd"));
    assert_eq!(
        l.state_dir(),
        PathBuf::from("/tmp/navtest/private/var/db/navd")
    );
}

#[test]
fn system_layout_roots_at_slash() {
    let l = Layout::system();
    assert_eq!(
        l.helper_binary(),
        PathBuf::from("/Library/PrivilegedHelperTools/navd")
    );
}

#[test]
fn manifest_covers_every_created_path() {
    let l = Layout::under("/tmp/navtest");
    let m = l.manifest();
    for p in [
        l.plist_path(),
        l.helper_binary(),
        l.config_dir(),
        l.state_dir(),
        l.helper_dir(),
    ] {
        assert!(
            m.fs.iter().any(|a| a.path == p),
            "manifest is missing {p:?}"
        );
    }
    assert!(m.fs.iter().any(|a| a.kind == FsKind::SharedDir));
}

#[test]
fn manifest_tracks_launchd_disable_override_and_tcc() {
    let m = Layout::system().manifest();
    assert!(m
        .system
        .iter()
        .any(|a| matches!(a, SystemArtifact::LaunchdJob { .. })));
    assert!(m
        .system
        .iter()
        .any(|a| matches!(a, SystemArtifact::DisableOverride { .. })));
    assert!(m
        .system
        .iter()
        .any(|a| matches!(a, SystemArtifact::TccGrant { .. })));
}

#[test]
fn plist_is_prefix_independent() {
    assert_eq!(
        Layout::system().render_plist(),
        Layout::under("/tmp/navtest").render_plist(),
        "plist contents must name canonical paths, not the prefix"
    );
}

#[test]
fn plist_matches_golden() {
    assert_eq!(
        Layout::system().render_plist(),
        include_str!("../tests/golden/com.nav.navd.plist"),
    );
}
