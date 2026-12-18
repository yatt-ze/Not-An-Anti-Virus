use super::*;

/// `x.plist` and `LaunchAgents/x` get different launchd decisions, so
/// they are scanned separately (#507).
#[test]
fn launchd_dir_class() {
    let a = Path::new("a.zip");
    assert_ne!(name_class(a, "x.plist"), name_class(a, "LaunchAgents/x"));
    assert!((0..NAME_CLASSES).contains(&name_class(a, "LaunchAgents/x.plist.sh")));
}
