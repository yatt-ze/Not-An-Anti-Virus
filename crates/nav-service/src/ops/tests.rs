use super::*;

#[test]
fn fake_simulates_launchd_state() {
    let f = FakeSystemOps::new();
    assert!(!f.is_loaded("x").unwrap());
    f.bootstrap(Path::new("/p.plist")).unwrap();
    assert!(f.is_loaded("x").unwrap());
    f.bootout("x").unwrap();
    assert!(!f.is_loaded("x").unwrap());
}

#[test]
fn fake_enable_clears_disable_override() {
    let f = FakeSystemOps::preloaded();
    assert!(f.is_disabled("x").unwrap());
    f.enable("x").unwrap();
    assert!(!f.is_disabled("x").unwrap());
}

#[test]
fn fake_enable_leaves_a_benign_enabled_record() {
    let f = FakeSystemOps::preloaded();
    f.enable("x").unwrap();
    assert_eq!(f.disable_record("x").unwrap(), Some(false));
    assert!(!f.is_disabled("x").unwrap());
}

#[test]
fn parse_disable_record_boolean_form() {
    assert_eq!(
        parse_disable_record("\"com.nav.navd\" => true", "com.nav.navd"),
        Some(true)
    );
    assert_eq!(
        parse_disable_record("\"com.nav.navd\" => false", "com.nav.navd"),
        Some(false)
    );
}

#[test]
fn parse_disable_record_word_form() {
    assert_eq!(
        parse_disable_record("\"com.nav.navd\" => disabled", "com.nav.navd"),
        Some(true)
    );
    assert_eq!(
        parse_disable_record("\"com.nav.navd\" => enabled", "com.nav.navd"),
        Some(false)
    );
}

#[test]
fn parse_disable_record_absent_label_is_none() {
    assert_eq!(
        parse_disable_record("\"com.other.thing\" => true", "com.nav.navd"),
        None
    );
}

#[test]
fn parse_disable_record_does_not_collide_on_substring() {
    // Only a longer, related label is present — must not match the shorter query.
    let text = "\"com.nav.navd.helper\" => true";
    assert_eq!(parse_disable_record(text, "com.nav.navd"), None);
}

#[test]
fn fake_records_calls_in_order() {
    let f = FakeSystemOps::new();
    f.chown_root(Path::new("/a")).unwrap();
    f.tccutil_reset("S", "id").unwrap();
    assert_eq!(
        f.calls(),
        vec![
            Call::ChownRoot(PathBuf::from("/a")),
            Call::TccutilReset {
                service: "S".into(),
                identifier: "id".into()
            },
        ]
    );
}
