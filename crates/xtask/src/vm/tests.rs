use super::*;

#[test]
fn sha_validation() {
    assert!(validate_sha(&"a".repeat(40)).is_ok());
    assert!(validate_sha(&"A".repeat(40)).is_err());
    assert!(validate_sha("abc").is_err());
    assert!(validate_sha(&format!("{}g", "a".repeat(39))).is_err());
}

#[test]
fn names_and_stale_filter() {
    assert_eq!(vm_name("nav-bench-run-", 5), "nav-bench-run-5");
    let list = "nav-bench-golden\nnav-bench-run-1\n nav-bench-run-5 \nother\n";
    assert_eq!(
        stale_vms(list, "nav-bench-run-", "nav-bench-run-5"),
        ["nav-bench-run-1"]
    );
}

#[test]
fn ok_within_reports_status_and_kills_hangs() {
    assert!(ok_within(&mut Command::new("true"), Duration::from_secs(5)));
    assert!(!ok_within(
        &mut Command::new("false"),
        Duration::from_secs(5)
    ));
    let t = Instant::now();
    let mut sleep = Command::new("sleep");
    sleep.arg("30");
    assert!(!ok_within(&mut sleep, Duration::from_millis(300)));
    assert!(t.elapsed() < Duration::from_secs(10));
}

#[test]
fn exit_mapping() {
    assert_eq!(map_exit(Some(0)), 0);
    assert_eq!(map_exit(Some(2)), 2);
    assert_eq!(map_exit(Some(1)), 1);
    assert_eq!(map_exit(Some(137)), 1);
    assert_eq!(map_exit(None), 1);
}
