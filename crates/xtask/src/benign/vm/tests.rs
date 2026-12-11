use super::*;

#[test]
fn golden_flag_rejected() {
    assert!(check_golden("nav-bench-golden").is_ok());
    assert!(check_golden("--help").is_err());
}

#[test]
fn guest_args_are_fixed() {
    let v = guest_args(&"a".repeat(40), true);
    assert_eq!(v, ["a".repeat(40), REF_NS.to_string(), "yes".to_string()]);
    assert_eq!(guest_args("c", false)[2], "no");
    // User input (script path, golden name) never reaches the guest argv or script text.
    assert!(!GUEST_SCRIPT.contains("xtask-benign-vm"));
}

#[test]
fn compare_args_are_fixed() {
    let (n, b) = ("n".repeat(40), "b".repeat(40));
    assert_eq!(compare_args(&n, &b), [n, b, REF_NS.to_string()]);
    assert!(!COMPARE_SCRIPT.contains(REF_NS));
}

#[test]
fn script_syntax() {
    crate::test_util::assert_sh_ok(GUEST_SCRIPT);
    crate::test_util::assert_sh_ok(COMPARE_SCRIPT);
}
