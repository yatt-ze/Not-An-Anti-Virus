use super::*;

#[test]
fn refs_are_per_run() {
    let (n, b) = bundle_refs("xtask-malware-vm", 7);
    assert_eq!(n, "refs/xtask-malware-vm/7/new");
    assert_eq!(b, "refs/xtask-malware-vm/7/base");
}
