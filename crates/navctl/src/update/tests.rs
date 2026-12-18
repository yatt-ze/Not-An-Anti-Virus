use super::leftovers::*;
use crate::lifecycle::Who;
use std::fs;
use std::path::Path;

#[test]
fn leftover_names() {
    assert_eq!(leftover_pid(".navctl-update.42.7", true), Some(42));
    assert_eq!(leftover_pid(".receipt.nav-update.42", false), Some(42));
    for bad in [
        ".navctl-update.42",
        ".navctl-update.4x.7",
        ".navctl-update.0.7",
        ".navctl-update.42.",
    ] {
        assert_eq!(leftover_pid(bad, true), None, "{bad}");
    }
    assert_eq!(leftover_pid(".receipt.nav-update.+42", false), None);
}

#[test]
fn sweep_dead_only() {
    let tmp = fs::canonicalize(std::env::temp_dir()).unwrap();
    let home = tmp.join(format!("nav-sweep-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    let (bin, data) = (home.join(".local/bin"), home.join(".local/share/nav"));
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&data).unwrap();
    // No process has the first pid on macOS or Linux; the parent is live.
    // SAFETY: getppid takes no arguments and never fails.
    let (dead, live) = (2_000_000_000, unsafe { libc::getppid() });
    fs::create_dir_all(bin.join(format!("{SCRATCH_PREFIX}{dead}.1/stage"))).unwrap();
    fs::create_dir(bin.join(format!("{SCRATCH_PREFIX}{live}.1"))).unwrap();
    fs::write(bin.join(format!("{SCRATCH_PREFIX}{dead}.2")), "not a dir").unwrap();
    fs::write(data.join(format!("{RECEIPT_TMP_PREFIX}{dead}")), "").unwrap();
    fs::write(data.join(format!("{RECEIPT_TMP_PREFIX}{live}")), "").unwrap();
    let own = std::process::id();
    fs::write(data.join(format!("{RECEIPT_TMP_PREFIX}{own}")), "").unwrap();
    let who = Who {
        root: false,
        uid: None,
        home: home.clone(),
        home_canon: home.clone(),
    };
    sweep_update_leftovers(&who, &bin);
    let names = |d: &Path| {
        let mut v: Vec<String> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    };
    let mut want = vec![
        format!("{SCRATCH_PREFIX}{dead}.2"),
        format!("{SCRATCH_PREFIX}{live}.1"),
    ];
    want.sort();
    assert_eq!(names(&bin), want);
    assert_eq!(names(&data), [format!("{RECEIPT_TMP_PREFIX}{live}")]);
    fs::remove_dir_all(&home).unwrap();
}
