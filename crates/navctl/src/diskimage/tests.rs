use super::attach::*;
use super::hdiutil::*;
use super::mount::*;
use super::scratch::*;
use nav_core::engine::process::Captured;
use nav_core::PlistValue;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

fn dict(entries: Vec<(&str, PlistValue)>) -> PlistValue {
    PlistValue::Dict(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

fn entity(dev: &str, mount: Option<&str>, mountable: bool) -> PlistValue {
    let mut e = vec![
        ("dev-entry", PlistValue::String(dev.into())),
        ("potentially-mountable", PlistValue::Bool(mountable)),
    ];
    if let Some(m) = mount {
        e.push(("mount-point", PlistValue::String(m.into())));
    }
    dict(e)
}

/// A writable, suid-allowing volume fails the check; the mount tests in
/// `tests/cli/scan_disk_image.rs` cover a real image passing it.
#[cfg(target_os = "macos")]
#[test]
fn writable_volume_not_locked() {
    assert!(!locked_down(&std::env::temp_dir()));
    assert!(!locked_down(Path::new("/no/such/path")));
}

#[test]
fn attach_collects_every_volume_and_each_missing_one() {
    let run = Path::new("/s/1-ab");
    let plist = dict(vec![(
        "system-entities",
        PlistValue::Array(vec![
            entity("/dev/disk5", None, false),
            entity("/dev/disk5s1", Some("/s/1-ab/dmg.A"), true),
            entity("/dev/disk5s2", Some("/s/1-ab/dmg.B"), true),
            entity("/dev/disk5s3", None, true),
            entity("/dev/disk5s4", Some("/Volumes/X"), true),
        ]),
    )]);
    let got = parse_attach(&plist, run);
    assert_eq!(
        got.volumes,
        vec![
            (1, PathBuf::from("/s/1-ab/dmg.A")),
            (2, PathBuf::from("/s/1-ab/dmg.B"))
        ]
    );
    assert_eq!(got.gaps.len(), 2, "{:?}", got.gaps);
}

fn attach_efi(dev: &str, hint: (&str, &str)) -> Attached {
    let PlistValue::Dict(mut efi) = entity(dev, None, true) else {
        unreachable!()
    };
    efi.push((hint.0.into(), PlistValue::String(hint.1.into())));
    let plist = dict(vec![(
        "system-entities",
        PlistValue::Array(vec![
            entity("/dev/disk6", None, false),
            PlistValue::Dict(efi),
            entity("/dev/disk6s2", Some("/s/1-ab/dmg.A"), true),
        ]),
    )]);
    parse_attach(&plist, Path::new("/s/1-ab"))
}

/// An unmounted EFI slice of the image's disk is queued to mount and
/// keeps its number; its gap is added only if that fails (#300).
#[test]
fn efi_slice_queued() {
    for hint in [
        ("content-hint", "EFI"),
        (
            "unmapped-content-hint",
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
        ),
    ] {
        let got = attach_efi("/dev/disk6s1", hint);
        assert_eq!(got.efi, vec![(1, "/dev/disk6s1".to_string())]);
        assert_eq!(got.volumes, vec![(2, PathBuf::from("/s/1-ab/dmg.A"))]);
        assert!(got.gaps.is_empty(), "{:?}", got.gaps);
    }
    assert_eq!(
        efi_gap(1),
        "volume 1 (EFI system partition) was not mounted"
    );
}

/// An EFI entity whose `dev-entry` is not a slice of the image's disk is
/// never handed to diskutil and stays the named gap (#299).
#[test]
fn odd_efi_dev_gap() {
    for dev in [
        "/dev/disk9s1",
        "/dev/disk6",
        "/dev/disk6s",
        "/dev/disk6s1x",
        "/dev/rdisk6s1",
    ] {
        let got = attach_efi(dev, ("content-hint", "EFI"));
        assert!(got.efi.is_empty(), "{dev}");
        assert_eq!(got.gaps.len(), 1, "{dev}");
        assert!(
            got.gaps[0]
                .1
                .ends_with("(EFI system partition) was not mounted"),
            "{dev}: {:?}",
            got.gaps
        );
    }
}

/// A mounted EFI slice joins the volumes and a failed one adds a gap with
/// its reason, each in volume-number order.
#[test]
fn efi_merge_ordered() {
    let attached = Attached {
        volumes: vec![(3, PathBuf::from("/s/c"))],
        candidates: 4,
        gaps: vec![(2, "volume 2 on the image did not mount".into())],
        efi: vec![],
    };
    let outcomes = vec![
        (4, Ok(PathBuf::from("/s/efi.d"))),
        (1, Err("diskutil timed out".into())),
    ];
    let (volumes, gaps) = merge_efi(attached, outcomes);
    assert_eq!(
        volumes,
        vec![(3, PathBuf::from("/s/c")), (4, PathBuf::from("/s/efi.d"))]
    );
    assert_eq!(
        gaps,
        vec![
            "volume 1 (EFI system partition) was not mounted: diskutil timed out".to_string(),
            "volume 2 on the image did not mount".to_string(),
        ]
    );
}

fn numbers(listing: &[PlistValue]) -> Attached {
    let plist = dict(vec![(
        "system-entities",
        PlistValue::Array(listing.to_vec()),
    )]);
    parse_attach(&plist, Path::new("/s/1-ab"))
}

#[test]
fn volume_numbers_follow_slice_order() {
    let listing = [
        entity("/dev/disk5", None, false),
        entity("/dev/disk5s1", Some("/s/1-ab/a"), true),
        entity("/dev/disk5s2", Some("/s/1-ab/b"), true),
        entity("/dev/disk5s10", Some("/s/1-ab/j"), true),
    ];
    let want = numbers(&listing);
    assert_eq!(
        want.volumes,
        vec![
            (1, PathBuf::from("/s/1-ab/a")),
            (2, PathBuf::from("/s/1-ab/b")),
            (3, PathBuf::from("/s/1-ab/j")),
        ]
    );
    for order in [[3, 1, 0, 2], [2, 3, 1, 0], [1, 0, 3, 2], [0, 2, 1, 3]] {
        let shuffled: Vec<_> = order.iter().map(|&i| listing[i].clone()).collect();
        assert_eq!(numbers(&shuffled), want, "{order:?}");
    }
}

#[test]
fn unmounted_slice_keeps_its_number() {
    let listing = [
        entity("/dev/disk5s3", Some("/s/1-ab/c"), true),
        entity("/dev/disk5s2", None, true),
        entity("/dev/disk5s1", Some("/s/1-ab/a"), true),
        entity("/dev/disk5", None, false),
    ];
    let got = numbers(&listing);
    assert_eq!(
        got.volumes,
        vec![
            (1, PathBuf::from("/s/1-ab/a")),
            (3, PathBuf::from("/s/1-ab/c"))
        ]
    );
    assert_eq!(got.candidates, 3);
    assert_eq!(got.gaps.len(), 1);
}

#[test]
fn odd_dev_entries_sort_last_in_listing_order() {
    let no_dev = dict(vec![
        ("potentially-mountable", PlistValue::Bool(true)),
        ("mount-point", PlistValue::String("/s/1-ab/x".into())),
    ]);
    let listing = [
        no_dev,
        entity("/dev/disk5sX", Some("/s/1-ab/y"), true),
        entity("/dev/disk99999999999999999999s1", Some("/s/1-ab/z"), true),
        entity("/dev/disk5s2", Some("/s/1-ab/b"), true),
        entity("/dev/disk5s1", Some("/s/1-ab/a"), true),
    ];
    let names: Vec<_> = numbers(&listing)
        .volumes
        .iter()
        .map(|(n, p)| (*n, p.file_name().unwrap().to_str().unwrap().to_string()))
        .collect();
    let want: Vec<_> = [(1, "a"), (2, "b"), (3, "x"), (4, "y"), (5, "z")]
        .iter()
        .map(|(n, s)| (*n, s.to_string()))
        .collect();
    assert_eq!(names, want);
}

#[test]
fn info_gives_each_image_its_whole_disk_and_mounts() {
    let image = |whole: &str, mount: &str| {
        dict(vec![
            ("image-path", PlistValue::String(format!("/i{whole}.dmg"))),
            (
                "system-entities",
                PlistValue::Array(vec![
                    entity(whole, None, false),
                    entity(&format!("{whole}s1"), Some(mount), true),
                ]),
            ),
        ])
    };
    let info = dict(vec![(
        "images",
        PlistValue::Array(vec![
            image("/dev/disk5", "/s/1-ab/dmg.A"),
            image("/dev/disk7", "/Volumes/Mine"),
        ]),
    )]);
    let all = parse_info(&info).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].device.as_deref(), Some("/dev/disk5"));
    assert_eq!(all[0].image_path, Some(PathBuf::from("/i/dev/disk5.dmg")));
    assert!(all[0].refers_into(Path::new("/s/1-ab")));
    assert!(!all[1].refers_into(Path::new("/s/1-ab")));
    assert!(!all[0].refers_into(Path::new("/s/1-a")));
}

/// An attachment is ours by its image path alone (a volume unmounted
/// under it), or by a mount point; never by being the same image
/// attached from elsewhere.
#[test]
fn ownership_is_by_image_path_or_mount_point_under_the_run_dir() {
    let run = Path::new("/s/1-ab");
    let att = |image: &str, mounts: &[&str]| Attachment {
        device: Some("/dev/disk9".into()),
        image_path: Some(PathBuf::from(image)),
        mount_points: mounts.iter().map(PathBuf::from).collect(),
    };
    assert!(att("/s/1-ab/image.dmg", &[]).refers_into(run));
    assert!(att("/u/x.dmg", &["/s/1-ab/mnt/dmg.A"]).refers_into(run));
    assert!(!att("/u/x.dmg", &[]).refers_into(run));
    assert!(!att("/u/x.dmg", &["/Volumes/X"]).refers_into(run));
    assert!(!att("/s/1-abc/image.dmg", &[]).refers_into(run));
}

#[test]
fn an_info_result_without_an_image_list_is_not_empty() {
    assert_eq!(parse_info(&dict(vec![])), None);
    let empty = dict(vec![("images", PlistValue::Array(vec![]))]);
    assert_eq!(parse_info(&empty), Some(vec![]));
}

#[test]
fn each_volume_gone_from_its_mount_point_is_a_gap() {
    let vols = [(1, PathBuf::from("/s/a")), (2, PathBuf::from("/s/b"))];
    assert_eq!(vanished(&vols, |_| true), Vec::<String>::new());
    assert_eq!(
        vanished(&vols, |v| v.ends_with("a")),
        vec!["volume 2 was unmounted during the scan".to_string()]
    );
}

#[cfg(target_os = "macos")]
#[test]
fn only_a_mount_point_itself_is_one() {
    assert!(is_mount_point(Path::new("/")));
    assert!(!is_mount_point(Path::new("/usr/bin")));
    assert!(!is_mount_point(Path::new("/no/such/dir")));
}

#[test]
fn a_run_is_dead_when_its_lock_can_be_taken() {
    let unreachable = || -> bool { panic!("pid consulted") };
    assert!(run_is_dead(Lock::Free, unreachable));
    assert!(!run_is_dead(Lock::Held, unreachable));
    assert!(!run_is_dead(Lock::Unknown, unreachable));
    assert!(run_is_dead(Lock::Missing, || false));
    assert!(!run_is_dead(Lock::Missing, || true));
}

#[test]
fn a_held_run_lock_is_seen_as_held_and_a_released_one_as_free() {
    let root = std::env::temp_dir().join(format!("navctl-lock-test-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let (dir, lock) = create_run_dir(&root).unwrap();
    assert_eq!(probe_lock(&dir).0, Lock::Held);
    drop(lock);
    let (state, held) = probe_lock(&dir);
    assert_eq!(state, Lock::Free);
    assert!(held.is_some());
    drop(held);
    remove_run_dir(&dir).unwrap();
    assert!(!dir.exists());
    assert_eq!(probe_lock(&dir).0, Lock::Missing);
    let _ = std::fs::remove_dir(&root);
}

/// A temp root holding `victim`, which has a file, an empty directory and
/// an `mnt` directory with a file.
fn victim_root(name: &str) -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!("navctl-{name}-{}", std::process::id()));
    let victim = root.join("victim");
    std::fs::create_dir_all(victim.join("empty")).unwrap();
    std::fs::create_dir(victim.join("mnt")).unwrap();
    std::fs::write(victim.join("keep"), "keep").unwrap();
    std::fs::write(victim.join("mnt/keep"), "keep").unwrap();
    (root, victim)
}

fn assert_victim_intact(victim: &Path) {
    assert_eq!(std::fs::read(victim.join("keep")).unwrap(), b"keep");
    assert_eq!(std::fs::read(victim.join("mnt/keep")).unwrap(), b"keep");
    assert!(victim.join("empty").is_dir());
}

/// A symlinked mount directory is removed as a link (#689).
#[test]
fn symlinked_mnt_kept_out() {
    let (root, victim) = victim_root("mnt-link");
    let dir = root.join("1-a");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("lock"), "").unwrap();
    std::os::unix::fs::symlink(&victim, dir.join("mnt")).unwrap();
    let removed = remove_run_dir(&dir);
    assert_victim_intact(&victim);
    assert_eq!(removed, Ok(()));
    assert!(!dir.exists());
    std::fs::remove_dir_all(&root).unwrap();
}

/// A symlinked run directory is refused, its target untouched (#689).
#[test]
fn symlinked_run_dir_refused() {
    let (root, victim) = victim_root("run-link");
    let dir = root.join("1-a");
    std::os::unix::fs::symlink(&victim, &dir).unwrap();
    let removed = remove_run_dir(&dir);
    assert_victim_intact(&victim);
    assert!(removed.is_err());
    assert!(dir.is_symlink());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn real_run_dir_removed() {
    let (root, _) = victim_root("run-real");
    let dir = root.join("1-a");
    std::fs::create_dir_all(dir.join("mnt/vol")).unwrap();
    std::fs::write(dir.join("mnt/stray"), "").unwrap();
    std::fs::write(dir.join("image"), "").unwrap();
    assert_eq!(remove_run_dir(&dir), Ok(()));
    assert!(!dir.exists());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn run_dir_names_give_their_pid() {
    assert_eq!(owner_pid(OsStr::new("123-00ff")), Some(123));
    for bad in ["123", "123-", "abc-1", "-5-x", "0-x"] {
        assert_eq!(owner_pid(OsStr::new(bad)), None, "{bad}");
    }
    assert_eq!(disk_of("/dev/disk12").as_deref(), Some("/dev/disk12"));
    assert_eq!(disk_of("/dev/disk12s1").as_deref(), Some("/dev/disk12"));
    for bad in [
        "/dev/disk",
        "/dev/disks1",
        "/dev/disk1x",
        "/dev/disk1s",
        "/dev/rdisk1",
    ] {
        assert_eq!(disk_of(bad), None, "{bad}");
    }
    let entities = [entity("/dev/disk5s1", Some("/s/1-ab/mnt/dmg.A"), true)];
    assert_eq!(whole_disk(&entities).as_deref(), Some("/dev/disk5"));
    // An APFS image: the synthesized container's slice before the disk.
    let entities = [
        entity("/dev/disk6s1", Some("/s/1-ab/mnt/dmg.A"), true),
        entity("/dev/disk5s1", None, false),
        entity("/dev/disk5", None, false),
    ];
    assert_eq!(whole_disk(&entities).as_deref(), Some("/dev/disk5"));
}

/// What macOS 27.2 prints to stderr on an attach that succeeds.
const DEPRECATED: &str = "hdiutil: WARNING: 'hdiutil attach -readonly -nobrowse ...' is deprecated. Please use 'diskutil image attach --readOnly --mountOptions nobrowse ...' instead.\n";

fn finished(code: i32, stdout: &str, stderr: &str) -> Captured {
    use std::os::unix::process::ExitStatusExt;
    Captured {
        status: Some(std::process::ExitStatus::from_raw(code << 8)),
        stdout: stdout.into(),
        stdout_cut: false,
        stderr: stderr.into(),
        stderr_cut: false,
        timed_out: false,
    }
}

/// hdiutil's deprecation warning neither fails a call nor hides why one
/// failed (#678).
#[test]
fn deprecation_warning_ignored() {
    let args = [os("attach")];
    let plist = r#"<plist version="1.0"><dict><key>images</key><array/></dict></plist>"#;
    let ok = finished(0, plist, DEPRECATED);
    assert!(ok.success());
    let parsed = captured_plist(&ok).expect("a plist");
    assert_eq!(parse_info(&parsed), Some(vec![]));
    assert_eq!(plist_result(&args, Ok(ok)), Ok(parsed));

    let reason = "hdiutil: attach failed - no mountable file systems\n";
    let old_format = "hdiutil: attach failed - this format is deprecated\n";
    for (stderr, why) in [
        (
            format!("{reason}{DEPRECATED}"),
            "attach failed - no mountable file systems",
        ),
        (
            format!("{DEPRECATED}{reason}"),
            "attach failed - no mountable file systems",
        ),
        (DEPRECATED.to_string(), "hdiutil reported no reason"),
        (
            format!("{old_format}{DEPRECATED}"),
            "attach failed - this format is deprecated",
        ),
        (
            format!("{DEPRECATED}{old_format}"),
            "attach failed - this format is deprecated",
        ),
    ] {
        assert_eq!(
            plist_result(&args, Ok(finished(1, "", &stderr))),
            Err(format!("hdiutil attach failed: {why}"))
        );
    }
}
