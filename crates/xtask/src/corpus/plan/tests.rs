use super::*;

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Self {
        // Parallel tests can read the same clock tick (macOS has µs
        // resolution), so a per-process counter keeps the names apart.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let p =
            std::env::temp_dir().join(format!("nav-xtask-plan-{}-{nanos}-{n}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn files(&self, rel: &str, n: usize) -> PathBuf {
        let d = self.0.join(rel);
        fs::create_dir_all(&d).unwrap();
        for i in 0..n {
            fs::write(d.join(format!("f{i}")), b"x").unwrap();
        }
        d
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn paths(p: &Plan) -> Vec<(PathBuf, bool)> {
    p.chunks
        .iter()
        .map(|c| (c.path.clone(), c.recursive))
        .collect()
}

#[test]
fn small_dir_is_one_recursive_chunk() {
    let t = Tmp::new();
    t.files("small", 2);
    let p = plan(&[t.0.join("small")], 3);
    assert_eq!(paths(&p), vec![(t.0.join("small"), true)]);
}

#[test]
fn large_dir_splits_into_files_and_subdirs() {
    let t = Tmp::new();
    t.files("big", 2);
    t.files("big/a", 1);
    t.files("big/b", 5);
    t.files("big/b/deep", 1);
    let p = plan(&[t.0.join("big")], 3);
    let got = paths(&p);
    // big's 2 loose files fit: one top-level-only scan of big.
    assert!(got.contains(&(t.0.join("big"), false)));
    assert!(!got.contains(&(t.0.join("big/f0"), false)));
    assert!(got.contains(&(t.0.join("big/a"), true)));
    // b has 6 files (>= 3): split again; its 5 loose files don't fit
    // one chunk, so each is scanned alone.
    assert!(!got.contains(&(t.0.join("big/b"), true)));
    assert!(!got.contains(&(t.0.join("big/b"), false)));
    assert!(got.contains(&(t.0.join("big/b/deep"), true)));
    assert!(got.contains(&(t.0.join("big/b/f4"), false)));
    assert!(!got.contains(&(t.0.join("big"), true)));
}

#[test]
fn bundle_is_never_split() {
    let t = Tmp::new();
    t.files("apps/Big.app/Contents/Resources", 10);
    t.files("apps/other", 1);
    let p = plan(&[t.0.join("apps")], 3);
    let got = paths(&p);
    assert!(got.contains(&(t.0.join("apps/Big.app"), true)));
    assert!(got.contains(&(t.0.join("apps/other"), true)));
    assert!(!got
        .iter()
        .any(|(p, _)| p.starts_with(t.0.join("apps/Big.app/Contents"))));
    assert!(p.notes.iter().any(|n| n.contains("Big.app")));
}

#[test]
fn app_without_contents_is_a_plain_directory() {
    let t = Tmp::new();
    t.files("apps/Fake.app/a", 2);
    t.files("apps/other", 2);
    let p = plan(&[t.0.join("apps")], 3);
    assert!(!paths(&p).contains(&(t.0.join("apps/Fake.app/a"), true)));
    assert!(paths(&p).contains(&(t.0.join("apps/Fake.app"), true)));
}

#[cfg(unix)]
#[test]
fn symlinks_are_skipped_mid_walk_but_followed_as_root() {
    use std::os::unix::fs::symlink;
    let t = Tmp::new();
    let real = t.files("real", 4);
    let top = t.files("top", 1);
    symlink(&real, top.join("dirlink")).unwrap();
    symlink(top.join("f0"), top.join("filelink")).unwrap();
    // Links don't count toward the threshold nor become chunks.
    let roomy = Limits {
        files: 100,
        bytes: u64::MAX,
    };
    assert_eq!(measure(&top, roomy, false).unwrap().files, 1);
    let p = plan(std::slice::from_ref(&top), 100);
    assert_eq!(paths(&p), vec![(top.clone(), true)]);
    let split = plan(std::slice::from_ref(&top), 1);
    assert_eq!(paths(&split), vec![(top.join("f0"), false)]);

    // A symlink named as a root is followed.
    let root_link = t.0.join("rootlink");
    symlink(&real, &root_link).unwrap();
    let p = plan(std::slice::from_ref(&root_link), 100);
    assert_eq!(paths(&p), vec![(root_link, true)]);
}

#[test]
fn byte_limit_splits_a_dir_under_the_file_limit() {
    let t = Tmp::new();
    for sub in ["d/a", "d/b"] {
        fs::create_dir_all(t.0.join(sub)).unwrap();
        fs::write(t.0.join(sub).join("blob"), [0u8; 6]).unwrap();
    }
    let limits = Limits {
        files: 100,
        bytes: 10,
    };
    let p = plan_with(&[t.0.join("d")], limits);
    assert_eq!(
        paths(&p),
        vec![(t.0.join("d/a"), true), (t.0.join("d/b"), true)]
    );
}

#[test]
fn missing_roots_and_empty_dirs_are_noted() {
    let t = Tmp::new();
    fs::create_dir_all(t.0.join("empty")).unwrap();
    let p = plan(&[t.0.join("nope"), t.0.join("empty")], 3);
    assert!(p.chunks.is_empty());
    assert_eq!(p.notes.len(), 2);
    assert_eq!(p.unavailable, vec![t.0.join("nope")]);
}

#[test]
fn odd_roots_unavailable() {
    let t = Tmp::new();
    t.files("ok", 1);
    let device = PathBuf::from("/dev/null");
    let p = plan(&[t.0.join("ok"), device.clone()], 3);
    assert_eq!(paths(&p), vec![(t.0.join("ok"), true)]);
    assert_eq!(p.unavailable, vec![device]);
}

#[test]
fn unlistable_root_unavailable() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    t.files("ok", 1);
    let locked = t.files("locked", 1);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let listable = fs::read_dir(&locked).is_ok();
    let p = plan(&[t.0.join("ok"), locked.clone()], 3);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    if listable {
        return; // running as root
    }
    assert_eq!(paths(&p), vec![(t.0.join("ok"), true)]);
    assert_eq!(p.unavailable, vec![locked]);
}

#[test]
fn entry_error_fails() {
    let mid_error = [Ok(1), Err(io::Error::other("gone")), Ok(2)];
    assert!(all_entries(mid_error.into_iter()).is_err());
    let clean: [io::Result<i32>; 2] = [Ok(1), Ok(2)];
    assert_eq!(all_entries(clean.into_iter()).unwrap(), vec![1, 2]);
}

#[test]
fn file_root_is_a_single_file_chunk() {
    let t = Tmp::new();
    t.files("d", 1);
    let p = plan(&[t.0.join("d/f0")], 3);
    assert_eq!(paths(&p), vec![(t.0.join("d/f0"), false)]);
}

#[test]
fn unreadable_file_unavailable() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    t.files("d", 2);
    let locked = t.0.join("d/f1");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::File::open(&locked).is_ok();
    let p = plan(&[t.0.join("d/f0"), locked.clone()], 3);
    if readable {
        return; // running as root
    }
    assert_eq!(paths(&p), vec![(t.0.join("d/f0"), false)]);
    assert_eq!(p.unavailable, vec![locked]);
}

#[test]
fn unsearchable_root_unavailable() {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    t.files("ok", 1);
    t.files("locked/sub", 1);
    let locked = t.0.join("locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o400)).unwrap();
    let searchable = fs::metadata(locked.join("sub")).is_ok();
    let p = plan(&[t.0.join("ok"), locked.clone()], 3);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    if searchable {
        return; // running as root
    }
    assert_eq!(paths(&p), vec![(t.0.join("ok"), true)]);
    assert_eq!(p.unavailable, vec![locked]);
}
