use super::*;
use std::fs;
use std::os::unix::fs::symlink;

fn temp_root(tag: &str) -> PathBuf {
    let p = crate::test_support::write_temp_file(tag, b"");
    fs::remove_file(&p).unwrap();
    fs::create_dir_all(p.join("sub")).unwrap();
    fs::write(p.join("sub/f"), b"inside").unwrap();
    p
}

#[test]
fn opens_nested_file() {
    let dir = temp_root("beneath-ok");
    let root = ScanRoot::open(&dir).unwrap();
    assert!(root.open_file(Path::new("sub/f")).is_ok());
    fs::remove_dir_all(&dir).unwrap();
}

/// Neither a symlinked leaf nor a symlinked parent is followed.
#[test]
fn refuses_symlink_components() {
    let dir = temp_root("beneath-link");
    symlink(dir.join("sub/f"), dir.join("leaf")).unwrap();
    symlink(dir.join("sub"), dir.join("linkdir")).unwrap();
    let root = ScanRoot::open(&dir).unwrap();
    assert!(root.open_file(Path::new("leaf")).is_err());
    assert!(root.open_file(Path::new("linkdir/f")).is_err());
    fs::remove_dir_all(&dir).unwrap();
}

fn listed(root: &ScanRoot, rel: &str) -> Vec<(OsString, FileType)> {
    let mut v: Vec<_> = root
        .list_dir(Path::new(rel))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// Names and lstat-like types; a directory symlink is not followed.
#[test]
fn lists_entries() {
    let dir = temp_root("beneath-list");
    symlink(dir.join("sub"), dir.join("linkdir")).unwrap();
    let root = ScanRoot::open(&dir).unwrap();
    let want = |n: &str, t| (OsString::from(n), t);
    assert_eq!(
        listed(&root, ""),
        vec![
            want("linkdir", FileType::Symlink),
            want("sub", FileType::Directory)
        ]
    );
    assert_eq!(listed(&root, "sub"), vec![want("f", FileType::RegularFile)]);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn list_refuses_symlinks() {
    let dir = temp_root("beneath-list-link");
    fs::create_dir(dir.join("sub/deeper")).unwrap();
    symlink(dir.join("sub"), dir.join("linkdir")).unwrap();
    let root = ScanRoot::open(&dir).unwrap();
    for rel in ["linkdir", "linkdir/deeper", "sub/f", "..", "/etc"] {
        assert!(root.list_dir(Path::new(rel)).is_err(), "{rel}");
    }
    assert!(root.list_dir(Path::new("sub/deeper")).is_ok());
    fs::remove_dir_all(&dir).unwrap();
}

/// A search-only directory (no read bit) is passed through, as the root
/// or below it, but not listed. Root ignores modes, hence the comparison.
#[test]
fn search_only_dirs() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_root("beneath-search");
    let sub = dir.join("sub");
    fs::create_dir(sub.join("deeper")).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o100)).unwrap();
    let root = ScanRoot::open(&dir).unwrap();
    let file_ok = root.open_file(Path::new("sub/f")).is_ok();
    let as_root = ScanRoot::open(&sub).and_then(|r| r.open_file(Path::new("f")));
    let deeper_ok = root.list_dir(Path::new("sub/deeper")).is_ok();
    let list_err = root.list_dir(Path::new("sub")).is_err();
    let std_err = fs::read_dir(&sub).is_err();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    assert!(file_ok);
    assert!(as_root.is_ok());
    assert!(deeper_ok);
    assert_eq!(list_err, std_err);
}

#[test]
fn refuses_non_normal_components() {
    let dir = temp_root("beneath-dots");
    let root = ScanRoot::open(&dir.join("sub")).unwrap();
    for rel in ["../sub/f", "/etc/hosts", "", "./f"] {
        let rel = Path::new(rel);
        assert!(root.open_file(rel).is_err(), "{}", rel.display());
    }
    assert!(root.open_file(Path::new("f")).is_ok());
    fs::remove_dir_all(&dir).unwrap();
}
