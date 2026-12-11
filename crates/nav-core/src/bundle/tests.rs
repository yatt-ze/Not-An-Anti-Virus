use super::*;
use std::fs;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        // Process-wide counter, not just a timestamp: `as_nanos()` isn't
        // unique across threads, so parallel tests could collide on a dir.
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "nav-bundle-{}-{}-{:?}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_bundle(base: &Path, name: &str, exec: Option<&str>) -> PathBuf {
    let root = base.join(name);
    fs::create_dir_all(root.join("Contents/MacOS")).unwrap();
    fs::write(root.join("Contents/Info.plist"), b"<plist/>").unwrap();
    if let Some(exec) = exec {
        fs::write(root.join("Contents/MacOS").join(exec), b"#!/bin/sh\n").unwrap();
    }
    root
}

#[test]
fn detects_bundle_and_resolves_exec_by_name() {
    let tmp = TempDir::new();
    let root = make_bundle(&tmp.0, "Foo.app", Some("Foo"));

    let layout = BundleLayout::detect(&root).expect("should detect");
    assert_eq!(
        layout.main_executable,
        Some(root.join("Contents/MacOS/Foo"))
    );
}

#[test]
fn resolves_sole_exec_when_name_does_not_match() {
    let tmp = TempDir::new();
    let root = make_bundle(&tmp.0, "Foo.app", Some("launcher"));

    let layout = BundleLayout::detect(&root).unwrap();
    assert_eq!(
        layout.main_executable,
        Some(root.join("Contents/MacOS/launcher"))
    );
}

#[test]
fn info_plist_cfbundleexecutable_wins_over_the_naming_convention() {
    // NamedDiff.app: a binary Info.plist with CFBundleExecutable `realmain`
    // and a `Contents/MacOS/NamedDiff` decoy the convention would pick.
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/benign/NamedDiff.app");
    let layout = BundleLayout::detect(&fixture).expect("should detect");
    assert_eq!(
        layout.main_executable,
        Some(fixture.join("Contents/MacOS/realmain")),
    );
}

#[test]
fn repeated_cfbundleexecutable_resolves_as_corefoundation_does() {
    // Binary: one dict, both keys referencing a single "CFBundleExecutable"
    // string, values "a" then "b". `plutil -p` reads it as "a".
    let mut binary = b"bplist00\xd2\x01\x01\x02\x03\x5f\x10\x12".to_vec();
    binary.extend_from_slice(b"CFBundleExecutable\x51a\x51b\x08\x0d\x22\x24");
    binary.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 1]);
    for n in [4u64, 0, 38] {
        binary.extend_from_slice(&n.to_be_bytes());
    }
    let xml = b"<plist><dict><key>CFBundleExecutable</key><string>a</string>\
        <key>CFBundleExecutable</key><string>b</string></dict></plist>";

    for (info, want) in [(&binary[..], "a"), (&xml[..], "b")] {
        let tmp = TempDir::new();
        let root = make_bundle(&tmp.0, "Foo.app", Some("a"));
        fs::write(root.join("Contents/MacOS/b"), b"#!/bin/sh\n").unwrap();
        fs::write(root.join("Contents/Info.plist"), info).unwrap();
        let layout = BundleLayout::detect(&root).unwrap();
        assert_eq!(
            layout.main_executable,
            Some(root.join("Contents/MacOS").join(want))
        );
    }
}

#[test]
fn ambiguous_macos_dir_leaves_exec_unresolved_but_still_a_bundle() {
    let tmp = TempDir::new();
    let root = make_bundle(&tmp.0, "Foo.app", Some("a"));
    fs::write(root.join("Contents/MacOS/b"), b"#!/bin/sh\n").unwrap();

    let layout = BundleLayout::detect(&root).unwrap();
    assert_eq!(layout.main_executable, None);
}

#[test]
fn plain_directory_is_not_a_bundle() {
    let tmp = TempDir::new();
    let dir = tmp.0.join("notabundle");
    fs::create_dir_all(&dir).unwrap();
    assert!(BundleLayout::detect(&dir).is_none());

    let appish = tmp.0.join("weird.app");
    fs::create_dir_all(&appish).unwrap(); // no Contents/
    assert!(BundleLayout::detect(&appish).is_none());
}

#[test]
fn symlinked_members_are_not_followed() {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new();
    let outside = make_bundle(&tmp.0, "Outside.app", Some("Outside"));

    let linked_contents = tmp.0.join("A.app");
    fs::create_dir_all(&linked_contents).unwrap();
    symlink(outside.join("Contents"), linked_contents.join("Contents")).unwrap();
    assert!(BundleLayout::detect(&linked_contents).is_none());

    let linked_exec = make_bundle(&tmp.0, "B.app", None);
    symlink(
        outside.join("Contents/MacOS/Outside"),
        linked_exec.join("Contents/MacOS/B"),
    )
    .unwrap();
    assert_eq!(
        BundleLayout::detect(&linked_exec).unwrap().main_executable,
        None
    );

    let linked_macos = make_bundle(&tmp.0, "C.app", None);
    fs::remove_dir(linked_macos.join("Contents/MacOS")).unwrap();
    symlink(
        outside.join("Contents/MacOS"),
        linked_macos.join("Contents/MacOS"),
    )
    .unwrap();
    assert_eq!(
        BundleLayout::detect(&linked_macos).unwrap().main_executable,
        None
    );
}

#[test]
fn symlinked_info_plist_is_not_read() {
    let tmp = TempDir::new();
    let root = make_bundle(&tmp.0, "Foo.app", Some("Foo"));
    let decoy = tmp.0.join("decoy.plist");
    fs::write(
        &decoy,
        br#"<plist><dict><key>CFBundleExecutable</key><string>other</string></dict></plist>"#,
    )
    .unwrap();
    fs::write(root.join("Contents/MacOS/other"), b"#!/bin/sh\n").unwrap();
    fs::remove_file(root.join("Contents/Info.plist")).unwrap();
    std::os::unix::fs::symlink(&decoy, root.join("Contents/Info.plist")).unwrap();

    // The plist is ignored, so the naming convention picks `Foo`.
    let layout = BundleLayout::detect(&root).unwrap();
    assert_eq!(
        layout.main_executable,
        Some(root.join("Contents/MacOS/Foo"))
    );
    assert!(layout.info_plist_unread);
}

/// An XML Info.plist naming `real`, padded with a comment to `pad` bytes.
fn padded_bundle(tmp: &Path, pad: usize) -> PathBuf {
    let root = make_bundle(tmp, "Decoy.app", Some("Decoy"));
    fs::write(root.join("Contents/MacOS/real"), b"#!/bin/sh\n").unwrap();
    let plist = format!(
        "<?xml version=\"1.0\"?><plist><!--{}--><dict><key>CFBundleExecutable</key>\
         <string>real</string></dict></plist>",
        "x".repeat(pad)
    );
    fs::write(root.join("Contents/Info.plist"), plist).unwrap();
    root
}

#[test]
fn plist_under_cap_is_read() {
    let tmp = TempDir::new();
    let root = padded_bundle(&tmp.0, 1000);
    let layout = BundleLayout::detect(&root).unwrap();
    assert_eq!(
        layout.main_executable,
        Some(root.join("Contents/MacOS/real"))
    );
    assert!(!layout.info_plist_unread);
}

#[test]
fn oversized_plist_is_unread() {
    let tmp = TempDir::new();
    let root = padded_bundle(&tmp.0, (MAX_INFO_PLIST_BYTES as usize) + 10);
    let layout = BundleLayout::detect(&root).unwrap();
    assert_eq!(
        layout.main_executable,
        Some(root.join("Contents/MacOS/Decoy"))
    );
    assert!(layout.info_plist_unread);
}

#[test]
fn garbage_plist_is_unread() {
    let tmp = TempDir::new();
    let root = make_bundle(&tmp.0, "Foo.app", Some("Foo"));
    fs::write(root.join("Contents/Info.plist"), b"\x00\xff not a plist").unwrap();
    assert!(BundleLayout::detect(&root).unwrap().info_plist_unread);
}

#[test]
fn absent_plist_is_not_a_gap() {
    let tmp = TempDir::new();
    let root = make_bundle(&tmp.0, "Foo.app", Some("Foo"));
    fs::remove_file(root.join("Contents/Info.plist")).unwrap();
    let layout = BundleLayout::detect(&root).unwrap();
    assert!(!layout.info_plist_unread);
    assert_eq!(
        layout.main_executable,
        Some(root.join("Contents/MacOS/Foo"))
    );
}

#[test]
fn keyless_plist_is_not_a_gap() {
    let tmp = TempDir::new();
    let root = make_bundle(&tmp.0, "Foo.app", Some("Foo"));
    fs::write(
        root.join("Contents/Info.plist"),
        b"<plist><dict><key>A</key><string>b</string></dict></plist>",
    )
    .unwrap();
    assert!(!BundleLayout::detect(&root).unwrap().info_plist_unread);
}

#[test]
fn only_a_plist_code_resources_is_a_signature_manifest() {
    let tmp = TempDir::new();
    let sig = tmp.0.join("Contents/_CodeSignature");
    fs::create_dir_all(&sig).unwrap();
    let rel = Path::new("Contents/_CodeSignature/CodeResources");
    let abs = sig.join("CodeResources");
    let root = ScanRoot::open(&tmp.0).unwrap();
    let is_manifest = |rel: &Path| is_signature_manifest(&root, rel);

    fs::write(&abs, b"<?xml version=\"1.0\"?><plist/>").unwrap();
    assert!(is_manifest(rel));
    fs::write(&abs, b"bplist00\xd0\x08").unwrap();
    assert!(is_manifest(rel));

    // Named right but not a plist: scored.
    fs::write(&abs, b"#!/bin/sh\necho hi\n").unwrap();
    assert!(!is_manifest(rel));
    fs::write(&abs, b"<?xm").unwrap();
    assert!(!is_manifest(rel));

    // A plist under any other name or directory: scored.
    let other = sig.join("CodeDirectory");
    fs::write(&other, b"<?xml version=\"1.0\"?>").unwrap();
    assert!(!is_manifest(Path::new(
        "Contents/_CodeSignature/CodeDirectory"
    )));
    fs::write(tmp.0.join("Contents/Info.plist"), b"<?xml ?>").unwrap();
    assert!(!is_manifest(Path::new("Contents/Info.plist")));

    // A symlink to a real manifest, and a missing file: scored.
    fs::write(&other, b"<?xml version=\"1.0\"?>").unwrap();
    fs::remove_file(&abs).unwrap();
    assert!(!is_manifest(rel));
    std::os::unix::fs::symlink(&other, &abs).unwrap();
    assert!(!is_manifest(rel));
}
