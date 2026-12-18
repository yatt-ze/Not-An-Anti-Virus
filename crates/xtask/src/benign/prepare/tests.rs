use super::*;
use crate::benign::manifest::Manifest;
use crate::malware::hash::{file_digest, hex};
use crate::test_util::TempDir;
use sha2::{Digest, Sha256};

#[test]
fn names_scripts_safely() {
    assert_eq!(script_name("https://e.com/x/install.sh?a=b"), "install.sh");
    assert_eq!(script_name("https://e.com/"), "script");
    assert_eq!(script_name("https://e.com/.."), "script");
    assert_eq!(script_name("https://e.com/a%2Fb c"), "a2Fbc");
}

/// Puts `file` into the cache under its hash and returns a manifest item.
fn cached(t: &TempDir, file: &Path, kind: &str, url: &str) -> String {
    let m = file_digest(file).unwrap();
    let cache = t.path().join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::copy(file, cache.join(&m.sha256)).unwrap();
    format!(
        "[[item]]\nid = \"{kind}-1\"\ncategory = \"installer\"\nkind = \"{kind}\"\nurl = \"{url}\"\nsha256 = \"{}\"\nbytes = {}\n",
        m.sha256, m.bytes
    )
}

fn prep(t: &TempDir, text: &str) -> (Report, std::path::PathBuf) {
    let m = Manifest::parse(text).unwrap();
    let items: Vec<&Item> = m.items.iter().collect();
    let out = t.path().join("out");
    let r = prepare(&items, &t.path().join("cache"), &out).unwrap();
    (r, out)
}

#[test]
fn unpacks_tar_and_script() {
    let t = TempDir::new("benign-prep");
    let src = t.path().join("src");
    std::fs::create_dir_all(src.join("d")).unwrap();
    std::fs::write(src.join("d/f"), "hello").unwrap();
    let tar = t.path().join("a.tar");
    let st = Command::new("tar")
        .arg("-cf")
        .arg(&tar)
        .arg("-C")
        .arg(&src)
        .arg("d")
        .status()
        .expect("tar is required to run this test");
    assert!(st.success());
    let script = t.path().join("s");
    std::fs::write(&script, "#!/bin/sh\n").unwrap();
    let text = format!(
        "{}{}",
        cached(&t, &tar, "tar", "https://e.com/a.tar"),
        cached(&t, &script, "script", "https://e.com/i.sh")
    );
    let (r, out) = prep(&t, &text);
    assert_eq!((r.ok, r.failed), (2, 0), "{:?}", r.failures);
    assert_eq!(
        std::fs::read_to_string(out.join("tar-1/files/d/f")).unwrap(),
        "hello"
    );
    assert_eq!(
        std::fs::read_to_string(out.join("script-1/i.sh")).unwrap(),
        "#!/bin/sh\n"
    );
    let index = std::fs::read_to_string(out.join("index.tsv")).unwrap();
    assert_eq!(
        index,
        "tar-1\tinstaller\ttar\nscript-1\tinstaller\tscript\n"
    );
}

#[test]
fn missing_cache_fails() {
    let t = TempDir::new("benign-prep-miss");
    let h = hex(&Sha256::digest(b"x"));
    let text = format!(
        "[[item]]\nid = \"a\"\ncategory = \"drm\"\nkind = \"tar\"\nurl = \"https://e.com/a\"\nsha256 = \"{h}\"\nbytes = 1\n\n[[item]]\nid = \"b\"\ncategory = \"drm\"\nkind = \"tar\"\nurl = \"https://e.com/b\"\n"
    );
    let (r, _) = prep(&t, &text);
    assert_eq!((r.ok, r.failed), (0, 2));
    assert!(r.failures[0].1.contains("cache"));
    assert!(r.failures[1].1.contains("recorded"));
}

#[test]
fn rerun_replaces_old_dir() {
    let t = TempDir::new("benign-prep-rerun");
    let script = t.path().join("s");
    std::fs::write(&script, "x").unwrap();
    let text = cached(&t, &script, "script", "https://e.com/i.sh");
    let (_, out) = prep(&t, &text);
    std::fs::write(out.join("script-1/stale"), "").unwrap();
    let (r, out) = prep(&t, &text);
    assert_eq!(r.ok, 1);
    assert!(!out.join("script-1/stale").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn unpacks_zip_with_ditto() {
    let t = TempDir::new("benign-prep-zip");
    let src = t.path().join("Foo.app");
    std::fs::create_dir_all(src.join("Contents")).unwrap();
    std::fs::write(src.join("Contents/x"), "hi").unwrap();
    let zip = t.path().join("a.zip");
    let st = Command::new("ditto")
        .args(["-c", "-k", "--keepParent"])
        .arg(&src)
        .arg(&zip)
        .status()
        .unwrap();
    assert!(st.success());
    let text = cached(&t, &zip, "app", "https://e.com/Foo.zip");
    let (r, out) = prep(&t, &text);
    assert_eq!(r.ok, 1, "{:?}", r.failures);
    assert!(out.join("app-1/files/Foo.app/Contents/x").is_file());
}

/// #590: a cached file whose bytes don't match its record fails its item and
/// leaves no output, even where an earlier run prepared it.
#[test]
fn corrupt_cache_fails() {
    let t = TempDir::new("benign-prep-corrupt");
    let cache = t.path().join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    let put = |sha: &str, bytes: &str| std::fs::write(cache.join(sha), bytes).unwrap();
    let [good, dig, size] = ["good", "want", "sized"].map(|b| hex(&Sha256::digest(b)));
    put(&good, "good");
    put(&dig, "want");
    put(&size, "sized");
    let item = |id: &str, sha: &str, bytes: u64| {
        format!("[[item]]\nid = \"{id}\"\ncategory = \"drm\"\nkind = \"script\"\nurl = \"https://e.com/{id}.sh\"\nsha256 = \"{sha}\"\nbytes = {bytes}\n\n")
    };
    // `size` records one byte too many for its (correct) content.
    let text = item("ok", &good, 4) + &item("dig", &dig, 4) + &item("size", &size, 6);
    let (r, out) = prep(&t, &text);
    assert_eq!((r.ok, r.failed), (2, 1), "{:?}", r.failures);
    assert!(out.join("dig/dig.sh").is_file());

    put(&dig, "evil"); // same length, different bytes
    let (r, out) = prep(&t, &text);
    assert_eq!((r.ok, r.failed), (1, 2), "{:?}", r.failures);
    for (id, why) in &r.failures {
        assert!(why.contains("corrupt"), "{id}: {why}");
    }
    assert!(!out.join("dig/dig.sh").exists());
    assert!(!out.join("size/size.sh").exists());
    let index = std::fs::read_to_string(out.join("index.tsv")).unwrap();
    assert_eq!(index, "ok\tdrm\tscript\n");
}
