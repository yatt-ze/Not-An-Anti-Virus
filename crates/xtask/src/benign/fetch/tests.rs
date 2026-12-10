use std::cell::Cell;

use super::*;
use crate::benign::manifest::Manifest;
use crate::malware::test_util::TempDir;
use crate::test_util::git;
use crate::test_util::sha_hex;

fn manifest(extra: &str) -> String {
    format!(
        "[[item]]\nid = \"a\"\ncategory = \"installer\"\nkind = \"pkg\"\nurl = \"https://e.com/a\"\n{extra}"
    )
}

fn recorded(body: &[u8]) -> String {
    manifest(&format!(
        "sha256 = \"{}\"\nbytes = {}\n",
        sha_hex(body),
        body.len()
    ))
}

/// Fetches with a download that serves `body` and counts its calls.
fn run(t: &TempDir, text: &str, body: &[u8], record: bool) -> (Summary, usize, std::path::PathBuf) {
    let mpath = t.path().join("benign.toml");
    std::fs::write(&mpath, text).unwrap();
    let m = Manifest::parse(text).unwrap();
    let calls = Cell::new(0);
    let download = |_: &str, dest: &Path| {
        calls.set(calls.get() + 1);
        std::fs::write(dest, body).map_err(|e| Problem::Tool(e.into()))
    };
    let bundle = |_: &str, _: &str, _: &Path| -> Result<(), Problem> { panic!("no git") };
    let src = Sources {
        download: &download,
        bundle: &bundle,
    };
    let items: Vec<&Item> = m.items.iter().collect();
    let rec = Record { manifest: &mpath };
    let s = fetch(
        &items,
        &t.path().join("cache"),
        &src,
        record.then_some(&rec),
    )
    .unwrap();
    (s, calls.get(), mpath)
}

#[test]
fn downloads_then_hits_cache() {
    let t = TempDir::new("benign-dl");
    let text = recorded(b"pkg");
    let (s, calls, _) = run(&t, &text, b"pkg", false);
    assert_eq!((s.report.ok, s.report.failed, calls), (1, 0, 1));
    assert!(blob_path(&t.path().join("cache"), &sha_hex(b"pkg")).is_file());
    let (s, calls, _) = run(&t, &text, b"unused", false);
    assert_eq!((s.report.ok, calls), (1, 0));
    let m = Manifest::parse(&text).unwrap();
    let v = verify(&m.items.iter().collect::<Vec<_>>(), &t.path().join("cache")).unwrap();
    assert_eq!((v.report.ok, v.report.failed), (1, 0));
}

#[test]
fn corrupt_cache_fails() {
    let t = TempDir::new("benign-bad");
    let text = recorded(b"pkg");
    run(&t, &text, b"pkg", false);
    let blob = blob_path(&t.path().join("cache"), &sha_hex(b"pkg"));
    std::fs::write(&blob, b"tampered").unwrap();
    let (s, calls, _) = run(&t, &text, b"pkg", false);
    assert_eq!((s.report.failed, s.refreshed, calls), (1, 0, 0));
    assert!(s.report.failures[0].1.contains("corrupt"));
    assert!(s.report.failures[0].1.contains("delete "));
    let m = Manifest::parse(&text).unwrap();
    let v = verify(&m.items.iter().collect::<Vec<_>>(), &t.path().join("cache")).unwrap();
    assert_eq!(v.report.failed, 1);
}

/// A changed URL without `--record` prints a refresh line and leaves
/// the item out; it is neither ok nor failed, and the manifest is untouched.
#[test]
fn drift_refreshes() {
    let t = TempDir::new("benign-drift");
    let text = recorded(b"old");
    let (s, calls, mpath) = run(&t, &text, b"new bytes", false);
    assert_eq!((s.report.ok, s.report.failed, s.refreshed), (0, 0, 1));
    assert_eq!(calls, 1);
    assert_eq!(std::fs::read_to_string(&mpath).unwrap(), text);
    let cache = t.path().join("cache");
    assert!(!blob_path(&cache, &sha_hex(b"new bytes")).exists());
    // Only the git dir remains: no stray temp download.
    assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 1);
}

#[test]
fn record_accepts_drift() {
    let t = TempDir::new("benign-rec");
    let text = format!("# keep\n{}", recorded(b"old"));
    let (s, _, mpath) = run(&t, &text, b"new bytes", true);
    assert_eq!((s.report.ok, s.refreshed), (1, 0));
    let now = std::fs::read_to_string(&mpath).unwrap();
    assert!(now.starts_with("# keep\n"));
    let m = Manifest::parse(&now).unwrap();
    assert_eq!(
        m.items[0].sha256.as_deref(),
        Some(sha_hex(b"new bytes").as_str())
    );
    assert_eq!(m.items[0].bytes, Some(9));
    assert!(blob_path(&t.path().join("cache"), &sha_hex(b"new bytes")).is_file());
}

#[test]
fn unrecorded_needs_record() {
    let t = TempDir::new("benign-unrec");
    let text = manifest("");
    let (s, calls, _) = run(&t, &text, b"pkg", false);
    assert_eq!((s.report.failed, calls), (1, 0));
    assert!(s.report.failures[0].1.contains("not recorded"));
    let (s, _, mpath) = run(&t, &text, b"pkg", true);
    assert_eq!(s.report.ok, 1);
    let m = Manifest::load(&mpath).unwrap();
    assert!(m.items[0].recorded());
    assert_eq!(m.items[0].bytes, Some(3));
}

#[test]
fn bundles_and_verifies_commit() {
    let t = TempDir::new("benign-git");
    let repo = t.path().join("up");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "--quiet"]);
    std::fs::write(repo.join("f"), "x").unwrap();
    git(&repo, &["add", "f"]);
    git(&repo, &["commit", "--quiet", "-m", "one"]);
    let commit = git(&repo, &["rev-parse", "HEAD"]);
    std::fs::write(repo.join("f"), "y").unwrap();
    git(&repo, &["commit", "--quiet", "-am", "two"]);

    let text = format!(
        "[[item]]\nid = \"g\"\ncategory = \"dev-tools\"\nkind = \"git\"\nrepo = \"o/r\"\ncommit = \"{commit}\"\n"
    );
    let m = Manifest::parse(&text).unwrap();
    let items: Vec<&Item> = m.items.iter().collect();
    let download = |_: &str, _: &Path| -> Result<(), Problem> { panic!("no url") };
    let up = repo.to_string_lossy().into_owned();
    let bundle = |_: &str, c: &str, d: &Path| bundle_commit(&up, c, d);
    let src = Sources {
        download: &download,
        bundle: &bundle,
    };
    let cache = t.path().join("cache");
    let s = fetch(&items, &cache, &src, None).unwrap();
    assert_eq!((s.report.ok, s.report.failed), (1, 0));
    assert!(bundle_path(&cache, &commit).is_file());
    assert_eq!(std::fs::read_dir(cache.join("git")).unwrap().count(), 1);
    let v = verify(&items, &cache).unwrap();
    assert_eq!(v.report.ok, 1);
    // The bundle holds the pinned commit only, not the later one.
    let b = bundle_path(&cache, &commit);
    let heads = git(&cache, &["bundle", "list-heads", &b.to_string_lossy()]);
    assert!(heads.starts_with(&commit), "{heads}");

    std::fs::write(&b, b"junk").unwrap();
    assert_eq!(verify(&items, &cache).unwrap().report.failed, 1);
}

#[test]
fn missing_commit_fails() {
    let t = TempDir::new("benign-nocommit");
    let repo = t.path().join("up");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "--quiet"]);
    std::fs::write(repo.join("f"), "x").unwrap();
    git(&repo, &["add", "f"]);
    git(&repo, &["commit", "--quiet", "-m", "one"]);
    let dest = t.path().join("out.bundle");
    let r = bundle_commit(&repo.to_string_lossy(), &"a".repeat(40), &dest);
    assert!(matches!(r, Err(Problem::Fail(w)) if w.contains("commit not found")));
    assert!(!dest.exists());
}
