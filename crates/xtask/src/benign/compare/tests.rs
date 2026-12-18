use super::*;
use crate::benign::fetch::bundle_commit;
use crate::benign::manifest::Manifest;
use crate::malware::hash::file_digest;
use crate::test_util::{git, TempDir};

fn item(kind: &str, url: &str) -> Item {
    let text =
        format!("[[item]]\nid = \"a\"\ncategory = \"drm\"\nkind = \"{kind}\"\nurl = \"{url}\"\n");
    Manifest::parse(&text).unwrap().items.remove(0)
}

#[test]
fn names_follow_the_url() {
    assert_eq!(
        published_name(&item("dmg", "https://e.com/A_1.dmg")),
        "A_1.dmg"
    );
    assert_eq!(
        published_name(&item("dmg", "https://e.com/download")),
        "download.dmg"
    );
    assert_eq!(published_name(&item("app", "https://e.com/get")), "get.zip");
    assert_eq!(
        published_name(&item("app", "https://e.com/App-2.1")),
        "App-2.1.zip"
    );
    assert_eq!(
        published_name(&item("pkg", "https://e.com/dl.php")),
        "dl.php.pkg"
    );
    assert_eq!(published_name(&item("dmg", "https://e.com/A.DMG")), "A.DMG");
    assert_eq!(
        published_name(&item("tar", "https://e.com/x.tar.xz")),
        "x.tar.xz"
    );
    assert_eq!(published_name(&item("tar", "https://e.com/x.tgz")), "x.tgz");
    assert_eq!(
        published_name(&item("tar", "https://e.com/x.gz")),
        "x.gz.tar"
    );
    assert_eq!(
        published_name(&item("script", "https://e.com/install")),
        "install"
    );
}

#[test]
fn stages_downloads_and_checkouts() {
    let t = TempDir::new("benign-stage");
    let cache = t.path().join("cache");
    std::fs::create_dir_all(cache.join("git")).unwrap();

    let blob_src = t.path().join("blob");
    std::fs::write(&blob_src, "dmg bytes").unwrap();
    let m = file_digest(&blob_src).unwrap();
    std::fs::copy(&blob_src, cache.join(&m.sha256)).unwrap();

    let repo = t.path().join("up");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "--quiet"]);
    std::fs::write(repo.join("f"), "x").unwrap();
    git(&repo, &["add", "f"]);
    git(&repo, &["commit", "--quiet", "-m", "one"]);
    let commit = git(&repo, &["rev-parse", "HEAD"]);
    let bundle = bundle_path(&cache, &commit);
    assert!(bundle_commit(&repo.to_string_lossy(), &commit, &bundle).is_ok());

    let text = format!(
        "[[item]]\nid = \"d\"\ncategory = \"drm\"\nkind = \"dmg\"\nurl = \"https://e.com/X.dmg\"\nsha256 = \"{}\"\nbytes = {}\n\n\
         [[item]]\nid = \"g\"\ncategory = \"dev-tools\"\nkind = \"git\"\nrepo = \"o/r\"\ncommit = \"{commit}\"\n\n\
         [[item]]\nid = \"u\"\ncategory = \"drm\"\nkind = \"zip\"\nurl = \"https://e.com/u.zip\"\n\n\
         [[item]]\nid = \"m\"\ncategory = \"drm\"\nkind = \"pkg\"\nurl = \"https://e.com/m.pkg\"\nsha256 = \"{}\"\nbytes = 1\n",
        m.sha256,
        m.bytes,
        "0".repeat(64)
    );
    let manifest = Manifest::parse(&text).unwrap();
    let items: Vec<&Item> = manifest.items.iter().collect();
    let root = t.path().join("stage");
    let (plan, failed) = stage(&items, &cache, &root).unwrap();

    assert!(plan.mount_images);
    assert_eq!(plan.chunks.len(), 2);
    assert_eq!(plan.chunks[0].path, root.join("d/X.dmg"));
    assert!(!plan.chunks[0].recursive);
    assert_eq!(
        std::fs::read_to_string(&plan.chunks[0].path).unwrap(),
        "dmg bytes"
    );
    assert_eq!(plan.chunks[1].path, root.join("g/repo"));
    assert!(plan.chunks[1].recursive);
    assert!(root.join("g/repo/f").is_file());
    assert!(!root.join("g/repo/.git").exists());
    let ids: Vec<&str> = failed.iter().map(|(i, _)| i.as_str()).collect();
    assert_eq!(ids, ["u", "m"]);
    assert!(failed[0].1.contains("recorded") && failed[1].1.contains("cache"));
    // A rerun starts clean.
    std::fs::write(root.join("d/stale"), "").unwrap();
    stage(&items, &cache, &root).unwrap();
    assert!(!root.join("d/stale").exists());
}

/// #590: a cached file whose digest or size doesn't match its record is not
/// staged; it is reported as a failure, which makes the run unclean.
#[test]
fn corrupt_cache_not_staged() {
    let t = TempDir::new("benign-stage-corrupt");
    let cache = t.path().join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    let mut text = String::new();
    // (id, bytes stored, bytes recorded, size recorded)
    for (id, stored, recorded, size) in [
        ("ok", "good", "good", 4),
        ("dig", "evil", "want", 4),
        ("size", "sized", "sized", 6),
    ] {
        let src = t.path().join(id);
        std::fs::write(&src, recorded).unwrap();
        let sha = file_digest(&src).unwrap().sha256;
        std::fs::write(cache.join(&sha), stored).unwrap();
        text += &format!("[[item]]\nid = \"{id}\"\ncategory = \"drm\"\nkind = \"pkg\"\nurl = \"https://e.com/{id}.pkg\"\nsha256 = \"{sha}\"\nbytes = {size}\n\n");
    }
    let manifest = Manifest::parse(&text).unwrap();
    let items: Vec<&Item> = manifest.items.iter().collect();
    let root = t.path().join("stage");
    let (plan, failed) = stage(&items, &cache, &root).unwrap();

    assert_eq!(plan.chunks.len(), 1);
    assert_eq!(plan.chunks[0].path, root.join("ok/ok.pkg"));
    let ids: Vec<&str> = failed.iter().map(|(i, _)| i.as_str()).collect();
    assert_eq!(ids, ["dig", "size"]);
    assert!(failed.iter().all(|(_, why)| why.contains("corrupt")));
    assert!(!root.join("dig/dig.pkg").exists());
    assert!(!root.join("size/size.pkg").exists());
}
