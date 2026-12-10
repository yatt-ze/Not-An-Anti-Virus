use super::*;

const H: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const C: &str = "6013fa5e6ef57fc599ba1cb7f727dd8fea963c90";

fn url_item(extra: &str) -> String {
    format!(
        "[[item]]\nid = \"a-1\"\ncategory = \"installer\"\nkind = \"pkg\"\nurl = \"https://e.com/a.pkg\"\n{extra}"
    )
}

fn err(text: &str) -> String {
    format!("{:#}", Manifest::parse(text).unwrap_err())
}

#[test]
fn accepts_valid_items() {
    let text = format!(
        "{}\n[[item]]\nid = \"g\"\ncategory = \"admin-scripts\"\nkind = \"git\"\nrepo = \"o/r.x\"\ncommit = \"{C}\"\n",
        url_item(&format!("sha256 = \"{H}\"\nbytes = 3\n"))
    );
    let m = Manifest::parse(&text).unwrap();
    assert_eq!(m.items.len(), 2);
    assert!(m.items.iter().all(Item::recorded));
    let unrecorded = Manifest::parse(&url_item("")).unwrap();
    assert!(!unrecorded.items[0].recorded());
}

#[test]
fn rejects_bad_ids() {
    assert!(err(&url_item("").replace("a-1", "A_1")).contains("[a-z0-9-]+"));
    let dup = format!("{}{}", url_item(""), url_item(""));
    assert!(err(&dup).contains("duplicate"));
}

#[test]
fn rejects_bad_urls() {
    for bad in [
        "http://e.com/a",
        "https://",
        "ftp://e.com",
        "https://e.com/a b",
    ] {
        let t = url_item("").replace("https://e.com/a.pkg", bad);
        assert!(err(&t).contains("https"), "{bad}");
    }
}

#[test]
fn rejects_bad_hashes() {
    assert!(err(&url_item(&format!("sha256 = \"{H}\"\n"))).contains("together"));
    assert!(err(&url_item("sha256 = \"ab\"\nbytes = 1\n")).contains("64"));
    let upper = H.to_uppercase();
    assert!(err(&url_item(&format!("sha256 = \"{upper}\"\nbytes = 1\n"))).contains("64"));
    assert!(err(&url_item(&format!("sha256 = \"{H}\"\nbytes = 0\n"))).contains("positive"));
}

#[test]
fn kind_source_agreement() {
    let git = |extra: &str| {
        format!("[[item]]\nid = \"g\"\ncategory = \"dev-tools\"\nkind = \"git\"\n{extra}")
    };
    assert!(err(&git("repo = \"o/r\"\n")).contains("both"));
    let short = format!("repo = \"o/r\"\ncommit = \"{}\"\n", &C[..39]);
    assert!(err(&git(&short)).contains("40-hex"));
    let bad_repo = format!("repo = \"../r\"\ncommit = \"{C}\"\n");
    assert!(err(&git(&bad_repo)).contains("owner/name"));
    let with_url = format!("repo = \"o/r\"\ncommit = \"{C}\"\nurl = \"https://e.com\"\n");
    assert!(err(&git(&with_url)).contains("not url"));
    let url_with_repo = url_item(&format!("repo = \"o/r\"\ncommit = \"{C}\"\n"));
    assert!(err(&url_with_repo).contains("only for"));
    let no_url = "[[item]]\nid = \"a\"\ncategory = \"drm\"\nkind = \"zip\"\n";
    assert!(err(no_url).contains("url"));
}

#[test]
fn rejects_unknowns() {
    assert!(err(&url_item("extra = 1\n")).contains("extra"));
    assert!(err(&url_item("").replace("installer", "games")).contains("games"));
    assert!(Manifest::parse("").is_err());
}

#[test]
fn record_inserts_after_url() {
    let text = format!(
        "# top\n{}# keep me\n\n[[item]]\nid = \"b\"\ncategory = \"drm\"\nkind = \"zip\"\nurl = \"https://e.com/b.zip\"",
        url_item("")
    );
    let out = record_text(&text, "b", H, 9).unwrap();
    assert!(out.starts_with("# top\n"));
    assert!(out.contains("# keep me\n"));
    assert!(out.ends_with(&format!("zip\"\nsha256 = \"{H}\"\nbytes = 9\n")));
    let m = Manifest::parse(&out).unwrap();
    assert!(m.items[0].sha256.is_none());
    assert_eq!(m.items[1].bytes, Some(9));
}

#[test]
fn record_replaces_in_place() {
    let h2 = "f".repeat(64);
    let text = format!(
        "{}# note\n{}",
        url_item(&format!("sha256 = \"{H}\"\nbytes = 3\n")),
        url_item("").replace("a-1", "a-2")
    );
    let out = record_text(&text, "a-1", &h2, 7).unwrap();
    assert!(out.contains(&format!("sha256 = \"{h2}\"\nbytes = 7\n# note\n")));
    assert!(!out.contains(H));
    let m = Manifest::parse(&out).unwrap();
    assert!(m.items[1].sha256.is_none());
    assert!(record_text(&text, "nope", &h2, 7).is_err());
}

#[test]
fn committed_manifest_parses() {
    let path = crate::malware::real_world_dir().join("benign.toml");
    Manifest::load(&path).unwrap();
}
