use super::*;

fn v(s: &str) -> Version {
    Version::parse(s).unwrap_or_else(|| panic!("{s} should parse"))
}

/// The table `install.sh` is tested against too: `kind version` lines.
const TABLE: &str = include_str!("../../../tests/data/release_versions.txt");

fn table(kind: &str) -> Vec<&'static str> {
    TABLE
        .lines()
        .filter_map(|l| l.strip_prefix(kind)?.strip_prefix(' '))
        .collect()
}

#[test]
fn order_chain() {
    let chain = table("ok");
    assert!(chain.len() > 5);
    for w in chain.windows(2) {
        assert!(v(w[0]) < v(w[1]), "{} < {}", w[0], w[1]);
    }
    for big in table("navctl") {
        v(big);
    }
}

#[test]
fn build_default() {
    let n = v("1.2.3-nightly.20261222").nightly.unwrap();
    assert_eq!((n.date, n.build), (20261222, 1));
    assert!(v("1.2.3").nightly.is_none());
    assert!(v("1.2.3-nightly.20261222").is_nightly());
}

#[test]
fn malformed() {
    let bad = table("bad");
    assert!(bad.len() > 10);
    for bad in bad.into_iter().chain(["", " 1.2.3", "1.2.3 "]) {
        assert!(Version::parse(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn stable_only() {
    assert_eq!(parse_version("0.27.0"), Some((0, 27, 0)));
    assert_eq!(parse_version("0.27.0-nightly.20261222"), None);
    assert_eq!(parse_version("2.103.0-nightly.20261222"), None);
    assert_eq!(parse_version("1.2"), None);
}
