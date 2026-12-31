use super::*;

fn v(s: &str) -> Version {
    Version::parse(s).unwrap_or_else(|| panic!("{s} should parse"))
}

#[test]
fn order_chain() {
    let chain = [
        "0.26.1",
        "0.26.2-nightly.20261222",
        "0.26.2-nightly.20261222.2",
        "0.26.2-nightly.20261222.10",
        "0.26.2-nightly.20261223",
        "0.26.2",
        "0.27.0",
        "0.100.0",
    ];
    for w in chain.windows(2) {
        assert!(v(w[0]) < v(w[1]), "{} < {}", w[0], w[1]);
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
    for bad in [
        "",
        "1.2",
        "1.2.3.4",
        "1.2.3-nightly",
        "1.2.3-nightly.",
        "1.2.3-nightly.2026122",
        "1.2.3-nightly.202612222",
        "1.2.3-nightly.20261222.0",
        "1.2.3-nightly.20261222.1",
        "1.2.3-nightly.20261222.02",
        "1.2.3-nightly.20261222.2.3",
        "1.2.3-nightly.20261222.",
        "1.2.3-nightly.20261222.4294967296",
        "1.2.3-beta.1",
        "1.2.3+x",
        "1.2.3-nightly.20261222+x",
        " 1.2.3",
        "1.2.3 ",
        "v1.2.3",
        "1.2.3-nightly.2026122a",
        "1.2.3-nightly.20261322",
        "1.2.3-nightly.20260022",
        "1.2.3-nightly.20261200",
        "1.2.3-nightly.99999999",
        "99999999999999999999.0.0",
    ] {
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
