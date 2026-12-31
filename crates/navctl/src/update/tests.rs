use super::channel::{decide, Action, Channel};
use super::ctx::{pinned_cmd, Ctx};
use super::fetch::{newest_release, redirect_offer};
use super::install::{render_receipt, ReceiptOut};
use super::leftovers::*;
use super::version::Version;
use super::SCRIPT_URL;
use crate::lifecycle::{RecordedChannel, Who};
use std::fs;
use std::path::Path;

#[test]
fn leftover_names() {
    assert_eq!(leftover_pid(".navctl-update.42.7", true), Some(42));
    assert_eq!(leftover_pid(".receipt.nav-update.42", false), Some(42));
    for bad in [
        ".navctl-update.42",
        ".navctl-update.4x.7",
        ".navctl-update.0.7",
        ".navctl-update.42.",
    ] {
        assert_eq!(leftover_pid(bad, true), None, "{bad}");
    }
    assert_eq!(leftover_pid(".receipt.nav-update.+42", false), None);
}

#[test]
fn sweep_dead_only() {
    let tmp = fs::canonicalize(std::env::temp_dir()).unwrap();
    let home = tmp.join(format!("nav-sweep-{}", std::process::id()));
    let _ = fs::remove_dir_all(&home);
    let (bin, data) = (home.join(".local/bin"), home.join(".local/share/nav"));
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&data).unwrap();
    // No process has the first pid on macOS or Linux; the parent is live.
    // SAFETY: getppid takes no arguments and never fails.
    let (dead, live) = (2_000_000_000, unsafe { libc::getppid() });
    fs::create_dir_all(bin.join(format!("{SCRATCH_PREFIX}{dead}.1/stage"))).unwrap();
    fs::create_dir(bin.join(format!("{SCRATCH_PREFIX}{live}.1"))).unwrap();
    fs::write(bin.join(format!("{SCRATCH_PREFIX}{dead}.2")), "not a dir").unwrap();
    fs::write(data.join(format!("{RECEIPT_TMP_PREFIX}{dead}")), "").unwrap();
    fs::write(data.join(format!("{RECEIPT_TMP_PREFIX}{live}")), "").unwrap();
    let own = std::process::id();
    fs::write(data.join(format!("{RECEIPT_TMP_PREFIX}{own}")), "").unwrap();
    let who = Who {
        root: false,
        uid: None,
        home: home.clone(),
        home_canon: home.clone(),
    };
    sweep_update_leftovers(&who, &bin);
    let names = |d: &Path| {
        let mut v: Vec<String> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    };
    let mut want = vec![
        format!("{SCRATCH_PREFIX}{dead}.2"),
        format!("{SCRATCH_PREFIX}{live}.1"),
    ];
    want.sort();
    assert_eq!(names(&bin), want);
    assert_eq!(names(&data), [format!("{RECEIPT_TMP_PREFIX}{live}")]);
    fs::remove_dir_all(&home).unwrap();
}

fn v(s: &str) -> Version {
    Version::parse(s).unwrap()
}

/// Every cell of the decision: offered vs running, recorded channel, option.
#[test]
fn decide_table() {
    use Action::*;
    use Channel::{Nightly as N, Stable as S};
    use RecordedChannel as R;
    let (cur, same, newer, older) = (
        v("0.26.2-nightly.20261230"),
        v("0.26.2-nightly.20261230"),
        v("0.26.2"),
        v("0.26.1"),
    );
    let cases = [
        (&newer, R::Stable, None, Update),
        (&newer, R::Nightly, Some(S), Update),
        (&newer, R::Unknown, Some(N), Update),
        (&same, R::Stable, None, Keep),
        (&same, R::Nightly, None, Keep),
        (&same, R::Nightly, Some(N), Keep),
        (&same, R::Stable, Some(S), Keep),
        (&older, R::Stable, None, Keep),
        (&older, R::Nightly, Some(N), Keep),
        (&same, R::Stable, Some(N), Switch),
        (&older, R::Stable, Some(N), Switch),
        (&older, R::Nightly, Some(S), Switch),
        (&same, R::Nightly, Some(S), Switch),
        (&older, R::Unknown, Some(S), Switch),
        (&same, R::Unknown, Some(N), Switch),
    ];
    for (offered, rec, flag, want) in cases {
        assert_eq!(
            decide(&cur, offered, rec, flag),
            want,
            "{offered:?} {rec:?} {flag:?}"
        );
    }
}

fn ctx(flag: Option<Channel>) -> Ctx {
    let who = Who::new(false, None, "/home/x".into());
    Ctx {
        who,
        exe: "/home/x/.local/bin/navctl".into(),
        flag,
    }
}

#[test]
fn redirect_stable_only() {
    let c = ctx(None);
    let ok = redirect_offer(&c, "https://github.com/o/r/releases/tag/v0.27.0").unwrap();
    assert_eq!(ok.0, "0.27.0");
    for bad in [
        "https://github.com/o/r/releases/tag/v0.27.1-nightly.20261230",
        "https://github.com/o/r/releases/tag/nope",
        "https://github.com/o/r/releases",
    ] {
        assert!(redirect_offer(&c, bad).is_err(), "{bad}");
    }
}

#[test]
fn pinned_hint() {
    let line = |env: &str| format!("curl -fsSL {SCRIPT_URL} | NAV_VERSION=X.Y.Z {env}sh");
    assert_eq!(pinned_cmd(None), line(""));
    assert_eq!(
        pinned_cmd(Some(Channel::Nightly)),
        line("NAV_CHANNEL=nightly ")
    );
    assert_eq!(
        pinned_cmd(Some(Channel::Stable)),
        line("NAV_CHANNEL=stable ")
    );
    let f = redirect_offer(
        &ctx(Some(Channel::Stable)),
        "https://x/y/v1.2.3-nightly.20261230",
    )
    .unwrap_err();
    assert_eq!(f.cmd, Some(line("NAV_CHANNEL=stable ")));
}

#[test]
fn newest_picks_max() {
    let list = br#"[
        {"tag_name":"v0.26.2-nightly.20261230","draft":false},
        {"tag_name":"v0.26.3-nightly.20270101","draft":true},
        {"tag_name":"v0.26.2"},
        {"tag_name":"0.30.0"},
        {"tag_name":"v0.31.0-beta.1"},
        {"tag_name":5},
        {"draft":false},
        {"tag_name":"v0.26.2-nightly.20261231.2","draft":null}
    ]"#;
    assert_eq!(newest_release(list).unwrap().0, "0.26.2");
    let nightly_only =
        br#"[{"tag_name":"v0.26.2-nightly.20261230"},{"tag_name":"v0.26.2-nightly.20261230.2"}]"#;
    assert_eq!(
        newest_release(nightly_only).unwrap().0,
        "0.26.2-nightly.20261230.2"
    );
}

#[test]
fn newest_refuses() {
    for bad in [
        "",
        "{",
        "{}",
        "5",
        "[]",
        r#"[{"tag_name":"v1.2.3","draft":true}]"#,
        r#"[1,2]"#,
    ] {
        assert!(newest_release(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

#[test]
fn receipt_channel_bytes() {
    let mk = |channel| {
        render_receipt(&ReceiptOut {
            schema: 1,
            version: "0.26.2-nightly.20261230",
            target: "aarch64-apple-darwin",
            binary_path: "/h/.local/bin/navctl",
            binary_sha256: "ab",
            channel,
            path_edit: None,
        })
    };
    let stable = "{\n  \"schema\": 1,\n  \"version\": \"0.26.2-nightly.20261230\",\n  \"target\": \"aarch64-apple-darwin\",\n  \"binary_path\": \"/h/.local/bin/navctl\",\n  \"binary_sha256\": \"ab\",\n  \"path_edit\": null\n}\n";
    assert_eq!(mk(None), stable);
    assert_eq!(
        mk(Some("nightly")),
        stable.replace(
            "  \"path_edit\"",
            "  \"channel\": \"nightly\",\n  \"path_edit\""
        )
    );
}
