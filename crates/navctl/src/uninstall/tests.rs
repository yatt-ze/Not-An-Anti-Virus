use super::rc_edit::{strip_block, PATH_MARKER};
use super::*;

const EXP: &str = "export PATH=\"$HOME/.local/bin:$PATH\"";

fn block(text: &str) -> Option<Vec<u8>> {
    strip_block(text.as_bytes(), &|l| l == EXP.as_bytes())
}

#[test]
fn strips_exact_pair() {
    let text = format!("a\n{PATH_MARKER}\n{EXP}\nb\n");
    assert_eq!(block(&text).unwrap(), b"a\nb\n");
}

#[test]
fn keeps_edited_pair() {
    assert!(block(&format!("{PATH_MARKER}\n{EXP} # mine\n")).is_none());
    assert!(block(&format!("{PATH_MARKER}\r\n{EXP}\r\n")).is_none());
    assert!(block("alias a=b\n").is_none());
}

#[test]
fn keeps_unmatched_marker() {
    let text = format!("{PATH_MARKER}\nx\n{PATH_MARKER}\n{EXP}\n");
    let expected = format!("{PATH_MARKER}\nx\n").into_bytes();
    assert_eq!(block(&text).unwrap(), expected);
}

#[test]
fn drop_noop_unprivileged() {
    // SAFETY: getuid/getgid take no arguments and never fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let env = Env {
        who: Who {
            root: true,
            uid: Some(uid),
            home: PathBuf::from("/h"),
            home_canon: PathBuf::from("/h"),
        },
        gid: Some(gid),
        layout: Layout::under("/nonexistent"),
        fake_service: true,
    };
    if !crate::service::is_root() {
        assert!(drop_to_user(&env).is_ok());
    }
}
