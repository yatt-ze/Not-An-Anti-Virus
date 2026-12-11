use super::*;

fn who() -> Who {
    Who {
        root: false,
        uid: None,
        home: PathBuf::from("/h"),
        home_canon: PathBuf::from("/h"),
    }
}

/// Home paths stay `~/…` when plain; otherwise they use the shared
/// quoting, which quotes a comma and writes control bytes ANSI-C.
#[test]
fn who_shell_arg() {
    let w = who();
    let q = |s: &str| w.shell_arg(Path::new(s));
    assert_eq!(q("/h/.local/bin/navctl"), "~/.local/bin/navctl");
    assert_eq!(q("/h/a b"), "'/h/a b'");
    assert_eq!(q("/h/a,b"), "'/h/a,b'");
    assert_eq!(q("/h/a\nb"), "$'/h/a\\x0ab'");
    assert_eq!(q("/o/x%y"), "/o/x%y");
}
