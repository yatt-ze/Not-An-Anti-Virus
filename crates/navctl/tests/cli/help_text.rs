//! Help lists only working commands, in plain language (§8).

use std::process::Command;

fn run(args: &[&str]) -> (String, Option<i32>) {
    let out = Command::new(env!("CARGO_BIN_EXE_navctl"))
        .args(args)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (text, out.status.code())
}

#[test]
fn help_is_plain() {
    let (top, _) = run(&["--help"]);
    for shown in ["scan", "rules", "service", "update", "uninstall"] {
        assert!(
            top.contains(&format!("\n  {shown} ")),
            "{shown} missing:\n{top}"
        );
    }
    for hidden in [
        "status",
        "setup",
        "events",
        "quarantine",
        "allowlist",
        "denylist",
        "config",
        "logs",
        "notify",
    ] {
        assert!(
            !top.contains(&format!("\n  {hidden} ")),
            "{hidden} shown:\n{top}"
        );
    }

    let cases: [&[&str]; 8] = [
        &["--help"],
        &["scan", "--help"],
        &["rules", "test", "--help"],
        &["service", "--help"],
        &["update", "--help"],
        &["uninstall", "--help"],
        &["status"],
        &["setup", "fda"],
    ];
    for args in cases {
        let (text, code) = run(args);
        assert!(!text.contains('§'), "{args:?} has §:\n{text}");
        assert!(!text.contains("Phase"), "{args:?} has Phase:\n{text}");
        if matches!(args[0], "status" | "setup") {
            assert_eq!(code, Some(4), "{args:?}");
        }
    }
}
