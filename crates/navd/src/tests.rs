use super::*;

/// The installed LaunchDaemon plist invokes bare `navd` with zero
/// arguments (§12 A2 trap 1) — that must parse to no subcommand, routing
/// to the daemon, never a clap usage error over a required subcommand.
#[test]
fn no_args_parses_to_no_subcommand() {
    let cli = Cli::try_parse_from(["navd"]).expect("bare `navd` must parse");
    assert!(cli.command.is_none());
}

#[test]
fn scan_once_parses_its_path_and_flags() {
    let cli = Cli::try_parse_from(["navd", "scan-once", "/tmp/x", "--json", "--recursive"])
        .expect("scan-once with a path parses");
    match cli.command {
        Some(Command::ScanOnce {
            path,
            json,
            recursive,
        }) => {
            assert_eq!(path, PathBuf::from("/tmp/x"));
            assert!(json);
            assert!(recursive);
        }
        other => panic!("expected ScanOnce, got {other:?}"),
    }
}
