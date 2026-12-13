use super::*;

fn os(s: &str) -> &OsStr {
    OsStr::new(s)
}

#[test]
fn capture_is_capped_and_drained() {
    let out = run_capped(
        "/bin/sh",
        &[os("-c"), os("head -c 3000000 /dev/zero; echo err >&2")],
        Duration::from_secs(30),
        None,
    )
    .unwrap();
    assert!(out.success());
    assert_eq!(out.stdout.len(), MAX_CAPTURE);
    assert!(out.stdout_cut);
    assert_eq!(out.stderr, b"err\n");
    assert!(!out.stderr_cut);
}

#[test]
fn a_slow_child_is_killed_at_the_timeout() {
    let start = Instant::now();
    let out = run_capped("/bin/sleep", &[os("30")], Duration::from_millis(200), None).unwrap();
    assert!(out.timed_out);
    assert!(!out.success());
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_cancel_flag_kills_the_child() {
    let flag = AtomicI32::new(2);
    let out = run_capped(
        "/bin/sleep",
        &[os("30")],
        Duration::from_secs(30),
        Some(&flag),
    )
    .unwrap();
    assert!(out.timed_out);
}

#[test]
fn a_pipe_held_open_counts_as_cut_on_stderr() {
    let out = run_capped(
        "/bin/sh",
        &[os("-c"), os("(sleep 5 >&2 &) ; exit 0")],
        Duration::from_secs(30),
        None,
    )
    .unwrap();
    assert!(out.stderr_cut);
}

#[test]
fn a_relative_path_cannot_start_with_a_dash() {
    assert_eq!(path_arg(Path::new("-x")), Path::new("./-x"));
    assert_eq!(path_arg(Path::new("rel/x")), Path::new("./rel/x"));
    assert_eq!(path_arg(Path::new("/abs/-x")), Path::new("/abs/-x"));
    assert_eq!(path_arg(Path::new("/abs")), Path::new("/abs"));
    assert!(path_arg(Path::new("-x"))
        .as_os_str()
        .to_string_lossy()
        .starts_with("./"));
}
