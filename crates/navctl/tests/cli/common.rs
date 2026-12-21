use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::Duration;

/// Retry transient executable-file contention in parallel integration tests.
pub(super) fn retry_etxtbsy<T>(mut run: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..100 {
        match run() {
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) => {
                thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }

    run()
}

pub(super) trait CommandOutputExt {
    fn output_retry(&mut self) -> io::Result<Output>;
}

impl CommandOutputExt for Command {
    fn output_retry(&mut self) -> io::Result<Output> {
        self.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        retry_etxtbsy(|| self.spawn())?.wait_with_output()
    }
}

/// Lowercase hex SHA-256 of `data`.
// Debug-only, like its callers: a release test build would flag it as dead.
#[cfg(debug_assertions)]
pub(super) fn sha_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `o`'s stdout as text.
pub(super) fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// `o`'s stderr as text.
pub(super) fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Writes an executable `sh` script at `path`.
pub(super) fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// True when permission tricks can't work (running as root).
pub(super) fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments and never fails.
    unsafe { libc::geteuid() == 0 }
}

/// Makes `p` read-only (0555).
// Debug-only, like its callers.
#[cfg(debug_assertions)]
pub(super) fn lock(p: &Path) {
    fs::set_permissions(p, fs::Permissions::from_mode(0o555)).unwrap();
}
