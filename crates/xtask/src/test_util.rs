//! Helpers shared by unit tests.

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::benign::fetch::git_cmd;
use crate::malware::hash::hex;

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Runs `git` in `dir` with a fixed identity and no hooks or signing;
/// returns trimmed stdout. Panics on failure.
pub fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@e.com"])
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .expect("git is required to run this test");
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}
