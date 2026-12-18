//! The hardened `curl` invocation shared by every download.

use std::process::Command;

/// `curl` that fails on HTTP errors, stays quiet, allows only https (also
/// across redirects) with TLS 1.2+, and gives up connecting after 30 s.
/// Callers add their own timeouts, redirect and output flags.
pub fn hardened() -> Command {
    let mut cmd = Command::new("curl");
    cmd.args([
        "--fail",
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--connect-timeout",
        "30",
    ]);
    cmd
}
