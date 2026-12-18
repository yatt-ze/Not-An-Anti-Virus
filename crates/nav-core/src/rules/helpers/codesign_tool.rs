//! The `codesign` binary and its anchor-verify invocation.

#[cfg(target_os = "macos")]
use std::ffi::OsStr;

#[cfg(target_os = "macos")]
use super::system_tool::run_tool;
#[cfg(target_os = "macos")]
use crate::engine::process;
use crate::engine::process::Captured;

/// `codesign`, run by absolute path so a hostile `PATH` cannot substitute it
/// (§11.10).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // only the macOS spawns use it
pub(crate) const CODESIGN: &str = "/usr/bin/codesign";

/// Requirement text for any Apple-anchored signature, Developer ID included.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // only the macOS spawns use it
pub(crate) const APPLE_GENERIC: &str = "anchor apple generic";

/// Exit code of the strict anchor check; `None` (not verified) on a timeout
/// or a signal. Only the exit code is read, so a cut stderr doesn't matter.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn anchor_exit_code(out: Option<Captured>) -> Option<i32> {
    let out = out?;
    if out.timed_out {
        return None;
    }
    out.status?.code()
}

/// Runs `codesign --verify <flags> -R="anchor apple generic" <path>`.
#[cfg(target_os = "macos")]
pub(crate) fn run_anchor_verify(
    flags: &[&str],
    requirement: &str,
    path: &std::path::Path,
) -> Option<Captured> {
    let arg = process::path_arg(path);
    let mut args: Vec<&OsStr> = vec!["--verify".as_ref()];
    args.extend(flags.iter().map(OsStr::new));
    let requirement = format!("-R={requirement}");
    args.push(requirement.as_ref());
    args.push(arg.as_os_str());
    run_tool(CODESIGN, &args)
}
