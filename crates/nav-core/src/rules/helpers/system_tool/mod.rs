//! Running system tools: timeout, capture, and the path-echo guard.

#[cfg(target_os = "macos")]
use std::ffi::OsStr;
use std::time::Duration;

#[cfg(target_os = "macos")]
use crate::engine::process;
use crate::engine::process::Captured;

/// Wall-clock limit on each `codesign`/`spctl` spawn (§11.12). Slowest
/// measured run was 10.3 s (Xcode, `--verify --deep`); the rest is headroom
/// for parallel jobs and a cold revocation cache.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) const TOOL_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs `program` with [`TOOL_TIMEOUT`] and the capture cap; `None` if it
/// could not be spawned.
#[cfg(target_os = "macos")]
pub(crate) fn run_tool(program: &str, args: &[&OsStr]) -> Option<Captured> {
    process::run_capped(program, args, TOOL_TIMEOUT, None).ok()
}

/// A tool's stderr, or `None` ("couldn't check", §11.8) if it timed out or
/// its stderr was cut: a partial report must never be classified.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn complete_stderr(out: &Captured) -> Option<String> {
    if out.timed_out || out.stderr_cut {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stderr).into_owned())
}

/// False if `path`'s string form contains a newline or carriage return. Both
/// `codesign` and `spctl` echo the scanned path back into the stderr we parse
/// line-anchored; a path containing a line break could forge an extra line
/// (e.g. a fake `source=` or `CodeDirectory` line) (§11.9/#31). Callers treat
/// a `false` result as "couldn't check" (§11.8), never "clean".
pub(crate) fn path_is_line_safe(path: &std::path::Path) -> bool {
    let s = path.to_string_lossy();
    !s.contains('\n') && !s.contains('\r')
}

#[cfg(test)]
mod tests;
