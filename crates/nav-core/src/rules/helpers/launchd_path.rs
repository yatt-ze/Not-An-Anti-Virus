//! Path tests for launchd plist locations.

use std::path::Path;

/// Is `path` something we'd expect to *be* a plist — so a parse failure is a
/// coverage gap rather than a non-match?
pub(crate) fn looks_like_plist_target(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("plist"))
        || in_launchd_dir(path)
}

/// True if any component of `path` is `LaunchAgents` or `LaunchDaemons`.
pub(crate) fn in_launchd_dir(path: &Path) -> bool {
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        s == "LaunchAgents" || s == "LaunchDaemons"
    })
}
