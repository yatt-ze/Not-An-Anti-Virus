//! Transient-location path checks shared by the persistence and Mach-O rules.

/// Per-user/system temp and shared-writable locations a legitimate program
/// almost never runs or loads from. Shared so the persistence and
/// Mach-O-loader rules can't drift apart on what counts as transient (#39).
const TRANSIENT_PREFIXES: &[&str] = &[
    "/tmp/",
    "/private/tmp/",
    "/var/tmp/",
    "/private/var/tmp/",
    "/var/folders/",
    "/private/var/folders/",
    "/Users/Shared/",
    "/Library/Caches/",
];

/// Lexical form of an absolute path for location checks: repeated `/`
/// collapsed, `.` dropped, `..` resolved (clamped at the root), leading
/// `/Volumes/<name>` and `/System/Volumes/Data` prefixes removed (repeatedly,
/// in any order), and case-folded as APFS does by default. The flag is true
/// if a `/Volumes/<name>` was removed: that volume may not be the boot one.
/// Callers keep the original string for messages.
pub(crate) fn normalize_path(path: &str) -> (String, bool) {
    let mut parts: Vec<String> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(c.chars().map(fold_case).collect()),
        }
    }
    // `/Volumes/Macintosh HD` links to `/`, so the prefixes can repeat.
    let mut on_volume = false;
    loop {
        if parts.len() > 2 && parts[0] == "volumes" {
            parts.drain(..2);
            on_volume = true;
        } else if parts.len() > 3 && parts[..3] == ["system", "volumes", "data"] {
            parts.drain(..3);
        } else {
            break;
        }
    }
    (format!("/{}", parts.join("/")), on_volume)
}

/// ASCII lowercase, plus the two non-ASCII letters whose case folding is
/// ASCII: `ſ` (U+017F) and the Kelvin sign (U+212A). APFS folds both.
fn fold_case(c: char) -> char {
    match c {
        '\u{17f}' => 's',
        '\u{212a}' => 'k',
        _ => c.to_ascii_lowercase(),
    }
}

/// True if `normalized` (from [`normalize_path`]) lies under a
/// [`TRANSIENT_PREFIXES`] entry, compared ASCII-case-insensitively.
pub(crate) fn in_transient(normalized: &str) -> bool {
    TRANSIENT_PREFIXES.iter().any(|p| {
        normalized
            .as_bytes()
            .get(..p.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p.as_bytes()))
    })
}
