//! Shell quoting for commands the CLI prints for copy-paste.

use std::path::Path;

use nav_core::terminal_safe;

/// `p` as one shell word. Plain when it only has characters that are safe
/// unquoted, single-quoted otherwise, and ANSI-C `$'...'` (all ASCII, exact
/// bytes) when it holds anything `terminal_safe` would replace or is not
/// UTF-8, so the pasted command names the same path. A relative path
/// starting with `-` gets `./`; a leading `~` or `=` is quoted.
pub(crate) fn shell_arg(p: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = p.as_os_str().as_bytes().to_vec();
    if bytes.first() == Some(&b'-') {
        bytes.splice(0..0, *b"./");
    }
    let Ok(s) = std::str::from_utf8(&bytes) else {
        return ansi_quote(&bytes);
    };
    if matches!(terminal_safe(s), std::borrow::Cow::Owned(_)) {
        return ansi_quote(&bytes);
    }
    if is_plain(s) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Whether `s` needs no quoting: non-empty, only safe characters, and no
/// leading `~` or `=`.
fn is_plain(s: &str) -> bool {
    let plain = |(i, c): (usize, char)| {
        c.is_ascii_alphanumeric() || "_./:@%+-".contains(c) || (i > 0 && (c == '~' || c == '='))
    };
    !s.is_empty() && s.chars().enumerate().all(plain)
}

/// `s` as one shell word, quoted as [`shell_arg`] quotes a path.
pub(crate) fn shell_word(s: &str) -> String {
    shell_arg(Path::new(s))
}

/// Whether `t` is `~/…` and the part after the `~` is plain, so the shell
/// expands it to the home directory without quoting.
pub(crate) fn is_home_relative(t: &str) -> bool {
    t.strip_prefix("~/")
        .is_some_and(|rest| is_plain(&format!("/{rest}")))
}

/// `bytes` as a bash/zsh `$'...'` word: printable ASCII as is, `\\` and `'`
/// escaped, every other byte as `\xNN` (`\u` is not in bash 3.2).
fn ansi_quote(bytes: &[u8]) -> String {
    let mut out = String::from("$'");
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests;
