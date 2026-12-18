//! `terminal-kill` matcher (§5.2, #478): `killall Terminal` / `pkill Terminal`,
//! run by stealers to close the window they were launched from.

/// Longest run of blanks (space/tab) allowed between tokens.
const MAX_BLANKS: usize = 16;
/// Option tokens (`-9`, `-KILL`) allowed before the process name.
const MAX_OPTIONS: usize = 2;
/// Longest option token after its dash.
const MAX_OPTION_LEN: usize = 8;

/// Longest match in bytes; it must fit in a stream window's overlap.
const MAX_MATCH: usize =
    7 + MAX_BLANKS + MAX_OPTIONS * (1 + MAX_OPTION_LEN + MAX_BLANKS) + 1 + "Terminal".len() + 1;
const _: () = assert!(MAX_MATCH < super::STREAM_OVERLAP);

/// Whether a `killall`/`pkill Terminal` has been seen.
#[derive(Clone, Default)]
pub(crate) struct KillHits {
    pub(crate) found: bool,
}

/// Index after the run of one or more blanks at `i`; `None` for none or a
/// run over `MAX_BLANKS`.
fn blanks(b: &[u8], i: usize) -> Option<usize> {
    let n = b
        .get(i..)?
        .iter()
        .take(MAX_BLANKS + 1)
        .take_while(|&&c| c == b' ' || c == b'\t')
        .count();
    (1..=MAX_BLANKS).contains(&n).then_some(i + n)
}

/// `[options] ['"]Terminal` and its right boundary, in the text after the
/// command word. End of buffer is a boundary only when `end_ok`.
fn terminal_target(rest: &[u8], end_ok: bool) -> bool {
    let Some(mut i) = blanks(rest, 0) else {
        return false;
    };
    for _ in 0..MAX_OPTIONS {
        if rest.get(i) != Some(&b'-') {
            break;
        }
        let len = rest[i + 1..]
            .iter()
            .take(MAX_OPTION_LEN + 1)
            .take_while(|c| c.is_ascii_alphanumeric())
            .count();
        if !(1..=MAX_OPTION_LEN).contains(&len) {
            return false;
        }
        let Some(next) = blanks(rest, i + 1 + len) else {
            return false;
        };
        i = next;
    }
    if matches!(rest.get(i), Some(b'\'' | b'"')) {
        i += 1;
    }
    let Some(tail) = rest[i..].strip_prefix(b"Terminal") else {
        return false;
    };
    match tail.first() {
        None => end_ok,
        Some(&c) => !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')),
    }
}

/// Records whether the stream window `bytes` holds the command. Window
/// edges are not word boundaries: a match touching one is judged whole in
/// the neighbouring window, which shares more than `MAX_MATCH` bytes.
pub(crate) fn scan(bytes: &[u8], is_first: bool, is_last: bool, hits: &mut KillHits) {
    if hits.found {
        return;
    }
    let start = usize::from(!is_first);
    for i in start..bytes.len() {
        let word = match bytes[i] {
            b'k' => &b"killall"[..],
            b'p' => &b"pkill"[..],
            _ => continue,
        };
        let rest = &bytes[i..];
        let bounded = i == 0 || {
            let p = bytes[i - 1];
            !(p.is_ascii_alphanumeric() || p == b'_' || p == b'-')
        };
        if bounded && rest.starts_with(word) && terminal_target(&rest[word.len()..], is_last) {
            hits.found = true;
            return;
        }
    }
}

#[cfg(test)]
mod tests;
