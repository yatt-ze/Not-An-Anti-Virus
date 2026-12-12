use super::PATTERN_SPAN;

pub(in crate::rules::text) fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

pub(super) fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn skip_blanks(line: &[u8], mut i: usize) -> usize {
    while i < line.len() && is_blank(line[i]) {
        i += 1;
    }
    i
}

/// Whether the words after byte `from` are exactly `words`, blank-separated.
pub(super) fn words_follow(line: &[u8], mut from: usize, words: &[&[u8]]) -> bool {
    for w in words {
        let s = skip_blanks(line, from);
        let mut e = s;
        while e < line.len() && is_word(line[e]) {
            e += 1;
        }
        if s == from || &line[s..e] != *w {
            return false;
        }
        from = e;
    }
    true
}

/// Index just past the trailing blanks-trimmed text before `s`.
fn trimmed_before(line: &[u8], s: usize) -> usize {
    let mut j = s;
    while j > 0 && is_blank(line[j - 1]) {
        j -= 1;
    }
    j
}

/// Words after which the next token is a command.
const INTRODUCERS: &[&[u8]] = &[
    b"sudo", b"exec", b"eval", b"then", b"do", b"else", b"nohup", b"time", b"command", b"builtin",
    b"env",
];

/// Longest path or assignment word walked back over, and most assignment
/// words skipped, when judging command position.
const MAX_WALK_BACK: usize = 256;
const MAX_ASSIGNMENTS: usize = 16;

/// Whether a token at `s` is at command position: nothing before it on the
/// line, or a separator or keyword introducer, possibly behind leading
/// `NAME=value` assignments. A token whose left context is cut by a window
/// edge is never at command position.
fn at_command_position(line: &[u8], mut s: usize, cut_start: bool) -> bool {
    for _ in 0..=MAX_ASSIGNMENTS {
        let j = trimmed_before(line, s);
        if j == 0 {
            return !cut_start;
        }
        if matches!(line[j - 1], b';' | b'|' | b'(' | b'&') && is_escaped(line, j - 1) {
            return false;
        }
        match line[j - 1] {
            b';' | b'|' | b'`' | b'(' | b'"' | b'\'' => return true,
            b'&' => return is_background_or_and(line, j - 1),
            b'{' | b'!' if j < s && (j == 1 || is_blank(line[j - 2])) => return true,
            _ => {}
        }
        let mut k = j;
        while k > 0 && is_word(line[k - 1]) {
            k -= 1;
        }
        if k < j && (k > 0 || !cut_start) && INTRODUCERS.contains(&&line[k..j]) {
            return true;
        }
        // A `NAME=value` word: judge the token before it instead.
        let mut t = j;
        while t > 0 && j - t < MAX_WALK_BACK && !is_blank(line[t - 1]) {
            t -= 1;
        }
        let Some(eq) = line[t..j].iter().position(|&b| b == b'=') else {
            return false;
        };
        let name = &line[t..t + eq];
        if name.is_empty()
            || name[0].is_ascii_digit()
            || !name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return false;
        }
        s = t;
    }
    false
}

/// Start of the command a basename word at `s..e` belongs to, if that
/// command is at command position: the word itself, or the start of its
/// path (`/bin/bash`, `~/bin/curl`) or backslash escape (`\curl`).
pub(super) fn command_start(line: &[u8], s: usize, e: usize, cut_start: bool) -> Option<usize> {
    let mut start = s;
    if s > 0 && line[s - 1] == b'/' {
        if line.get(e) == Some(&b'/') {
            return None;
        }
        while start > 0
            && s - start < MAX_WALK_BACK
            && (is_word(line[start - 1]) || line[start - 1] == b'/')
        {
            start -= 1;
        }
        if start > 0 && line[start - 1] == b'~' {
            start -= 1;
        }
    } else if s > 0 && line[s - 1] == b'\\' {
        start -= 1;
    }
    at_command_position(line, start, cut_start).then_some(start)
}

/// Whether the byte at `i` is escaped by an odd run of backslashes before it.
fn is_escaped(line: &[u8], i: usize) -> bool {
    line[..i].iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 1
}

/// Whether the `|` at `pipe` separates regex alternatives — `(bash|sh|zsh)`:
/// blank-free words chained by `|` back to an opening `(` that is not a
/// `$(`/`<(` substitution. Only walks back `MAX_WALK_BACK` bytes.
pub(super) fn is_alternation(line: &[u8], pipe: usize) -> bool {
    let floor = pipe.saturating_sub(MAX_WALK_BACK);
    let mut i = pipe;
    loop {
        let end = i;
        while i > floor && is_word(line[i - 1]) {
            i -= 1;
        }
        if i == end || i == 0 {
            return false;
        }
        match line[i - 1] {
            b'|' if i - 1 > floor => i -= 1,
            b'(' => return i < 2 || !matches!(line[i - 2], b'$' | b'<' | b'>'),
            _ => return false,
        }
    }
}

/// Whether a command word ending at `e` can have arguments: something other
/// than a list or table delimiter follows it, after an optional closing quote.
/// `curl|`, `"curl",` and `(nuhk|curl)` are words in a list (#317); `curl x`,
/// `curl${IFS}x` and `curl"$u"` are commands.
pub(super) fn takes_args(line: &[u8], e: usize) -> bool {
    let i = e + usize::from(matches!(line.get(e), Some(b'"' | b'\'')));
    line.get(i).is_some_and(|&b| {
        !matches!(
            b,
            b'|' | b',' | b')' | b'}' | b']' | b';' | b':' | b'=' | b'&'
        )
    })
}

/// Whether the token at `s` sits directly inside `<(` or `$(`.
pub(super) fn directly_in_substitution(line: &[u8], s: usize) -> bool {
    let j = trimmed_before(line, s);
    (line[..j].ends_with(b"<(") || line[..j].ends_with(b"$("))
        && (j < 2 || !is_escaped(line, j - 2))
}

/// `sudo` options that take a separate argument.
const SUDO_ARG_FLAGS: &[&[u8]] = &[b"-u", b"-g", b"-h", b"-p", b"-C", b"-r", b"-t", b"-U"];

/// `env` options that take a separate argument.
const ENV_ARG_FLAGS: &[&[u8]] = &[b"-u", b"-C", b"-S"];

/// Most wrapper words and options skipped between a pipe and its shell.
const MAX_PIPE_TOKENS: usize = 64;

/// The shell-word token at `i`: an optional opening quote, then a run of
/// bytes up to a blank, separator or quote. Returns the token and the index
/// just past it; `None` when empty.
fn shell_token(line: &[u8], i: usize) -> Option<(&[u8], usize)> {
    let start = i + usize::from(matches!(line.get(i), Some(b'"' | b'\'')));
    let mut end = start;
    while end < line.len()
        && !is_blank(line[end])
        && !matches!(
            line[end],
            b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>' | b'"' | b'\'' | b'`'
        )
    {
        end += 1;
    }
    (end > start).then(|| (&line[start..end], end))
}

fn basename(token: &[u8]) -> &[u8] {
    token.rsplit(|&b| b == b'/').next().unwrap_or(token)
}

/// If the `|` (or `|&`) at `pipe` feeds a shell (`sh`/`bash`/`zsh`, or
/// `osascript`, under any directory, optionally quoted, behind `sudo` and its
/// options, `env`, `exec` or `command`), the index just past the name and
/// whether it is `osascript`. `None` when the name touches a cut line end.
pub(super) fn pipe_to_shell(line: &[u8], pipe: usize, cut_end: bool) -> Option<(usize, bool)> {
    if line.get(pipe + 1) == Some(&b'|') || (pipe > 0 && line[pipe - 1] == b'|') {
        return None;
    }
    let after = pipe + 1 + usize::from(line.get(pipe + 1) == Some(&b'&'));
    let mut i = skip_blanks(line, after);
    for _ in 0..MAX_PIPE_TOKENS {
        let (token, end) = shell_token(line, i)?;
        i = skip_blanks(line, end);
        match basename(token) {
            name @ (b"sh" | b"bash" | b"zsh" | b"osascript") if !token.ends_with(b"/") => {
                let osascript = name == b"osascript";
                if osascript && !osascript_reads_stdin(line, i) {
                    return None;
                }
                return (!(end == line.len() && cut_end)).then_some((end, osascript));
            }
            b"exec" | b"command" => {}
            b"sudo" => i = skip_options(line, i, SUDO_ARG_FLAGS, false),
            b"env" => i = skip_options(line, i, ENV_ARG_FLAGS, true),
            _ => return None,
        }
    }
    None
}

/// Whether `osascript`'s arguments from `i` leave it reading its script from
/// stdin: no `-e` and no script file (`-` is stdin).
fn osascript_reads_stdin(line: &[u8], mut i: usize) -> bool {
    for _ in 0..MAX_PIPE_TOKENS {
        let Some((token, end)) = shell_token(line, i) else {
            return true;
        };
        // `2>/dev/null`: the digits name a descriptor, the redirection ends the words.
        if matches!(line.get(end), Some(b'<' | b'>')) && token.iter().all(u8::is_ascii_digit) {
            return true;
        }
        i = skip_blanks(line, end);
        match token {
            b"-e" => return false,
            b"-l" | b"-s" => i = shell_token(line, i).map_or(i, |(_, e)| skip_blanks(line, e)),
            b"-" => {}
            t if t.starts_with(b"-") => {}
            _ => return false,
        }
    }
    true
}

/// Skips option words (and their arguments, and `NAME=value` words when
/// `assignments`) starting at `i`; returns the index of the next word.
fn skip_options(line: &[u8], mut i: usize, arg_flags: &[&[u8]], assignments: bool) -> usize {
    for _ in 0..MAX_PIPE_TOKENS {
        let Some((token, end)) = shell_token(line, i) else {
            break;
        };
        if token.starts_with(b"-") {
            i = skip_blanks(line, end);
            if arg_flags.contains(&token) {
                i = shell_token(line, i).map_or(i, |(_, e)| skip_blanks(line, e));
            }
        } else if assignments && token.contains(&b'=') {
            i = skip_blanks(line, end);
        } else {
            break;
        }
    }
    i
}

/// Longest `-F` argument examined for `=@`.
const MAX_FORM_ARG: usize = 256;

/// Whether `-d`/`--data*`/`-F`/`-T`/`--upload-file` at `end` names a local
/// file. The `-F` argument scan stops at `curl_start + PATTERN_SPAN` and at
/// `MAX_FORM_ARG` bytes, so a run of `-F` flags stays linear.
pub(super) fn upload_flag(line: &[u8], word: &[u8], end: usize, curl_start: usize) -> bool {
    match word {
        b"--data-binary" | b"--data" | b"-d" => line.get(skip_blanks(line, end)) == Some(&b'@'),
        b"-F" => {
            let s = skip_blanks(line, end);
            let limit = (curl_start + PATTERN_SPAN)
                .min(s + MAX_FORM_ARG)
                .min(line.len());
            line[s..limit]
                .split(|&b| is_blank(b))
                .next()
                .is_some_and(|arg| arg.windows(2).any(|w| w == b"=@"))
        }
        b"-T" => line.get(end).is_some_and(|&b| is_blank(b)) && skip_blanks(line, end) < line.len(),
        b"--upload-file" => true,
        _ => false,
    }
}

/// Whether the `&` at `i` ends a command (`&&`, background `&`) rather than
/// belonging to a redirection (`2>&1`, `&>`) or a `|&` pipe.
pub(super) fn is_background_or_and(line: &[u8], i: usize) -> bool {
    let prev = i.checked_sub(1).map(|p| line[p]);
    !matches!(prev, Some(b'>' | b'<' | b'|')) && line.get(i + 1) != Some(&b'>')
}

/// Whether the next non-blank byte at or after `from` closes a `{ …; }` or
/// `( … )` group, whose output may still feed a pipe.
pub(super) fn closes_group(line: &[u8], from: usize) -> bool {
    matches!(line.get(skip_blanks(line, from)), Some(b'}' | b')'))
}
