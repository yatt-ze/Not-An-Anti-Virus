//! Suspicious string/import scanning (§5.2): `dlopen`, `NSAppleScript`/
//! `osascript`, TCC database paths, Keychain APIs, curl-pipe-to-shell. A cheap
//! cross-platform substring scan, streamed past the 8 MiB prefix through the
//! scan's own file handle when truncation and file size allow it.

use std::ops::Range;

use crate::engine::context::ScanContext;
use crate::formats::textclass::{classify_text, TextClass};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::text_scan::{
    can_stream, is_documentation, scan_hits, Hits, STREAM_OVERLAP,
};
use crate::rules::{Rule, RuleOutcome};

/// Score per matched name marker in a script/text file.
pub(super) const NAME_WEIGHT: i32 = 2;

/// Cap on the combined name-marker score: names corroborate, and cannot reach
/// Notify alone (§5.2).
pub(super) const NAME_FLOOR_CAP: i32 = 5;

/// Cap on the combined intent-pattern score in a Mach-O: commands embedded
/// in a compiled program are data it may print or run, so they corroborate
/// and cannot reach Notify alone (§5.2, #191).
pub(super) const MACHO_PATTERN_CAP: i32 = crate::engine::scan::MEDIUM_SCORE_THRESHOLD - 1;

/// Cap on the combined score of patterns matched only on shell comment lines,
/// or anywhere in documentation: with every name marker they stay below
/// Notify (§5.2, #318, #325).
pub(super) const COMMENT_PATTERN_CAP: i32 =
    crate::engine::scan::MEDIUM_SCORE_THRESHOLD - 1 - NAME_FLOOR_CAP;

/// A bare name that only corroborates intent patterns.
pub(crate) struct Marker {
    pub(super) needle: &'static str,
    pub(super) note: &'static str,
    /// Require a non-word byte (or end of input) after the needle — see
    /// `ends_token`. Used for markers that would otherwise match as a
    /// prefix of an unrelated word (`| sh` inside `| shasum`).
    pub(super) bounded: bool,
}

pub(crate) const MARKERS: &[Marker] = &[
    Marker {
        needle: "NSAppleScript",
        note: "references NSAppleScript (AppleScript execution API)",
        bounded: false,
    },
    Marker {
        needle: "osascript",
        note: "references osascript (AppleScript/JXA interpreter)",
        bounded: false,
    },
    Marker {
        needle: "dlopen",
        note: "references dlopen (dynamic library loading)",
        bounded: false,
    },
    Marker {
        needle: "SecKeychain",
        note: "references Keychain Services APIs",
        bounded: false,
    },
    Marker {
        needle: "curl ",
        note: "references curl (URL transfer tool)",
        bounded: false,
    },
    Marker {
        needle: "| sh",
        note: "pipes output into sh",
        bounded: true,
    },
    Marker {
        needle: "| bash",
        note: "pipes output into bash",
        bounded: true,
    },
];

/// Whether `next`, the byte after a bounded marker (`None`: end of window),
/// ends it as a token rather than a prefix of a longer word (`| sh` in
/// `| shasum`). A negative class, since content may be binary. A match
/// running off a non-final window is judged again in the next window's
/// overlap, so it counts only when `is_last`.
fn ends_token(next: Option<&u8>, is_last: bool) -> bool {
    match next {
        None => is_last,
        Some(&b) => !is_word(b),
    }
}

/// The intent pattern found by plain substring search, with the markers.
const TCC_NEEDLE: &[u8] = b"TCC.db";

/// Bytes that start some `MARKERS` needle or [`TCC_NEEDLE`].
const NEEDLE_STARTS: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < MARKERS.len() {
        t[MARKERS[i].needle.as_bytes()[0] as usize] = true;
        i += 1;
    }
    t[TCC_NEEDLE[0] as usize] = true;
    t
};

// `find_needles` matches raw bytes, which equals the decoded text only for ASCII needles.
const _: () = {
    let mut i = 0;
    while i < MARKERS.len() {
        assert!(MARKERS[i].needle.is_ascii());
        i += 1;
    }
    assert!(TCC_NEEDLE.is_ascii());
};

/// Sets `hits` for every `MARKERS` needle and [`TCC_NEEDLE`] in `bytes`, in
/// one pass. The needles are ASCII and lossy decoding never adds, drops or
/// moves an ASCII byte, so this matches a search of the decoded text.
pub(crate) fn find_needles(bytes: &[u8], is_last: bool, hits: &mut Hits) {
    for i in 0..bytes.len() {
        if !NEEDLE_STARTS[bytes[i] as usize] {
            continue;
        }
        let rest = &bytes[i..];
        for (j, marker) in MARKERS.iter().enumerate() {
            let needle = marker.needle.as_bytes();
            if !hits.markers[j]
                && rest.starts_with(needle)
                && (!marker.bounded || ends_token(rest.get(needle.len()), is_last))
            {
                hits.markers[j] = true;
            }
        }
        if rest.starts_with(TCC_NEEDLE) {
            hits.patterns[TCC_DATABASE] = true;
        }
    }
}

/// Longest `MARKERS` needle, in bytes.
const fn max_marker_len() -> usize {
    let mut max = 0usize;
    let mut i = 0usize;
    while i < MARKERS.len() {
        let len = MARKERS[i].needle.len();
        if len > max {
            max = len;
        }
        i += 1;
    }
    max
}

pub(crate) const MAX_MARKER_LEN: usize = max_marker_len();

/// A pattern must complete within this many bytes, first token to last.
pub(crate) const PATTERN_SPAN: usize = 4096;

/// Extra bytes of left context a streamed window keeps so a pattern's
/// command-position check never sees a window edge.
pub(crate) const CONTEXT_LOOKBACK: usize = 64;

/// A multi-token intent (§5.2) that scores independently of the name markers.
pub(crate) struct IntentPattern {
    pub(super) weight: i32,
    pub(super) note: &'static str,
    pub(super) comment_note: &'static str,
    pub(super) doc_note: &'static str,
}

pub(super) const DOWNLOAD_TO_SHELL: usize = 0;
pub(super) const DECODE_TO_SHELL: usize = 1;
pub(super) const OSASCRIPT_DOWNLOAD: usize = 2;
pub(super) const TCC_DATABASE: usize = 3;
pub(super) const LOCAL_UPLOAD: usize = 4;

pub(crate) const PATTERNS: &[IntentPattern] = &[
    IntentPattern {
        weight: 15,
        note: "download piped to a shell",
        comment_note: "download piped to a shell, in a comment",
        doc_note: "download piped to a shell, in documentation",
    },
    IntentPattern {
        weight: 15,
        note: "decoded payload piped to a shell",
        comment_note: "decoded payload piped to a shell, in a comment",
        doc_note: "decoded payload piped to a shell, in documentation",
    },
    IntentPattern {
        weight: 15,
        note: "osascript runs a download",
        comment_note: "osascript runs a download, in a comment",
        doc_note: "osascript runs a download, in documentation",
    },
    IntentPattern {
        weight: 10,
        note: "references the TCC permissions database directly",
        comment_note: "references the TCC permissions database directly",
        doc_note: "references the TCC permissions database directly",
    },
    IntentPattern {
        weight: 10,
        note: "curl uploads a local file",
        comment_note: "curl uploads a local file, in a comment",
        doc_note: "curl uploads a local file, in documentation",
    },
];

pub(super) fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn skip_blanks(line: &[u8], mut i: usize) -> usize {
    while i < line.len() && is_blank(line[i]) {
        i += 1;
    }
    i
}

/// Whether the words after byte `from` are exactly `words`, blank-separated.
fn words_follow(line: &[u8], mut from: usize, words: &[&[u8]]) -> bool {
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
fn command_start(line: &[u8], s: usize, e: usize, cut_start: bool) -> Option<usize> {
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
fn is_alternation(line: &[u8], pipe: usize) -> bool {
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
fn takes_args(line: &[u8], e: usize) -> bool {
    let i = e + usize::from(matches!(line.get(e), Some(b'"' | b'\'')));
    line.get(i).is_some_and(|&b| {
        !matches!(
            b,
            b'|' | b',' | b')' | b'}' | b']' | b';' | b':' | b'=' | b'&'
        )
    })
}

/// Whether the token at `s` sits directly inside `<(` or `$(`.
fn directly_in_substitution(line: &[u8], s: usize) -> bool {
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
fn pipe_to_shell(line: &[u8], pipe: usize, cut_end: bool) -> Option<(usize, bool)> {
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

/// A decoder invocation waiting for its flags.
#[derive(Clone, Copy)]
struct Decoder {
    start: usize,
    subcommand: bool,
    flag: bool,
}

impl Decoder {
    fn ready(&self) -> bool {
        self.subcommand && self.flag
    }
}

/// Per-line matcher state; every `Option<usize>` is the start of the most
/// recent qualifying token, the best candidate for the span check.
#[derive(Default)]
struct LineState {
    downloader: Option<usize>,
    shellish: Option<usize>,
    curl: Option<usize>,
    /// `base64`, `openssl`, `xxd`.
    decoders: [Option<Decoder>; 3],
    osascript: Option<usize>,
    osascript_runs_shell: bool,
}

fn within_span(start: usize, end: usize) -> bool {
    end - start <= PATTERN_SPAN
}

/// Longest `-F` argument examined for `=@`.
const MAX_FORM_ARG: usize = 256;

/// Whether `-d`/`--data*`/`-F`/`-T`/`--upload-file` at `end` names a local
/// file. The `-F` argument scan stops at `curl_start + PATTERN_SPAN` and at
/// `MAX_FORM_ARG` bytes, so a run of `-F` flags stays linear.
fn upload_flag(line: &[u8], word: &[u8], end: usize, curl_start: usize) -> bool {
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
fn is_background_or_and(line: &[u8], i: usize) -> bool {
    let prev = i.checked_sub(1).map(|p| line[p]);
    !matches!(prev, Some(b'>' | b'<' | b'|')) && line.get(i + 1) != Some(&b'>')
}

/// Whether the next non-blank byte at or after `from` closes a `{ …; }` or
/// `( … )` group, whose output may still feed a pipe.
fn closes_group(line: &[u8], from: usize) -> bool {
    matches!(line.get(skip_blanks(line, from)), Some(b'}' | b')'))
}

/// Matches the line-scoped patterns in one line, setting `hits`. `cut_start`
/// / `cut_end` mark a line edge that is a window edge, not a real delimiter.
pub(super) fn scan_line(
    line: &[u8],
    cut_start: bool,
    cut_end: bool,
    hits: &mut [bool; PATTERNS.len()],
) {
    let mut st = LineState::default();
    let (mut single, mut double) = (false, false);
    let mut i = 0;
    while i < line.len() {
        let b = line[i];
        let unquoted = !single && !double;
        match b {
            b'\\' if !single => {
                // An escaped metacharacter (or backslash) is literal; a
                // backslash before a word is the `\curl` form.
                let literal = line
                    .get(i + 1)
                    .is_some_and(|&c| !is_word(c) && !is_blank(c));
                i += if literal { 2 } else { 1 };
                continue;
            }
            b'\'' if !double => {
                single = !single;
                i += 1;
                continue;
            }
            b'"' if !single => {
                double = !double;
                i += 1;
                continue;
            }
            b';' if unquoted && !closes_group(line, i + 1) => st = LineState::default(),
            b'&' if unquoted && is_background_or_and(line, i) && !closes_group(line, i + 1) => {
                st = LineState::default();
            }
            b'|' if unquoted && line.get(i + 1) == Some(&b'|') => st = LineState::default(),
            _ => {}
        }
        if line[i] == b'|' {
            if let Some((end, osascript)) =
                pipe_to_shell(line, i, cut_end).filter(|_| !is_alternation(line, i))
            {
                if st.downloader.is_some_and(|d| within_span(d, end)) {
                    hits[if osascript {
                        OSASCRIPT_DOWNLOAD
                    } else {
                        DOWNLOAD_TO_SHELL
                    }] = true;
                }
                if st
                    .decoders
                    .iter()
                    .flatten()
                    .any(|d| d.ready() && within_span(d.start, end))
                {
                    hits[DECODE_TO_SHELL] = true;
                }
            }
            i += 1;
            continue;
        }
        if !is_word(line[i]) {
            i += 1;
            continue;
        }
        let (s, mut e) = (i, i);
        while e < line.len() && is_word(line[e]) {
            e += 1;
        }
        i = e;
        if (s == 0 && cut_start) || (e == line.len() && cut_end) {
            continue;
        }
        let word = &line[s..e];
        let head = if matches!(
            word,
            b"curl"
                | b"wget"
                | b"sh"
                | b"bash"
                | b"zsh"
                | b"eval"
                | b"base64"
                | b"openssl"
                | b"xxd"
                | b"osascript"
        ) {
            command_start(line, s, e, cut_start)
        } else {
            None
        };

        if let Some(cs) = head {
            match word {
                b"curl" | b"wget" if !takes_args(line, e) => {}
                b"curl" | b"wget" => {
                    st.downloader = Some(cs);
                    if word == b"curl" {
                        st.curl = Some(cs);
                    }
                    if directly_in_substitution(line, cs)
                        && st.shellish.is_some_and(|sh| within_span(sh, e))
                    {
                        hits[DOWNLOAD_TO_SHELL] = true;
                    }
                }
                b"sh" | b"bash" | b"zsh" | b"eval" => st.shellish = Some(cs),
                b"base64" => {
                    st.decoders[0] = Some(Decoder {
                        start: cs,
                        subcommand: true,
                        flag: false,
                    });
                }
                b"openssl" => {
                    st.decoders[1] = Some(Decoder {
                        start: cs,
                        subcommand: false,
                        flag: false,
                    });
                }
                b"xxd" => {
                    st.decoders[2] = Some(Decoder {
                        start: cs,
                        subcommand: true,
                        flag: false,
                    });
                }
                _ => {
                    st.osascript = Some(cs);
                    st.osascript_runs_shell = false;
                }
            }
        }

        match word {
            b"-d" | b"-D" | b"--decode" => {
                if let Some(d) = &mut st.decoders[0] {
                    d.flag = true;
                }
                if word == b"-d" {
                    if let Some(d) = &mut st.decoders[1] {
                        d.flag = true;
                    }
                }
            }
            b"-r" => {
                if let Some(d) = &mut st.decoders[2] {
                    d.flag = true;
                }
            }
            b"enc" | b"base64" => {
                if let Some(d) = &mut st.decoders[1] {
                    d.subcommand = true;
                }
            }
            b"do" if words_follow(line, e, &[b"shell", b"script"]) => {
                // AppleScript source needs no `osascript` token.
                st.osascript.get_or_insert(s);
                st.osascript_runs_shell = true;
            }
            b"curl" | b"wget" if takes_args(line, e) => {
                if let Some(o) = st.osascript {
                    if st.osascript_runs_shell && within_span(o, e) {
                        hits[OSASCRIPT_DOWNLOAD] = true;
                    }
                }
            }
            _ => {}
        }
        if let Some(c) = st.curl {
            if within_span(c, e) && upload_flag(line, word, e, c) {
                hits[LOCAL_UPLOAD] = true;
            }
        }
    }
}

/// Words one of which every [`scan_line`] hit needs. Every intent pattern
/// matched there must need one of these.
const LINE_TRIGGERS: &[&[u8]] = &[b"curl", b"wget", b"base64", b"openssl", b"xxd"];

/// Bytes that start some [`LINE_TRIGGERS`] word.
const TRIGGER_STARTS: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < LINE_TRIGGERS.len() {
        t[LINE_TRIGGERS[i][0] as usize] = true;
        i += 1;
    }
    t
};

pub(super) fn has_trigger(line: &[u8]) -> bool {
    (0..line.len()).any(|i| {
        TRIGGER_STARTS[line[i] as usize] && LINE_TRIGGERS.iter().any(|t| line[i..].starts_with(t))
    })
}

/// Runs [`scan_line`] over each line of `bytes` (see [`for_each_line`]).
/// Only lines holding a [`LINE_TRIGGERS`] word are lossy-decoded and scanned;
/// decoding splits cleanly at ASCII bytes, so this equals decoding the whole
/// window first. Comment-line matches go to `hits.comment_patterns`; the
/// early exit looks at full-weight `hits.patterns` only.
pub(crate) fn scan_patterns(bytes: &[u8], is_first: bool, is_last: bool, hits: &mut Hits) {
    let Hits {
        patterns,
        comment_patterns,
        comment_carry,
        ..
    } = hits;
    if patterns.iter().all(|&h| h) {
        return;
    }
    for_each_line(
        bytes,
        is_first,
        is_last,
        comment_carry,
        |line, cut_start, cut_end, comment| {
            if has_trigger(line) {
                let target = if comment {
                    &mut *comment_patterns
                } else {
                    &mut *patterns
                };
                // Decoded, not raw: U+FFFD's width feeds the span limits.
                scan_line(
                    String::from_utf8_lossy(line).as_bytes(),
                    cut_start,
                    cut_end,
                    target,
                );
            }
            !patterns.iter().all(|&h| h)
        },
    );
}

/// Whether the first non-blank byte of `line` is `#`.
fn is_comment(line: &[u8]) -> bool {
    line.iter().find(|&&b| !is_blank(b)) == Some(&b'#')
}

/// Calls `f(line, cut_start, cut_end, comment)` on each non-empty
/// `\n`/`\r`/NUL-delimited line of `bytes` until it returns `false`; a
/// backslash before `\n` or `\r\n` joins the next line (as one blank), except
/// after a comment. `is_first`/`is_last` say whether the window's edges are
/// real input edges; `cut_*` mark a line edge that isn't. `carry` holds the
/// comment state across windows (§5.2).
pub(super) fn for_each_line(
    bytes: &[u8],
    is_first: bool,
    is_last: bool,
    carry: &mut bool,
    mut f: impl FnMut(&[u8], bool, bool, bool) -> bool,
) {
    let incoming = *carry;
    let next_window = bytes.len().saturating_sub(STREAM_OVERLAP);
    let mut joined: Vec<u8> = Vec::new();
    let mut line_start = 0;
    let mut start = 0;
    let mut comment = false;
    while start <= bytes.len() {
        let end = bytes[start..]
            .iter()
            .position(|&b| matches!(b, b'\n' | b'\r' | 0))
            .map_or(bytes.len(), |p| start + p);
        if joined.is_empty() {
            comment = if line_start == 0 && !is_first {
                incoming
            } else {
                is_comment(&bytes[start..end])
            };
        }
        let newline_len = match (bytes.get(end), bytes.get(end + 1)) {
            (Some(b'\n'), _) => 1,
            (Some(b'\r'), Some(b'\n')) => 2,
            _ => 0,
        };
        if !comment && newline_len > 0 && end > start && bytes[end - 1] == b'\\' {
            joined.extend_from_slice(&bytes[start..end - 1]);
            joined.push(b' ');
            start = end + newline_len;
            continue;
        }
        if (line_start..=end).contains(&next_window) {
            *carry = comment;
        }
        let line = if joined.is_empty() {
            &bytes[start..end]
        } else {
            joined.extend_from_slice(&bytes[start..end]);
            &joined[..]
        };
        if !line.is_empty()
            && !f(
                line,
                line_start == 0 && !is_first,
                end == bytes.len() && !is_last,
                comment,
            )
        {
            return;
        }
        joined.clear();
        start = end + 1;
        line_start = start;
    }
}

/// True if `sh file` runs `content` as a script: bash and zsh refuse it as
/// binary only for a NUL before the first newline in its first 80 bytes.
/// A Mach-O header whose cputype starts with `\n` passes (#389).
pub(super) fn shell_runs_as_text(content: &[u8]) -> bool {
    !content
        .iter()
        .take(80)
        .take_while(|&&c| c != b'\n')
        .any(|&c| c == 0)
}

/// Total weight and notes (patterns first, then counted names) for `hits`.
/// Patterns matched only on comment lines, or anywhere in a documentation
/// file, add at most [`COMMENT_PATTERN_CAP`].
/// Patterns in a Mach-O are capped; names count only in script/text.
fn score(hits: &Hits, ctx: &ScanContext) -> (i32, Vec<&'static str>) {
    let doc = is_documentation(ctx);
    let mut weight = 0;
    let mut notes: Vec<&'static str> = Vec::new();
    for (p, _) in PATTERNS
        .iter()
        .zip(hits.patterns.iter())
        .filter(|(_, &hit)| hit && !doc)
    {
        weight += p.weight;
        notes.push(p.note);
    }
    let mut comment_weight = 0;
    for (p, (_, &full)) in PATTERNS
        .iter()
        .zip(hits.comment_patterns.iter().zip(hits.patterns.iter()))
        .filter(|(_, (&c, &full))| (c && !full) || (doc && full))
    {
        comment_weight += p.weight;
        notes.push(if full { p.doc_note } else { p.comment_note });
    }
    weight += comment_weight.min(COMMENT_PATTERN_CAP);
    // A parsed slice, not bare magic: magic + junk + a newline still runs as a script.
    let macho_script =
        !ctx.macho().images.is_empty() && ctx.content.as_deref().is_some_and(shell_runs_as_text);
    if weight > MACHO_PATTERN_CAP && !ctx.macho().images.is_empty() && !macho_script {
        weight = MACHO_PATTERN_CAP;
    }
    // Binaries name APIs legitimately; only script/text counts names.
    let names_count = hits.markers.iter().any(|&h| h)
        && ctx.content.as_deref().is_some_and(|content| {
            matches!(classify_text(content, &ctx.path), TextClass::Text { .. })
        });
    if names_count {
        let names: Vec<&'static str> = MARKERS
            .iter()
            .zip(hits.markers.iter())
            .filter(|(_, &hit)| hit)
            .map(|(m, _)| m.note)
            .collect();
        weight += (names.len() as i32 * NAME_WEIGHT).min(NAME_FLOOR_CAP);
        notes.extend(names);
    }
    (weight, notes)
}

pub struct SuspiciousStringsRule;

impl Default for SuspiciousStringsRule {
    fn default() -> Self {
        SuspiciousStringsRule
    }
}

impl Rule for SuspiciousStringsRule {
    fn id(&self) -> &'static str {
        "suspicious-strings"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    /// Scores intent patterns and name markers. Skips SIP-protected files
    /// (§5.2, #482).
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let (hits, ok) = scan_hits(ctx).ok_or(RuleOutcome::NotApplicable)?;
        if !ok {
            ctx.mark_incomplete(self.id());
        }
        // A stream that failed partway still reported real hits from before
        // the failure — keep those rather than discard them; a failure with
        // nothing that scores is NotApplicable, not clean (a name in a binary
        // scores 0 but could have hidden a pattern).
        if !ok && score(hits, ctx).0 == 0 {
            return Err(RuleOutcome::NotApplicable);
        }

        let (weight, notes) = score(hits, ctx);
        if weight == 0 || crate::rules::helpers::sip::sip_protected(ctx) {
            return Ok(None);
        }

        let description = format!("matched {} indicator(s): {}", notes.len(), notes.join("; "));

        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight,
            description,
            category: self.category(),
        }))
    }

    /// Streams the whole file through the scan's own handle (§11.7) when it's
    /// within the streaming cap and the stream didn't fail partway —
    /// otherwise unread bytes past the 8 MiB prefix may hide a marker.
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        can_stream(ctx) && !ctx.marked_incomplete(self.id())
    }
}

/// Most bytes [`scan_cut_lines`] reads on each side of a span edge.
const CUT_LINE_MAX: usize = 4096;

/// Adds the patterns a line crossing an edge of `spans` in `raw` matches only
/// whole: masked member data can finish a shell line its name starts, or start
/// one the next bytes finish (§6.2, #464). NULs are dropped, as bash and zsh do.
/// Charges the bytes scanned to `budget`; returns false if it ran out.
pub(crate) fn scan_cut_lines(
    raw: &[u8],
    spans: &[Range<usize>],
    budget: &mut usize,
    hits: &mut Hits,
) -> bool {
    let edges = spans.iter().flat_map(|s| [s.start, s.end]);
    for edge in edges.filter(|&e| e > 0 && e < raw.len()) {
        let from = edge.saturating_sub(CUT_LINE_MAX);
        let to = (edge + CUT_LINE_MAX).min(raw.len());
        let nl = |b: &u8| *b == b'\n';
        let start = raw[from..edge]
            .iter()
            .rposition(nl)
            .map_or(from, |i| from + i + 1);
        let end = raw[edge..to].iter().position(nl).map_or(to, |i| edge + i);
        let Some(left) = budget.checked_sub(2 * (end - start)) else {
            return false;
        };
        *budget = left;
        let [line, head, tail] = [start..end, start..edge, edge..end].map(|r| {
            let text: Vec<u8> = raw[r].iter().copied().filter(|&b| b != 0).collect();
            let mut found = Hits::new();
            scan_patterns(&text, true, true, &mut found);
            found
        });
        let seen = |h: &Hits, i: usize| h.patterns[i] || h.comment_patterns[i];
        for i in (0..PATTERNS.len()).filter(|&i| !seen(&head, i) && !seen(&tail, i)) {
            hits.patterns[i] |= line.patterns[i];
            hits.comment_patterns[i] |= line.comment_patterns[i];
        }
    }
    true
}
