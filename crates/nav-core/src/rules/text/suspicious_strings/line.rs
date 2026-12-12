use super::shell::{
    closes_group, command_start, directly_in_substitution, is_alternation, is_background_or_and,
    is_blank, is_word, pipe_to_shell, takes_args, upload_flag, words_follow,
};
use super::{
    DECODE_TO_SHELL, DOWNLOAD_TO_SHELL, LOCAL_UPLOAD, OSASCRIPT_DOWNLOAD, PATTERNS, PATTERN_SPAN,
};
use crate::rules::helpers::text_scan::STREAM_OVERLAP;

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

/// Matches the line-scoped patterns in one line, setting `hits`. `cut_start`
/// / `cut_end` mark a line edge that is a window edge, not a real delimiter.
pub(in crate::rules::text) fn scan_line(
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
pub(super) const LINE_TRIGGERS: &[&[u8]] = &[b"curl", b"wget", b"base64", b"openssl", b"xxd"];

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

pub(in crate::rules::text) fn has_trigger(line: &[u8]) -> bool {
    (0..line.len()).any(|i| {
        TRIGGER_STARTS[line[i] as usize] && LINE_TRIGGERS.iter().any(|t| line[i..].starts_with(t))
    })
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
pub(in crate::rules::text) fn for_each_line(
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
pub(in crate::rules::text) fn shell_runs_as_text(content: &[u8]) -> bool {
    !content
        .iter()
        .take(80)
        .take_while(|&&c| c != b'\n')
        .any(|&c| c == 0)
}
