use super::shell::redirection;
use super::{MAX_MKTEMP, MAX_MKTEMP_SPAN};

/// `line` with each `$(mktemp …)` / `` `mktemp …` `` replaced by a path that
/// is distinct per call (`mktemp_path`, numbered from `counter`). Linear: each
/// opener looks at most `MAX_MKTEMP_SPAN` bytes ahead. Openers inside single
/// quotes, and calls holding another `$(` or backtick, a line break or an
/// unbalanced quote, are left as is.
pub(in crate::rules::text) fn subst_mktemp<'a>(
    line: &'a str,
    counter: &mut usize,
) -> std::borrow::Cow<'a, str> {
    if !line.contains("mktemp") {
        return std::borrow::Cow::Borrowed(line);
    }
    let b = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let (mut copied, mut i, mut n) = (0, 0, 0);
    let (mut single, mut double) = (false, false);
    while i < b.len() && n < MAX_MKTEMP {
        match b[i] {
            b'\\' if !single => {
                i += 2;
                continue;
            }
            b'\'' if !double => single = !single,
            b'"' if !single => double = !double,
            _ => {}
        }
        if single {
            i += 1;
            continue;
        }
        let (open, close) = match b[i] {
            b'$' if b.get(i + 1) == Some(&b'(') => (i + 2, b')'),
            b'`' => (i + 1, b'`'),
            _ => {
                i += 1;
                continue;
            }
        };
        let window = &b[open..b.len().min(open + MAX_MKTEMP_SPAN)];
        let call = &line[open..];
        let is_mktemp = call
            .strip_prefix("mktemp")
            .is_some_and(|r| r.starts_with(|c: char| c.is_whitespace() || c == char::from(close)));
        let end = window.iter().position(|&c| c == close);
        let Some(end) = end.filter(|_| is_mktemp) else {
            i += 1;
            continue;
        };
        let args = &line[open + 6..open + end];
        let odd = |q: char| args.matches(q).count() % 2 == 1;
        if args.contains("$(") || args.contains(['`', '\n', '\r']) || odd('\'') || odd('"') {
            i += 1;
            continue;
        }
        out.push_str(&line[copied..i]);
        out.push_str(&mktemp_path(args, counter));
        i = open + end + 1;
        copied = i;
        n += 1;
    }
    out.push_str(&line[copied..]);
    std::borrow::Cow::Owned(out)
}

/// Path a `mktemp` call yields, from its words after the command: an
/// explicit template path, else `-p DIR` / `--tmpdir=DIR` or the temp dir
/// plus a fresh `.mktempN` name.
pub(in crate::rules::text) fn mktemp_path(args: &str, counter: &mut usize) -> String {
    // Only the mktemp command itself: stop at `||`, `&&`, `|` or `;`.
    let mut words = args
        .split_whitespace()
        .take_while(|w| !w.starts_with([';', '&', '|']))
        .map(|w| w.trim_matches(|c| c == '"' || c == '\''));
    let (mut dir, mut template) = (None, None);
    while let Some(w) = words.next() {
        if let Some(takes_next) = redirection(w) {
            if takes_next {
                words.next();
            }
        } else if let Some(d) = w.strip_prefix("--tmpdir=") {
            dir = Some(d);
        } else if w == "-p" {
            dir = words.next();
        } else if let Some(d) = w.strip_prefix("-p").filter(|_| !w.starts_with("--")) {
            dir = Some(d);
        } else if !w.starts_with('-') && w.contains('/') {
            template = Some(w);
        }
    }
    if let Some(t) = template {
        return t.to_string();
    }
    *counter += 1;
    let dir = dir.map_or("$TMPDIR", |d| d.trim_end_matches('/'));
    format!("{dir}/.mktemp{counter}")
}
