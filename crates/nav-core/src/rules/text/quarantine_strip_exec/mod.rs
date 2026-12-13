//! `quarantine-strip-exec` (§5.2, #461): one script downloads a file into a
//! temp dir, strips its quarantine, makes it executable and runs it. Matched
//! on the `suspicious-strings` scan, so the file is read once; script text
//! only, never a binary's scattered strings.

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::formats::textclass::starts_with_binary_magic;
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::shown::shown_text;
use crate::rules::helpers::text_scan::{can_stream, is_documentation, scan_hits, STREAM_OVERLAP};

pub(super) mod mktemp;
pub(super) mod paths;
pub(super) mod shell;
pub(super) mod targets;

use mktemp::subst_mktemp;
use paths::{basename, has_dotdot, in_temp, is_relative, norm, same};
use shell::{
    expand_variants, is_assignment, logical_lines, record_assignments, redirection, split_commands,
    tokens, truncate,
};
use targets::{chmod_paths, download_targets, strip_paths};

/// Weight for a temp-dir target run with no arguments (Notify alone).
const WEIGHT_NO_ARGS: i32 = 15;
/// Weight for a temp-dir target run with arguments.
const WEIGHT_ARGS: i32 = 10;

/// Commands analysed per window, across `sh -c` recursion.
pub(super) const MAX_COMMANDS: usize = 50_000;
/// Bytes of one command considered; the rest is ignored.
pub(super) const MAX_COMMAND_BYTES: usize = 16 * 1024;
/// `sh -c` / `do shell script` nesting followed.
pub(super) const MAX_DEPTH: usize = 3;
/// Each of downloads, strips, chmods and runs tracked across the whole scan;
/// past it the oldest is dropped.
pub(super) const MAX_TRACKED: usize = 256;
/// Bytes of one tracked path; a longer one is not tracked. With `MAX_TRACKED`
/// this bounds the carried state to 1 MiB of paths plus the variables.
pub(super) const MAX_ENTRY: usize = 1024;
/// Wrapper commands (`sudo`, `env`, …) peeled off one command.
const MAX_PREFIXES: usize = 8;
/// Shell variables remembered; further new names are ignored.
pub(super) const MAX_VARS: usize = 256;
/// Values kept per variable, since an assignment may sit in a branch never run.
pub(super) const MAX_CANDIDATES: usize = 4;
/// Texts one token fans out to through variable candidates.
pub(super) const MAX_VARIANTS: usize = 8;
/// Variant combinations one command runs under, across its tokens.
pub(super) const MAX_COMBOS: usize = 2 * MAX_VARIANTS;
/// Command bytes re-run for extra variants per window; past it commands run
/// once on their raw tokens.
pub(super) const MAX_FAN_BYTES: usize = 8 * 1024 * 1024;
/// Bytes of a variable name; longer names are never tracked.
pub(super) const MAX_VAR_NAME: usize = 64;
/// Bytes of a variable's value kept.
pub(super) const MAX_VAR_VALUE: usize = 1024;
/// Bytes one token may grow to while variables are substituted.
pub(super) const MAX_EXPANDED: usize = 4096;

/// Directory prefixes a legitimate installer's own binary is never run from.
const TEMP_PREFIXES: [&str; 3] = ["/tmp/", "/private/tmp/", "/var/tmp/"];

/// The strongest match so far (weight 0 means none), and the chain state
/// carried from one streamed window to the next (§5.2, #473).
#[derive(Clone, Default)]
pub(crate) struct StripHits {
    pub(super) weight: i32,
    pub(super) target: String,
    pub(super) state: Chain,
    /// The file is not script text, so `evaluate` ignores the result and
    /// `scan` does nothing.
    pub(super) off: bool,
}

impl StripHits {
    /// Hits that scan only if `evaluate` can use the result for `ctx`.
    pub(crate) fn for_ctx(ctx: &ScanContext) -> Self {
        StripHits {
            off: is_documentation(ctx) || !is_script_text(ctx),
            ..Default::default()
        }
    }

    /// Whether tracked state was dropped for a cap, so a missing match is
    /// "could not check", not "clean".
    pub(super) fn lost(&self) -> bool {
        let s = &self.state;
        s.overflow_dl || ((s.overflow_other || s.overflow_vars) && s.saw_download)
    }
}

#[derive(Clone, Default)]
pub(super) struct Chain {
    /// Normalised download targets in a temp dir.
    pub(super) downloads: Vec<String>,
    pub(super) strips: Vec<String>,
    pub(super) chmods: Vec<String>,
    /// Normalised path run, and whether it got arguments.
    pub(super) runs: Vec<(String, bool)>,
    pub(super) cwd_temp: bool,
    pub(super) commands: usize,
    /// Shell assignments: per name its first value and latest distinct ones
    /// (`MAX_CANDIDATES` in all), since a branch may never have run. Values
    /// are already expanded.
    pub(super) vars: Vec<(String, Vec<String>)>,
    /// Bytes of command text re-run for extra variants so far.
    pub(super) fan_bytes: usize,
    /// `mktemp` stand-ins handed out so far; each call is its own file.
    pub(super) mktemps: usize,
    /// The current command's `cd` reached a temp dir in some variant.
    pub(super) cd_temp: bool,
    /// A temp-dir download was dropped for a cap.
    pub(super) overflow_dl: bool,
    /// A strip, chmod or run was dropped for a cap.
    pub(super) overflow_other: bool,
    /// A temp-dir download, or one to an unresolved `$VAR`, was seen, so a
    /// dropped step or variable could have mattered.
    pub(super) saw_download: bool,
    /// A variable name was not tracked (`MAX_VARS`, `MAX_VAR_NAME`).
    pub(super) overflow_vars: bool,
}

/// Analyses one window for the chain, carrying state in `hits` so steps in
/// different windows pair up, and keeps the strongest match.
pub(crate) fn scan(bytes: &[u8], is_first: bool, is_last: bool, hits: &mut StripHits) {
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
pub(super) fn whole_lines(bytes: &[u8], is_first: bool, is_last: bool) -> &[u8] {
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
pub(super) fn best_match(chain: &Chain) -> Option<(i32, String)> {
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

pub(super) fn run_text(text: &str, depth: usize, chain: &mut Chain) {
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
pub(super) const MAX_MKTEMP_SPAN: usize = 512;
/// `mktemp` substitutions made per line.
pub(super) const MAX_MKTEMP: usize = 64;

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
pub(super) fn combos(per: &[Vec<String>]) -> Vec<Vec<usize>> {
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
