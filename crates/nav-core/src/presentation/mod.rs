//! Canonical presentation contract for a [`ScanResult`]: the versioned
//! `--json` envelope and the `ScanResult`/`TargetScan` → exit-code mapping
//! (§8). `navctl` and `navd` both render a verdict through here so they
//! can't drift on schema or exit taxonomy.

use serde::Serialize;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::context::MAX_CONTENT_BYTES;
use crate::model::{CoverageGap, MatchedSignal, Recommendation, ScanCompleteness, ScanResult};
use crate::rules::UNINSPECTED_CONTAINER_ID;
use crate::target::TargetScan;

/// Version of the scan `--json` output shape (§8). Bump on any breaking
/// change to the emitted fields — scripts key off this to detect drift.
pub const SCAN_JSON_SCHEMA_VERSION: u32 = 2;

/// Serializes `value` to a JSON object with `schema_version` merged in.
/// `value` must serialize to a JSON object (every current caller does).
/// Errors only if `value`'s own `Serialize` impl fails.
pub fn with_schema_version<T: Serialize>(
    value: &T,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut v = serde_json::to_value(value)?;
    if let serde_json::Value::Object(map) = &mut v {
        map.insert("schema_version".into(), SCAN_JSON_SCHEMA_VERSION.into());
    }
    Ok(v)
}

/// `result` as a single-line JSON string carrying `schema_version` — the
/// entry point for a caller (`navd`) that must not take its own
/// `serde_json` dependency just to print a verdict.
pub fn scan_result_json(result: &ScanResult) -> Result<String, serde_json::Error> {
    Ok(with_schema_version(result)?.to_string())
}

/// Human notes for the entries `scan`'s walk passed over by design (#159),
/// without a program prefix; empty when there were none. Informational
/// only: they do not change the exit code (§8). `all_links` adds the count
/// of links and special files that stay inside the target; links that
/// resolve outside it are always noted. `on_images` words that note for a
/// walk whose results include mounted disk images' volumes.
pub fn not_walked_notes(scan: &TargetScan, all_links: bool, on_images: bool) -> Vec<String> {
    let nw = scan.not_walked;
    let root = scan.root.display();
    let mut notes = Vec::new();
    if nw.subdirs > 0 {
        let (noun, pronoun) = if nw.subdirs == 1 {
            ("subfolder", "it")
        } else {
            ("subfolders", "them")
        };
        notes.push(format!(
            "{} {noun} not scanned. Add --recursive to include {pronoun}.",
            nw.subdirs
        ));
    }
    if nw.links_outside > 0 {
        let (noun, verb, pronoun) = if nw.links_outside == 1 {
            ("symlink", "points", "it is")
        } else {
            ("symlinks", "point", "they are")
        };
        let image = if on_images {
            format!(" or the disk image {pronoun} on")
        } else {
            String::new()
        };
        notes.push(format!(
            "{} {noun} {verb} outside {root}{image}, not followed.",
            nw.links_outside
        ));
    }
    let inside = nw.links_and_special - nw.links_outside;
    if all_links && inside > 0 {
        let other = if nw.links_outside > 0 { "other " } else { "" };
        let what = if inside == 1 {
            "symlink or special file was"
        } else {
            "symlinks or special files were"
        };
        notes.push(format!("{inside} {other}{what} not followed."));
    }
    notes
}

/// A signal's one-line reason and, for a container that was not inspected,
/// the next step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub what: String,
    pub next: Option<String>,
}

/// `description` as its `; `-separated clauses, each with its
/// `matched N indicator(s): ` lead-in dropped (a container prefix such as
/// `install script ./preinstall: ` stays). Never empty.
pub fn reason_clauses(description: &str) -> Vec<String> {
    let mut clauses: Vec<String> = split_clauses(description)
        .into_iter()
        .map(|c| strip_matched(&c))
        .filter(|c| !c.is_empty())
        .collect();
    if clauses.is_empty() {
        clauses.push(description.to_string());
    }
    clauses
}

/// `s` split on `; ` outside parentheses, which keep their own `; `.
fn split_clauses(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ';' if depth == 0 && chars.peek() == Some(&' ') => {
                chars.next();
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    out.push(cur);
    out
}

/// `clause` without a `matched N indicator(s): ` span.
fn strip_matched(clause: &str) -> String {
    const LEAD: &str = "matched ";
    const TAIL: &str = " indicator(s): ";
    let Some(start) = clause.find(LEAD) else {
        return clause.to_string();
    };
    let digits = &clause[start + LEAD.len()..];
    let n = digits.bytes().take_while(u8::is_ascii_digit).count();
    match digits[n..].strip_prefix(TAIL) {
        Some(rest) if n > 0 => format!("{}{rest}", &clause[..start]),
        _ => clause.to_string(),
    }
}

/// The short form of `signal`: its first clause ([`reason_clauses`]). An
/// `uninspected-container` description `<what> — <next step>` splits into
/// `what` and a capitalised, full-stopped `next`.
pub fn short_reason(signal: &MatchedSignal) -> Reason {
    let first = reason_clauses(&signal.description).swap_remove(0);
    if signal.id == UNINSPECTED_CONTAINER_ID {
        if let Some((what, next)) = first.split_once(" — ") {
            return Reason {
                what: what.to_string(),
                next: Some(sentence(next)),
            };
        }
    }
    Reason {
        what: first,
        next: None,
    }
}

fn sentence(s: &str) -> String {
    let mut chars = s.chars();
    let head: String = chars
        .next()
        .into_iter()
        .flat_map(char::to_uppercase)
        .collect();
    format!("{head}{}.", chars.as_str().trim_end_matches('.'))
}

/// Plain-words lines for the coverage gaps of `result` that no signal
/// already explains: a rule that produced a signal prints its gap there, so
/// the gap is not repeated. Rule gaps of one kind merge into one line.
pub fn gap_notes(result: &ScanResult) -> Vec<String> {
    let explained = |rule: &str| result.signals.iter().any(|s| s.id == rule);
    let mut notes = Vec::new();
    let mut not_run = Vec::new();
    let mut unfinished = Vec::new();
    for gap in &result.coverage_gaps {
        match gap {
            CoverageGap::Unreadable => notes.push("couldn't be read".to_string()),
            CoverageGap::Truncated => notes.push(format!(
                "only the first {} MiB was read",
                MAX_CONTENT_BYTES / (1024 * 1024)
            )),
            CoverageGap::RuleNotApplicable { rule } if !explained(rule) => {
                not_run.push(rule.as_str())
            }
            CoverageGap::RuleIncomplete { rule } if !explained(rule) => {
                unfinished.push(rule.as_str())
            }
            CoverageGap::RuleNotApplicable { .. } | CoverageGap::RuleIncomplete { .. } => {}
            CoverageGap::NotMounted { reason } => {
                notes.push(format!("disk image not mounted: {reason}"))
            }
            CoverageGap::ByteBudget => notes.push(
                "the target byte budget ran out before this file was fully scanned \
                 (raise --max-total-bytes)"
                    .to_string(),
            ),
        }
    }
    if !not_run.is_empty() {
        notes.push(format!("check couldn't run: {}", not_run.join(", ")));
    }
    if !unfinished.is_empty() {
        notes.push(format!("check didn't finish: {}", unfinished.join(", ")));
    }
    notes
}

/// `s` with control characters (C0, DEL, C1) and bidi embedding/override/
/// isolate characters replaced by U+FFFD, so untrusted text cannot rewrite
/// terminal output (§8). Borrows when nothing needs replacing.
pub fn terminal_safe(s: &str) -> std::borrow::Cow<'_, str> {
    fn unsafe_char(c: char) -> bool {
        c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
    }
    if !s.chars().any(unsafe_char) {
        return std::borrow::Cow::Borrowed(s);
    }
    std::borrow::Cow::Owned(
        s.chars()
            .map(|c| if unsafe_char(c) { '\u{FFFD}' } else { c })
            .collect(),
    )
}

static STDOUT_CLOSED: AtomicBool = AtomicBool::new(false);
static STDERR_CLOSED: AtomicBool = AtomicBool::new(false);

/// Writes `text` to stdout (`err` = false) or stderr without panicking. A
/// broken pipe latches that stream closed and later writes are no-ops, so the
/// program runs to completion with its normal exit code (§8); any other write
/// error drops only that write.
#[doc(hidden)]
pub fn emit(err: bool, text: &str) {
    use std::io::Write;
    let flag = if err { &STDERR_CLOSED } else { &STDOUT_CLOSED };
    if flag.load(Ordering::Relaxed) {
        return;
    }
    let res = if err {
        std::io::stderr().lock().write_all(text.as_bytes())
    } else {
        std::io::stdout().lock().write_all(text.as_bytes())
    };
    if res.is_err_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) {
        flag.store(true, Ordering::Relaxed);
    }
}

/// `println!` through [`terminal_safe`], tolerant of a closed stdout; for
/// human output only.
#[macro_export]
macro_rules! safe_println {
    () => { $crate::presentation::emit(false, "\n") };
    ($($arg:tt)*) => {{
        let line = ::std::format!($($arg)*);
        $crate::presentation::emit(false, &::std::format!("{}\n", $crate::presentation::terminal_safe(&line)));
    }};
}

/// `print!` through [`terminal_safe`], tolerant of a closed stdout; for human
/// output only.
#[macro_export]
macro_rules! safe_print {
    ($($arg:tt)*) => {{
        let text = ::std::format!($($arg)*);
        $crate::presentation::emit(false, &$crate::presentation::terminal_safe(&text));
    }};
}

/// `eprintln!` through [`terminal_safe`], tolerant of a closed stderr; for
/// human output only.
#[macro_export]
macro_rules! safe_eprintln {
    ($($arg:tt)*) => {{
        let line = ::std::format!($($arg)*);
        $crate::presentation::emit(true, &::std::format!("{}\n", $crate::presentation::terminal_safe(&line)));
    }};
}

/// Unsanitised `println!` that tolerates a closed stdout; for machine-readable
/// (JSON) output only.
#[macro_export]
macro_rules! raw_println {
    () => { $crate::presentation::emit(false, "\n") };
    ($($arg:tt)*) => {
        $crate::presentation::emit(false, &::std::format!("{}\n", ::std::format!($($arg)*)))
    };
}

pub const CLEAN: u8 = 0;
pub const SUSPICIOUS: u8 = 1;
pub const HIGH_RISK: u8 = 2;
pub const INDETERMINATE: u8 = 3;
pub const OPERATIONAL_ERROR: u8 = 4;

/// Exit code for one file's [`ScanResult`] (§8): a real finding (`Notify` or
/// `NotifyAndSuggestQuarantine`) always reports its severity regardless of
/// completeness. `NoAction` maps to `CLEAN` only when `completeness` is
/// `Complete`; otherwise `INDETERMINATE` — incompleteness never reads as
/// `CLEAN` (§10/§11.8).
pub fn for_result(result: &ScanResult) -> u8 {
    match result.recommendation {
        Recommendation::NotifyAndSuggestQuarantine => HIGH_RISK,
        Recommendation::Notify => SUSPICIOUS,
        Recommendation::NoAction => {
            if matches!(result.completeness, ScanCompleteness::Complete) {
                CLEAN
            } else {
                INDETERMINATE
            }
        }
    }
}

/// Exit code for a whole-target scan (§8): the worst file's, per
/// [`TargetScan::worst`] (`CLEAN` when `results` is empty), raised to
/// `INDETERMINATE` if coverage was cut short (§11.12) and that severity was
/// `CLEAN` — a real finding still outranks "couldn't finish," but
/// incompleteness is never `CLEAN`.
pub fn for_target(scan: &TargetScan) -> u8 {
    let worst = scan.worst().map(for_result).unwrap_or(CLEAN);
    if !scan.coverage_complete() && worst == CLEAN {
        INDETERMINATE
    } else {
        worst
    }
}

/// Converts a taxonomy code into a process [`ExitCode`].
pub fn exit_code(value: u8) -> ExitCode {
    ExitCode::from(value)
}

#[cfg(test)]
mod tests;
