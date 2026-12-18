//! Terminal output: scan notes, control-character stripping, and broken-pipe-safe printing.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::engine::context::MAX_CONTENT_BYTES;
use crate::engine::target::TargetScan;
use crate::model::{CoverageGap, ScanResult};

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
    () => { $crate::engine::presentation::emit(false, "\n") };
    ($($arg:tt)*) => {{
        let line = ::std::format!($($arg)*);
        $crate::engine::presentation::emit(false, &::std::format!("{}\n", $crate::engine::presentation::terminal_safe(&line)));
    }};
}

/// `print!` through [`terminal_safe`], tolerant of a closed stdout; for human
/// output only.
#[macro_export]
macro_rules! safe_print {
    ($($arg:tt)*) => {{
        let text = ::std::format!($($arg)*);
        $crate::engine::presentation::emit(false, &$crate::engine::presentation::terminal_safe(&text));
    }};
}

/// `eprintln!` through [`terminal_safe`], tolerant of a closed stderr; for
/// human output only.
#[macro_export]
macro_rules! safe_eprintln {
    ($($arg:tt)*) => {{
        let line = ::std::format!($($arg)*);
        $crate::engine::presentation::emit(true, &::std::format!("{}\n", $crate::engine::presentation::terminal_safe(&line)));
    }};
}

/// Unsanitised `println!` that tolerates a closed stdout; for machine-readable
/// (JSON) output only.
#[macro_export]
macro_rules! raw_println {
    () => { $crate::engine::presentation::emit(false, "\n") };
    ($($arg:tt)*) => {
        $crate::engine::presentation::emit(false, &::std::format!("{}\n", ::std::format!($($arg)*)))
    };
}
