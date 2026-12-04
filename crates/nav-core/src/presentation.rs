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
mod tests {
    use super::*;
    use crate::model::EvidenceConfidence;
    use crate::target::{BudgetLimit, BudgetOutcome, TargetKind};
    use std::path::PathBuf;
    use std::time::SystemTime;

    #[test]
    fn terminal_safe_replaces_controls_and_bidi() {
        let bad = [
            '\x1b', '\r', '\n', '\t', '\x7f', '\u{9b}', '\u{202A}', '\u{202B}', '\u{202C}',
            '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ];
        for c in bad {
            let s = format!("a{c}b");
            assert_eq!(terminal_safe(&s), "a\u{FFFD}b", "U+{:04X}", c as u32);
        }
    }

    #[test]
    fn terminal_safe_keeps_ordinary_text_borrowed() {
        for s in [
            "café",
            "日本語のテキスト",
            "plain ascii /tmp/x",
            "a\u{200E}b",
        ] {
            assert!(matches!(terminal_safe(s), std::borrow::Cow::Borrowed(_)));
            assert_eq!(terminal_safe(s), s);
        }
    }

    fn sample_result() -> ScanResult {
        ScanResult {
            path: PathBuf::from("/tmp/sample"),
            score: 0,
            confidence: EvidenceConfidence::Low,
            completeness: ScanCompleteness::Complete,
            coverage_gaps: Vec::new(),
            signals: Vec::new(),
            recommendation: Recommendation::NoAction,
            engine_version: "test".to_string(),
            evaluated_at: SystemTime::UNIX_EPOCH,
        }
    }

    /// A real finding reports its severity even when the result is partial.
    #[test]
    fn for_result_partial_high_risk_is_high_risk() {
        let result = ScanResult {
            completeness: ScanCompleteness::Partial,
            recommendation: Recommendation::NotifyAndSuggestQuarantine,
            ..sample_result()
        };
        assert_eq!(for_result(&result), HIGH_RISK);
    }

    /// A real finding reports its severity even when the result is partial.
    #[test]
    fn for_result_partial_notify_is_suspicious() {
        let result = ScanResult {
            completeness: ScanCompleteness::Partial,
            recommendation: Recommendation::Notify,
            ..sample_result()
        };
        assert_eq!(for_result(&result), SUSPICIOUS);
    }

    /// A partial "nothing found" result is indeterminate, not clean.
    #[test]
    fn for_result_partial_no_action_is_indeterminate() {
        let result = ScanResult {
            completeness: ScanCompleteness::Partial,
            recommendation: Recommendation::NoAction,
            ..sample_result()
        };
        assert_eq!(for_result(&result), INDETERMINATE);
    }

    /// An indeterminate "nothing found" result is indeterminate, not clean.
    #[test]
    fn for_result_indeterminate_no_action_is_indeterminate() {
        let result = ScanResult {
            completeness: ScanCompleteness::Indeterminate,
            recommendation: Recommendation::NoAction,
            ..sample_result()
        };
        assert_eq!(for_result(&result), INDETERMINATE);
    }

    /// A complete result maps each recommendation to its exit code directly.
    #[test]
    fn for_result_complete_maps_each_recommendation() {
        let no_action = ScanResult {
            recommendation: Recommendation::NoAction,
            ..sample_result()
        };
        let notify = ScanResult {
            recommendation: Recommendation::Notify,
            ..sample_result()
        };
        let quarantine = ScanResult {
            recommendation: Recommendation::NotifyAndSuggestQuarantine,
            ..sample_result()
        };
        assert_eq!(for_result(&no_action), CLEAN);
        assert_eq!(for_result(&notify), SUSPICIOUS);
        assert_eq!(for_result(&quarantine), HIGH_RISK);
    }

    #[test]
    fn with_schema_version_adds_field_alongside_existing_ones() {
        let value = with_schema_version(&sample_result()).unwrap();
        assert_eq!(value["schema_version"], SCAN_JSON_SCHEMA_VERSION);
        // Original fields still present — schema_version is additive.
        assert_eq!(value["score"], 0);
    }

    #[test]
    fn scan_result_json_parses_and_carries_schema_version() {
        let json = scan_result_json(&sample_result()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["schema_version"], SCAN_JSON_SCHEMA_VERSION);
        assert_eq!(value["score"], 0);
    }

    /// A budget-exhausted target is never a clean exit, even when every file it
    /// managed to scan was individually complete and clean — "couldn't finish"
    /// is not "clean" at the target level (§8, §11.8/§11.12).
    #[test]
    fn partial_coverage_makes_the_target_exit_indeterminate() {
        let mk = |budget| TargetScan {
            root: PathBuf::from("/tmp"),
            kind: TargetKind::Directory,
            primary: None,
            skipped: Vec::new(),
            unreadable: Vec::new(),
            not_walked: Default::default(),
            results: vec![sample_result()], // complete + NoAction
            budget,
            bytes_used: 0,
        };
        assert_eq!(
            for_target(&mk(BudgetOutcome::Within)),
            CLEAN,
            "a fully covered clean target exits clean"
        );
        assert_eq!(
            for_target(&mk(BudgetOutcome::Exhausted(BudgetLimit::Files.into()))),
            INDETERMINATE,
            "a target cut short by the budget is indeterminate, not clean"
        );
    }

    /// An unreadable subdirectory makes a target partial the same way a
    /// budget ceiling does, even when every scored file was clean
    /// (§11.8/§11.12).
    #[test]
    fn unreadable_subdirectory_makes_the_target_exit_indeterminate() {
        let scan = TargetScan {
            root: PathBuf::from("/tmp"),
            kind: TargetKind::Directory,
            primary: None,
            skipped: Vec::new(),
            unreadable: vec![PathBuf::from("/tmp/locked")],
            not_walked: Default::default(),
            results: vec![sample_result()], // complete + NoAction
            budget: BudgetOutcome::Within,
            bytes_used: 0,
        };
        assert!(!scan.coverage_complete());
        assert_eq!(for_target(&scan), INDETERMINATE);
    }

    /// #34: a high-risk file's exit code isn't masked by an unrelated
    /// partial file in the same target.
    #[test]
    fn issue_34_high_risk_outranks_a_partial_sibling() {
        let high_risk = ScanResult {
            recommendation: Recommendation::NotifyAndSuggestQuarantine,
            ..sample_result()
        };
        let partial_no_action = ScanResult {
            completeness: ScanCompleteness::Partial,
            ..sample_result()
        };
        let scan = TargetScan {
            root: PathBuf::from("/tmp"),
            kind: TargetKind::Directory,
            primary: None,
            skipped: Vec::new(),
            unreadable: Vec::new(),
            not_walked: Default::default(),
            results: vec![high_risk, partial_no_action],
            budget: BudgetOutcome::Within,
            bytes_used: 0,
        };
        assert!(scan.coverage_complete());
        assert_eq!(for_target(&scan), HIGH_RISK);
    }

    /// A `Notify` finding outranks an unrelated partial sibling the same way.
    #[test]
    fn suspicious_outranks_a_partial_sibling() {
        let notify = ScanResult {
            recommendation: Recommendation::Notify,
            ..sample_result()
        };
        let partial_no_action = ScanResult {
            completeness: ScanCompleteness::Partial,
            ..sample_result()
        };
        let scan = TargetScan {
            root: PathBuf::from("/tmp"),
            kind: TargetKind::Directory,
            primary: None,
            skipped: Vec::new(),
            unreadable: Vec::new(),
            not_walked: Default::default(),
            results: vec![notify, partial_no_action],
            budget: BudgetOutcome::Within,
            bytes_used: 0,
        };
        assert_eq!(for_target(&scan), SUSPICIOUS);
    }

    /// Two clean-or-nothing files, one partial, is indeterminate — there's no
    /// real finding to outrank the incompleteness.
    #[test]
    fn no_finding_and_a_partial_sibling_is_indeterminate() {
        let partial_no_action = ScanResult {
            completeness: ScanCompleteness::Partial,
            ..sample_result()
        };
        let scan = TargetScan {
            root: PathBuf::from("/tmp"),
            kind: TargetKind::Directory,
            primary: None,
            skipped: Vec::new(),
            unreadable: Vec::new(),
            not_walked: Default::default(),
            results: vec![sample_result(), partial_no_action],
            budget: BudgetOutcome::Within,
            bytes_used: 0,
        };
        assert_eq!(for_target(&scan), INDETERMINATE);
    }

    /// A budget-exhausted target with a complete high-risk file still exits
    /// high-risk — the finding outranks "couldn't finish."
    #[test]
    fn budget_exhausted_with_a_high_risk_file_is_high_risk() {
        let high_risk = ScanResult {
            recommendation: Recommendation::NotifyAndSuggestQuarantine,
            ..sample_result()
        };
        let scan = TargetScan {
            root: PathBuf::from("/tmp"),
            kind: TargetKind::Directory,
            primary: None,
            skipped: Vec::new(),
            unreadable: Vec::new(),
            not_walked: Default::default(),
            results: vec![high_risk],
            budget: BudgetOutcome::Exhausted(BudgetLimit::Files.into()),
            bytes_used: 0,
        };
        assert_eq!(for_target(&scan), HIGH_RISK);
    }

    /// An unreadable subdirectory alongside a complete `Notify` file still
    /// exits suspicious — the finding outranks "couldn't finish."
    #[test]
    fn unreadable_subdirectory_with_a_notify_file_is_suspicious() {
        let notify = ScanResult {
            recommendation: Recommendation::Notify,
            ..sample_result()
        };
        let scan = TargetScan {
            root: PathBuf::from("/tmp"),
            kind: TargetKind::Directory,
            primary: None,
            skipped: Vec::new(),
            unreadable: vec![PathBuf::from("/tmp/locked")],
            not_walked: Default::default(),
            results: vec![notify],
            budget: BudgetOutcome::Within,
            bytes_used: 0,
        };
        assert!(!scan.coverage_complete());
        assert_eq!(for_target(&scan), SUSPICIOUS);
    }

    /// A non-UTF-8 path serializes lossily instead of failing; a UTF-8 path
    /// is emitted unchanged.
    #[test]
    fn non_utf8_path_serializes_lossily() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let mut r = sample_result();
        r.path = PathBuf::from(OsStr::from_bytes(b"/tmp/\xff\xfe"));
        let value = with_schema_version(&r).expect("serializes");
        let text = serde_json::to_string(&value).unwrap();
        let back: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back["path"], "/tmp/\u{FFFD}\u{FFFD}");
        assert!(scan_result_json(&r).is_ok());
        assert_eq!(
            with_schema_version(&sample_result()).unwrap()["path"],
            "/tmp/sample"
        );
    }

    fn signal(id: &str, weight: i32, description: &str) -> MatchedSignal {
        MatchedSignal {
            id: id.to_string(),
            weight,
            description: description.to_string(),
            category: crate::model::SignalCategory::StaticSuspicion,
        }
    }

    fn what(id: &str, description: &str) -> String {
        short_reason(&signal(id, 10, description)).what
    }

    /// Real description shapes from the rules, shortened to their first clause.
    #[test]
    fn short_reason_real_shapes() {
        let cases = [
            (
                "suspicious-strings",
                "matched 3 indicator(s): download piped to a shell; references curl (URL transfer tool); pipes output into sh",
                "download piped to a shell",
            ),
            (
                "suspicious-strings",
                "matched 1 indicator(s): download piped to a shell, in a comment",
                "download piped to a shell, in a comment",
            ),
            (
                "installer-script-suspicious",
                "install script ./preinstall: matched 2 indicator(s): download piped to a shell; references curl (URL transfer tool)",
                "install script ./preinstall: download piped to a shell",
            ),
            (
                "installer-script-suspicious",
                "install script ./postinstall (later gzip member, not run by Installer): matched 2 indicator(s): a; b",
                "install script ./postinstall (later gzip member, not run by Installer): a",
            ),
            (
                "installer-script-suspicious",
                "distribution script: system.run launches an interpreter (bash); distribution script: matched 2 indicator(s): x; y",
                "distribution script: system.run launches an interpreter (bash)",
            ),
            (
                "zip-member-suspicious",
                "payload.zip!setup.sh: matched 5 indicator(s): download piped to a shell; references osascript",
                "payload.zip!setup.sh: download piped to a shell",
            ),
            (
                "macho-loader-anomaly",
                "loads from a writable/transient location: /tmp/evil-rpath; requests suspicious entitlement(s): x",
                "loads from a writable/transient location: /tmp/evil-rpath",
            ),
            (
                "adhoc-signed-binary",
                "binary carries a hand-applied ad-hoc signature (no identity)",
                "binary carries a hand-applied ad-hoc signature (no identity)",
            ),
            (
                "high-entropy-content",
                "base64-encoded high-entropy payload in a script/text file (entropy: 7.9 bits/byte over 2223 decoded bytes) — possible packed/encrypted stage",
                "base64-encoded high-entropy payload in a script/text file (entropy: 7.9 bits/byte over 2223 decoded bytes) — possible packed/encrypted stage",
            ),
        ];
        for (id, description, want) in cases {
            assert_eq!(what(id, description), want, "{description}");
            assert_eq!(short_reason(&signal(id, 10, description)).next, None);
        }
    }

    #[test]
    fn parentheses_keep_their_semicolons() {
        let d = "high-entropy payload in segment __PACK (window entropy: 8.00 bits/byte over 64 KiB; segment 81920 bytes)";
        assert_eq!(what("high-entropy-content", d), d);
        assert_eq!(
            reason_clauses("a (b; c); d"),
            vec!["a (b; c)".to_string(), "d".to_string()]
        );
    }

    #[test]
    fn matched_needs_count() {
        assert_eq!(what("x", "matched files: a; b"), "matched files: a");
        assert_eq!(
            what("x", "matched 3 indicator(s):"),
            "matched 3 indicator(s):"
        );
    }

    #[test]
    fn clauses_keep_every_indicator() {
        assert_eq!(
            reason_clauses("matched 2 indicator(s): a; b"),
            vec!["a".to_string(), "b".to_string()]
        );
        assert_eq!(reason_clauses(""), vec![String::new()]);
    }

    #[test]
    fn container_next_step() {
        let id = UNINSPECTED_CONTAINER_ID;
        let r = short_reason(&signal(
            id,
            0,
            "ZIP-format file not fully inspected (setup.sh: encrypted member not inspected) — extract it and scan the files",
        ));
        assert_eq!(
            r.what,
            "ZIP-format file not fully inspected (setup.sh: encrypted member not inspected)"
        );
        assert_eq!(r.next.as_deref(), Some("Extract it and scan the files."));
        let r = short_reason(&signal(
            id,
            0,
            "disk image (UDIF) not inspected — mount it read-only and scan the volume",
        ));
        assert_eq!(r.what, "disk image (UDIF) not inspected");
        assert_eq!(
            r.next.as_deref(),
            Some("Mount it read-only and scan the volume.")
        );
        let r = short_reason(&signal(
            id,
            0,
            "ZIP-format file (archive or document) over the read limit, not inspected — extract it and scan the files",
        ));
        assert_eq!(
            r.what,
            "ZIP-format file (archive or document) over the read limit, not inspected"
        );
    }

    #[test]
    fn gap_notes_plain() {
        let gaps = vec![
            CoverageGap::Unreadable,
            CoverageGap::Truncated,
            CoverageGap::RuleNotApplicable { rule: "a".into() },
            CoverageGap::RuleNotApplicable { rule: "b".into() },
            CoverageGap::RuleIncomplete { rule: "c".into() },
            CoverageGap::NotMounted {
                reason: "--no-mount".into(),
            },
            CoverageGap::ByteBudget,
        ];
        let r = ScanResult {
            coverage_gaps: gaps,
            ..sample_result()
        };
        assert_eq!(
            gap_notes(&r),
            vec![
                "couldn't be read".to_string(),
                "only the first 8 MiB was read".to_string(),
                "disk image not mounted: --no-mount".to_string(),
                "the target byte budget ran out before this file was fully scanned (raise --max-total-bytes)".to_string(),
                "check couldn't run: a, b".to_string(),
                "check didn't finish: c".to_string(),
            ]
        );
    }

    /// The zero-weight container signal is the one explanation of its gap.
    #[test]
    fn gap_prints_once() {
        let r = ScanResult {
            coverage_gaps: vec![CoverageGap::RuleIncomplete {
                rule: UNINSPECTED_CONTAINER_ID.into(),
            }],
            signals: vec![signal(UNINSPECTED_CONTAINER_ID, 0, "x")],
            ..sample_result()
        };
        assert!(gap_notes(&r).is_empty());
        let scoring = ScanResult {
            coverage_gaps: vec![CoverageGap::RuleIncomplete {
                rule: "installer-script-suspicious".into(),
            }],
            signals: vec![signal("installer-script-suspicious", 17, "x")],
            ..sample_result()
        };
        assert!(gap_notes(&scoring).is_empty());
    }
}
