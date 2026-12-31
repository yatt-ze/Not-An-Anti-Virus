use super::*;
use crate::formats::distribution::{
    distribution_pieces, join_pieces, pkg_ref_paths, utf16_to_utf8, RefQuery,
};

/// Weight for a Distribution that launches an interpreter via `system.run`.
/// Corroboration only: below Notify on its own (§5.1).
pub(super) const DISTRIBUTION_INTERPRETER_WEIGHT: i32 = 8;

/// Reads the `Distribution` entry and scans its JavaScript. With a `refs`
/// query and a full, clean read, returns the entries Installer can run
/// (possibly none), or `None` if any reference is ambiguous (see
/// [`pkg_ref_paths`]). Errors with
/// `NotApplicable` if it can't be read or parsed in full.
pub(super) fn scan_distribution_entry(
    ctx: &ScanContext,
    archive: &xar::XarArchive,
    entry: &xar::XarFile,
    budget: &mut xar::ReadBudget,
    findings: &mut ScriptFindings,
    refs: Option<&RefQuery>,
) -> Result<Option<Vec<usize>>, RuleOutcome> {
    let (raw, gap) = budget
        .read_entry_partial(ctx, archive, entry)
        .map_err(|_| RuleOutcome::NotApplicable)?;
    // The `.js` suffix makes `classify_text` treat even a short buffer as script.
    let label = MemberLabel::new(&ctx.path, format!("{}.js", entry.path));
    let decoded = utf16_to_utf8(&raw);
    let text = decoded.as_deref().unwrap_or(&raw);
    let mut pieces = Vec::new();
    match distribution_pieces(text, decoded.is_some(), &mut pieces) {
        Ok(()) => {
            scan_distribution_text(label, join_pieces(&pieces), findings);
            // A partial read is evidence, not a clean read: findings stay,
            // the entry is reported unreadable.
            if gap.is_some() {
                return Err(RuleOutcome::NotApplicable);
            }
            Ok(refs.and_then(|q| pkg_ref_paths(text, q)))
        }
        Err(_) => {
            // Bytes we hold but could not parse are still evidence: scan what
            // the walker got, the raw text, and the raw text entity-decoded
            // (each once), then report the entry unreadable.
            let mut all = pieces;
            let lossy = String::from_utf8_lossy(text).into_owned();
            let entity_decoded = xml::decode_entities(text);
            let mut extras = vec![lossy, entity_decoded];
            if text.contains(&0) {
                // ASCII-range UTF-16 behind an 8-bit declaration reads as text
                // once NULs are dropped, at either byte order and alignment.
                let stripped: Vec<u8> = text.iter().copied().filter(|c| *c != 0).collect();
                extras.push(String::from_utf8_lossy(&stripped).into_owned());
                extras.push(xml::decode_entities(&stripped));
            }
            for extra in extras {
                if !all.contains(&extra) {
                    all.push(extra);
                }
            }
            scan_distribution_text(label, join_pieces(&all), findings);
            Err(RuleOutcome::NotApplicable)
        }
    }
}

/// Records the interpreter launch and content-rule findings in `js`.
pub(super) fn scan_distribution_text(
    label: MemberLabel,
    js: Vec<u8>,
    findings: &mut ScriptFindings,
) {
    if js.is_empty() {
        return;
    }
    if let Some(name) = launched_interpreter(&String::from_utf8_lossy(&js)) {
        findings.add(
            DISTRIBUTION_INTERPRETER_WEIGHT,
            format!("distribution script: system.run launches an interpreter ({name})"),
        );
    }
    findings.scan(label, js, "distribution script", false);
}

/// Shells and script interpreters that `system.run` should not be launching
/// directly from a Distribution (matched on basename).
pub(super) const INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "ksh",
    "csh",
    "tcsh",
    "dash",
    "osascript",
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "curl",
    "env",
    "osacompile",
    "wget",
    "nc",
];

/// Basename of the first `system.run(` / `system.runOnce(` call in `js` whose
/// first argument is a string literal (`'`, `"` or `` ` `` quoted) naming an
/// interpreter: a listed name, optionally followed only by digits and dots
/// (`python3.11`). Whitespace around the dot, paren and literal is ignored;
/// non-literal first arguments never match.
pub(super) fn launched_interpreter(js: &str) -> Option<String> {
    for (at, _) in js.match_indices("system") {
        let rest = js.get(at + "system".len()..)?;
        let Some(rest) = rest.trim_start().strip_prefix('.') else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix("run") else {
            continue;
        };
        let rest = rest.strip_prefix("Once").unwrap_or(rest);
        let Some(rest) = rest.trim_start().strip_prefix('(') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(quote) = rest
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\'' | '`'))
        else {
            continue;
        };
        let body = rest.get(1..).unwrap_or("");
        let Some(end) = body.find(quote) else {
            continue;
        };
        let literal = body.get(..end).unwrap_or("").trim();
        let base = literal.rsplit('/').next().unwrap_or(literal);
        let is_interpreter = INTERPRETERS.iter().any(|name| {
            base.strip_prefix(name)
                .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
        });
        if is_interpreter {
            return Some(base.to_string());
        }
    }
    None
}
