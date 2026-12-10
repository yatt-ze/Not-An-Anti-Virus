//! The rule trait and the built-in ruleset.
//!
//! Every rule reports one of three outcomes, never a bare bool — "didn't fire"
//! and "couldn't be evaluated" must not collapse together (§10, §11.8).

use crate::context::ScanContext;
use crate::model::{MatchedSignal, SignalCategory};

mod codesign;
mod container;
mod credential_phish;
mod credential_stores;
mod entropy;
mod image_root;
mod macho_structure;
mod package;
mod persistence;
mod quarantine_strip;
mod quarantine_xattr;
mod shared_stream;
mod strings;
mod terminal_kill;
mod text_scan;
mod zip_member;

pub(crate) use codesign::signing_summary;
pub use codesign::{
    AdHocSignedRule, InvalidSignatureRule, NotarizedRule, RevokedSignatureRule,
    UnanchoredIdentityRule, UnnotarizedSignedRule, UnsignedBinaryRule,
};
pub use container::{
    disk_image_format_of_file, is_mountable_image_signal, UninspectedContainerRule,
    UNINSPECTED_CONTAINER_ID,
};
pub use credential_phish::CredentialPhishRule;
pub use credential_stores::CredentialStoresRule;
pub use entropy::HighEntropyRule;
pub use image_root::DiskImageRootRule;
pub use macho_structure::MachOStructureRule;
pub use package::{InstallerScriptRule, UnsignedPackageRule};
pub use persistence::LaunchdPersistenceRule;
pub use quarantine_strip::QuarantineStripRule;
pub use quarantine_xattr::QuarantineXattrRule;
pub(crate) use shared_stream::SharedStream;
pub use strings::SuspiciousStringsRule;
pub use terminal_kill::TerminalKillRule;
pub(crate) use text_scan::Hits as StringHits;
pub(crate) use zip_member::ZipInspection;
pub use zip_member::{ZipMemberRule, ZipMemberUnsignedRule};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOutcome {
    /// The rule fired: `true` if it contributed a signal, `false` if it ran
    /// cleanly and found nothing.
    Evaluated(bool),
    /// The rule couldn't be evaluated here (macOS-only check on Linux,
    /// unreadable file, …). Must degrade `ScanCompleteness`, not silently pass.
    NotApplicable,
}

/// Per-user/system temp and shared-writable locations a legitimate program
/// almost never runs or loads from. Shared so the persistence and
/// Mach-O-loader rules can't drift apart on what counts as transient (#39).
/// Private is enough: `persistence`/`macho_structure` are child modules of
/// `rules`, so they can already see a private item of their parent.
const TRANSIENT_PREFIXES: &[&str] = &[
    "/tmp/",
    "/private/tmp/",
    "/var/tmp/",
    "/private/var/tmp/",
    "/var/folders/",
    "/private/var/folders/",
    "/Users/Shared/",
    "/Library/Caches/",
];

/// Lexical form of an absolute path for location checks: repeated `/`
/// collapsed, `.` dropped, `..` resolved (clamped at the root), leading
/// `/Volumes/<name>` and `/System/Volumes/Data` prefixes removed (repeatedly,
/// in any order), and case-folded as APFS does by default. The flag is true
/// if a `/Volumes/<name>` was removed: that volume may not be the boot one.
/// Callers keep the original string for messages.
fn normalize_path(path: &str) -> (String, bool) {
    let mut parts: Vec<String> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(c.chars().map(fold_case).collect()),
        }
    }
    // `/Volumes/Macintosh HD` links to `/`, so the prefixes can repeat.
    let mut on_volume = false;
    loop {
        if parts.len() > 2 && parts[0] == "volumes" {
            parts.drain(..2);
            on_volume = true;
        } else if parts.len() > 3 && parts[..3] == ["system", "volumes", "data"] {
            parts.drain(..3);
        } else {
            break;
        }
    }
    (format!("/{}", parts.join("/")), on_volume)
}

/// ASCII lowercase, plus the two non-ASCII letters whose case folding is
/// ASCII: `ſ` (U+017F) and the Kelvin sign (U+212A). APFS folds both.
fn fold_case(c: char) -> char {
    match c {
        '\u{17f}' => 's',
        '\u{212a}' => 'k',
        _ => c.to_ascii_lowercase(),
    }
}

/// True if `normalized` (from [`normalize_path`]) lies under a
/// [`TRANSIENT_PREFIXES`] entry, compared ASCII-case-insensitively.
fn in_transient(normalized: &str) -> bool {
    TRANSIENT_PREFIXES.iter().any(|p| {
        normalized
            .as_bytes()
            .get(..p.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p.as_bytes()))
    })
}

pub trait Rule: Send + Sync {
    /// Stable id, used in output and by the false-positive harness.
    fn id(&self) -> &'static str;

    fn category(&self) -> SignalCategory;

    /// Evaluate against the given context. Implementations return
    /// `Ok(Some(signal))` when the rule matched, `Ok(None)` when it ran but
    /// found nothing, and `Err(RuleOutcome::NotApplicable)` when the rule
    /// itself couldn't run here. A rule that matched but could not cover
    /// everything returns `Ok(Some(signal))` and calls
    /// `ctx.mark_incomplete(self.id())`; with nothing matched it returns
    /// `Err(NotApplicable)` as before.
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome>;

    /// True only when this rule's result for `ctx` doesn't depend on bytes
    /// past `ctx.content` — it doesn't read content, or it read what it
    /// needed itself (`read_at`/`for_each_window`). A failed read must
    /// return `NotApplicable` or be recorded with
    /// `ScanContext::mark_incomplete` so this returns `false`; it is
    /// called after `evaluate`. Only consulted when `ctx` is truncated; the
    /// default keeps "truncated ⇒ Partial" (§5.5).
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        false
    }
}

/// The default built-in ruleset. Small for Phase 0a (§12) — the goal is
/// proving the scanner produces useful, low-noise verdicts, not coverage.
pub fn default_ruleset() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(HighEntropyRule),
        Box::new(SuspiciousStringsRule),
        Box::new(CredentialPhishRule),
        Box::new(CredentialStoresRule),
        Box::new(QuarantineStripRule),
        Box::new(TerminalKillRule),
        Box::new(UnsignedBinaryRule),
        Box::new(AdHocSignedRule),
        Box::new(UnanchoredIdentityRule),
        Box::new(InvalidSignatureRule),
        Box::new(RevokedSignatureRule),
        Box::new(UnnotarizedSignedRule),
        Box::new(NotarizedRule),
        Box::new(QuarantineXattrRule),
        Box::new(LaunchdPersistenceRule),
        Box::new(InstallerScriptRule),
        Box::new(UnsignedPackageRule),
        Box::new(MachOStructureRule),
        Box::new(UninspectedContainerRule),
        Box::new(ZipMemberRule),
        Box::new(ZipMemberUnsignedRule),
        Box::new(DiskImageRootRule),
    ]
}

/// Rules that make sense against container-extracted content (§6.1): the
/// content-only ones. Excludes anything needing a file on disk, and the
/// package rules — so a `.pkg` in a `.pkg`'s scripts can't loop the scanner.
pub fn embedded_content_ruleset() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(HighEntropyRule),
        Box::new(SuspiciousStringsRule),
        Box::new(CredentialPhishRule),
        Box::new(CredentialStoresRule),
        Box::new(QuarantineStripRule),
        Box::new(TerminalKillRule),
        Box::new(LaunchdPersistenceRule),
    ]
}

/// Most file-controlled items [`shown_list`] lists before `(+N more)`.
const MAX_SHOWN_ITEMS: usize = 10;
/// Longest file-controlled text [`shown_text`] keeps, in chars.
const MAX_SHOWN_CHARS: usize = 200;

/// File-controlled `s` made safe inside a description: `%`, `;`, `,`, `(`
/// and `)` percent-encoded (they delimit clauses and lists, §5.2), cut to
/// `MAX_SHOWN_CHARS` with a trailing `…`.
pub(crate) fn shown_text(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i == MAX_SHOWN_CHARS {
            out.push('…');
            break;
        }
        if !push_delimiter(&mut out, c) {
            out.push(c);
        }
    }
    out
}

/// Pushes `c` percent-encoded and returns true if it is a description
/// delimiter (`%;,()`, §5.2); otherwise pushes nothing and returns false.
pub(crate) fn push_delimiter(out: &mut String, c: char) -> bool {
    let delimiter = matches!(c, '%' | ';' | ',' | '(' | ')');
    if delimiter {
        out.push_str(&format!("%{:02X}", c as u32));
    }
    delimiter
}

/// The first `MAX_SHOWN_ITEMS` of `items` joined by `, `, then `(+N more)`.
pub(crate) fn shown_list(items: &[String]) -> String {
    let mut out = items[..items.len().min(MAX_SHOWN_ITEMS)].join(", ");
    if let Some(more) = items.len().checked_sub(MAX_SHOWN_ITEMS).filter(|&n| n > 0) {
        out.push_str(&format!(" (+{more} more)"));
    }
    out
}
