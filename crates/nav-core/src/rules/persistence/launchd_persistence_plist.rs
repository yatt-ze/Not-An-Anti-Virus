//! LaunchAgent / LaunchDaemon persistence-anomaly detection (§5.2).
//!
//! **Purely static**: reads a launchd job plist's content and path, and makes
//! no claim about which process installed it (that is §5.3 behavioral work).
//! A well-formed ordinary LaunchAgent scores **nothing** — every point comes
//! from a specific anomaly. The signal is `StaticSuspicion`, not
//! `BehavioralConcern`: this rule reads bytes, it does not observe a
//! persistence *event*, so labelling it behavioral would let one static
//! artifact (a plist that also trips `suspicious-strings`) masquerade as two
//! independent evidence families under §5.1 (NAV-002). `BehavioralConcern` is
//! reserved for `navd`'s runtime event pipeline (§5.3, Phase 2).

use std::collections::hash_map::{Entry, HashMap};
use std::path::Path;

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::formats::plist::{self, PlistValue};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::launchd_path::{in_launchd_dir, looks_like_plist_target};
use crate::rules::helpers::shown::shown_text;

/// Id of the signal [`LaunchdPersistenceRule`] emits.
pub const LAUNCHD_PERSISTENCE_ID: &str = "launchd-persistence-plist";
/// Weight ceiling for this rule's single signal — comfortably in `Notify`
/// range, never near the high-severity threshold.
pub(super) const LAUNCHD_PLIST_MAX_WEIGHT: i32 = 30;
/// A `StartInterval` shorter than this (seconds) reads as beaconing rather
/// than a normal periodic maintenance job.
const SHORT_INTERVAL_SECS: i64 = 300;
/// A key repeated with differing values: corroboration-only, since alone it
/// stays below Notify (§5.2, #192).
pub(super) const DIFFERING_REPEAT_WEIGHT: i32 = 8;
/// Longest repeated key name quoted in the description.
const MAX_KEY_CHARS: usize = 64;

pub struct LaunchdPersistenceRule;

impl Default for LaunchdPersistenceRule {
    fn default() -> Self {
        LaunchdPersistenceRule
    }
}

impl Rule for LaunchdPersistenceRule {
    fn id(&self) -> &'static str {
        LAUNCHD_PERSISTENCE_ID
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let content = ctx.content.as_ref().ok_or(RuleOutcome::NotApplicable)?;
        let name = name_path(ctx);

        // `launchctl` refuses anything but XML or binary, so outside a
        // LaunchAgents/LaunchDaemons directory (whose login-time scan was not
        // measured) this is checked, not unchecked, even truncated (§5.2).
        // A cut-off prefix of only whitespace could still be XML past the cap.
        if !in_launchd_dir(name)
            && !plist::could_be_launchd_plist(content)
            && !(ctx.truncated && plist::is_blank(content))
        {
            return Ok(None);
        }

        // A prefix of a plist can't be judged — the deciding keys may be past
        // the cap, and XML still parses from a prefix. "Couldn't check", not
        // "clean" (§10, §11.8). Scoped to plist-looking targets.
        if ctx.truncated && (!ctx.is_file_backed() || looks_like_plist_target(name)) {
            return Err(RuleOutcome::NotApplicable);
        }

        let parsed = match plist::parse_launchd(content) {
            Some(v) => v,
            None => {
                // A file or member that should be a plist but won't parse is
                // "couldn't check" (§10, §11.8), by the same name test for a
                // member (#400).
                return if looks_like_plist_target(name) {
                    Err(RuleOutcome::NotApplicable)
                } else {
                    Ok(None)
                };
            }
        };

        let Some(job) = LaunchdJob::from_plist(&parsed) else {
            return Ok(None); // parsed fine — just not a launchd job
        };

        let mut findings: Vec<(i32, String)> = Vec::new();

        if job.run_at_load && job.keep_alive {
            findings.push((
                8,
                "RunAtLoad + KeepAlive — starts at login and is relaunched if killed".to_string(),
            ));
        }
        if let Some(exe) = job.program_in_unusual_location() {
            findings.push((
                12,
                format!(
                    "executes a program from an unusual location: {}",
                    shown_text(exe)
                ),
            ));
        }
        if job.runs_inline_script() {
            findings.push((
                12,
                "runs an inline interpreter script (sh -c / osascript -e) that fetches or decodes"
                    .to_string(),
            ));
        }
        if let Some(secs) = job.short_start_interval() {
            findings.push((
                6,
                format!("StartInterval {secs}s (< 5 min) — possible beaconing"),
            ));
        }
        if let Some(key) = differing_repeat(&parsed, launchd_key) {
            let key = shown_text(&key.chars().take(MAX_KEY_CHARS).collect::<String>());
            findings.push((
                DIFFERING_REPEAT_WEIGHT,
                format!("key '{key}' repeated with differing values (tools may disagree on which applies)"),
            ));
        }
        // Location heuristics need a real path — container-extracted content's
        // "path" is a label this crate invented. A SIP-protected file was not
        // staged by a dropper (§5.2, #485).
        if ctx.is_file_backed() && !crate::rules::helpers::sip::sip_protected(ctx) {
            if let Some(place) = staged_location(&ctx.path) {
                findings.push((10, format!("launchd job plist staged {place}")));
            }
        }

        if findings.is_empty() {
            return Ok(None);
        }

        let weight = findings
            .iter()
            .map(|(w, _)| w)
            .sum::<i32>()
            .min(LAUNCHD_PLIST_MAX_WEIGHT);
        // Strongest first: a one-line reason shows only the first finding.
        findings.sort_by_key(|(w, _)| std::cmp::Reverse(*w));
        let description = format!(
            "launchd job '{}': {}",
            job.label.map_or("(no Label)".to_string(), shown_text),
            findings
                .iter()
                .map(|(_, d)| d.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        );

        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight,
            description,
            category: self.category(),
        }))
    }

    /// A truncated prefix that can't even look like a plist has nothing this
    /// rule could have missed in the unread bytes.
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        ctx.content
            .as_deref()
            .is_some_and(|c| !plist::could_be_plist(c))
    }
}

/// The launchd job keys this rule looks at, extracted from a parsed plist.
struct LaunchdJob<'a> {
    label: Option<&'a str>,
    run_at_load: bool,
    keep_alive: bool,
    start_interval: Option<i64>,
    /// `Program` (if present) followed by `ProgramArguments`, in invocation
    /// order — the first entry is the executable.
    argv: Vec<&'a str>,
}

impl<'a> LaunchdJob<'a> {
    /// `Some` only if `v` is a dict with a `Label` **and** a `Program` or
    /// `ProgramArguments` — i.e. an actual launchd job, not some other plist.
    fn from_plist(v: &'a PlistValue) -> Option<Self> {
        v.as_dict()?; // must be a dict

        let text = |key| job_get(v, key).and_then(PlistValue::as_str).map(before_nul);
        let program = text("Program");
        let args: Vec<&str> = job_get(v, "ProgramArguments")
            .and_then(PlistValue::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(PlistValue::as_str)
                    .map(before_nul)
                    .collect()
            })
            .unwrap_or_default();

        let label = text("Label");
        if label.is_none() || (program.is_none() && args.is_empty()) {
            return None;
        }

        let mut argv = Vec::new();
        argv.extend(program);
        argv.extend(args);

        Some(LaunchdJob {
            label,
            run_at_load: truthy(job_get(v, "RunAtLoad")),
            keep_alive: truthy(job_get(v, "KeepAlive")),
            start_interval: job_get(v, "StartInterval").and_then(PlistValue::as_i64),
            argv,
        })
    }

    fn executable(&self) -> Option<&str> {
        self.argv.first().copied()
    }

    /// The executable path if it sits somewhere a legitimate launchd job's
    /// program almost never does — a temp/cache tree or a hidden directory.
    /// Judged in [`crate::rules::helpers::transient_path::normalize_path`] form, as the kernel resolves it
    /// (#431); a relative path is read from `/`. Every location before a `..`
    /// is judged too, since the kernel follows a symlink there before the `..`
    /// and lexical resolution can't see it. Returns the original spelling.
    fn program_in_unusual_location(&self) -> Option<&str> {
        let exe = self.executable()?;
        let parts: Vec<&str> = exe.split('/').collect();
        let before_dotdot = parts
            .iter()
            .enumerate()
            .filter(|&(i, c)| *c == ".." && parts[..i].iter().any(|p| !p.is_empty() && *p != "."))
            .map(|(i, _)| parts[..i].join("/"));
        std::iter::once(exe.to_string())
            .chain(before_dotdot)
            .any(|p| unusual_normalized(&p))
            .then_some(exe)
    }

    /// True if the job invokes a shell / `osascript` with an inline script
    /// (`-c` / `-e`) that pulls or decodes a payload — the launchd-as-loader
    /// pattern, distinct from a job that runs a real on-disk program.
    fn runs_inline_script(&self) -> bool {
        let exe = self.executable().unwrap_or_default();
        let is_shell_c =
            (exe.ends_with("sh") || exe.ends_with("/env")) && self.argv.contains(&"-c");
        let is_osascript_e =
            self.argv.iter().any(|a| a.contains("osascript")) && self.argv.contains(&"-e");
        if !is_shell_c && !is_osascript_e {
            return false;
        }
        let joined = self.argv.join(" ");
        ["base64", "curl", "| sh", "| bash", "eval ", "python"]
            .iter()
            .any(|m| joined.contains(m))
    }

    fn short_start_interval(&self) -> Option<i64> {
        self.start_interval
            .filter(|&n| n > 0 && n < SHORT_INTERVAL_SECS)
    }
}

/// Job keys launchd also takes in any ASCII case when the exact spelling is
/// absent; `Label`, `Program` and `ProgramArguments` are exact (§5.2, #375).
const CASELESS_KEYS: [&str; 3] = ["RunAtLoad", "KeepAlive", "StartInterval"];

/// `s` up to its first NUL: launchd reads keys and strings as C strings.
fn before_nul(s: &str) -> &str {
    s.split('\0').next().unwrap_or(s)
}

/// A key as launchd names it: cut at a NUL, case folded for [`CASELESS_KEYS`].
pub(super) fn launchd_key(k: &str) -> &str {
    let k = before_nul(k);
    CASELESS_KEYS
        .into_iter()
        .find(|c| c.eq_ignore_ascii_case(k))
        .unwrap_or(k)
}

/// The value launchd uses for job key `name` in dict `v`: the last key equal
/// to it up to a NUL, else the last equal as [`launchd_key`] names it.
fn job_get<'a>(v: &'a PlistValue, name: &str) -> Option<&'a PlistValue> {
    let entries = v.as_dict()?;
    let last = |key: fn(&str) -> &str| entries.iter().rev().find(|(k, _)| key(k) == name);
    last(before_nul)
        .or_else(|| last(launchd_key))
        .map(|(_, v)| v)
}

/// The first key, in any dict of `v`, that a dict repeats with differing
/// values, named by `key` in `v` and by [`before_nul`] below it (pass
/// [`launchd_key`] for a job dict). Identical repeats carry no differential.
pub(super) fn differing_repeat(v: &PlistValue, key: fn(&str) -> &str) -> Option<&str> {
    match v {
        PlistValue::Dict(entries) => {
            let mut seen: HashMap<&str, &PlistValue> = HashMap::with_capacity(entries.len());
            for (k, val) in entries {
                match seen.entry(key(k)) {
                    Entry::Occupied(first) if !same_value(first.get(), val) => {
                        return Some(key(k));
                    }
                    Entry::Occupied(_) => {}
                    Entry::Vacant(slot) => {
                        slot.insert(val);
                    }
                }
            }
            entries
                .iter()
                .find_map(|(_, val)| differing_repeat(val, before_nul))
        }
        PlistValue::Array(items) => items.iter().find_map(|i| differing_repeat(i, before_nul)),
        _ => None,
    }
}

/// Structural equality with floats compared by bits, so a repeated NaN counts
/// as identical.
fn same_value(a: &PlistValue, b: &PlistValue) -> bool {
    use PlistValue::*;
    match (a, b) {
        (Real(x), Real(y)) | (Date(x), Date(y)) => x.to_bits() == y.to_bits(),
        (Array(x), Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(a, b)| same_value(a, b))
        }
        (Dict(x), Dict(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y)
                    .all(|((ka, va), (kb, vb))| ka == kb && same_value(va, vb))
        }
        _ => a == b,
    }
}

/// Per-user dot-directories developer tooling installs into (`pipx`,
/// `cargo install`, `nvm`, …). Only honoured directly under a home directory
/// (see [`hidden_component`]), so `/Applications/X.app/.cargo/evil` still scores.
const TOOL_ROOTS: &[&str] = &[
    ".bun",
    ".cargo",
    ".deno",
    ".docker",
    ".dotnet",
    ".local",
    ".npm-global",
    ".nvm",
    ".orbstack",
    ".pyenv",
    ".rbenv",
    ".rustup",
    ".sdkman",
    ".volta",
    ".yarn",
];

/// The first hidden (`.`-prefixed) component of `path`, and whether it sits
/// directly under a home directory (`/Users/<name>/<here>`) — the position
/// that separates a tool root from a payload hidden deeper in a tree.
pub(super) fn hidden_component(path: &str) -> Option<(&str, bool)> {
    let parts: Vec<&str> = path.split('/').collect();
    parts.iter().enumerate().find_map(|(i, c)| {
        let hidden = c.len() > 1 && c.starts_with('.') && *c != "..";
        hidden.then(|| {
            let under_home = i == 3
                && parts.first() == Some(&"")
                && parts
                    .get(1)
                    .is_some_and(|u| u.eq_ignore_ascii_case("Users"));
            (*c, under_home)
        })
    })
}

/// True if `path`, normalized, is under a transient prefix or has a hidden
/// component that isn't a home-directory tool root.
fn unusual_normalized(path: &str) -> bool {
    let (n, _) = crate::rules::helpers::transient_path::normalize_path(path);
    // A trailing `/` lets a directory prefix such as `/tmp/link` match `/tmp/`.
    crate::rules::helpers::transient_path::in_transient(&format!("{n}/"))
        || hidden_component(&n)
            .is_some_and(|(name, under_home)| !(under_home && TOOL_ROOTS.contains(&name)))
}

/// `RunAtLoad`/`KeepAlive` are usually bools, but `KeepAlive` may also be a
/// condition dict — its mere presence means "keep this alive".
fn truthy(v: Option<&PlistValue>) -> bool {
    matches!(v, Some(PlistValue::Bool(true)) | Some(PlistValue::Dict(_)))
}

/// The path the name tests read: a member's own name, so where its
/// container sits doesn't count (#400, #420).
fn name_path(ctx: &ScanContext) -> &Path {
    ctx.member_name.as_deref().unwrap_or(&ctx.path)
}

/// If the job plist itself is sitting somewhere transient rather than in an
/// installed `LaunchAgents`/`LaunchDaemons` location — bundled in an app, or on
/// a mounted volume — that is "staged persistence not yet installed".
fn staged_location(path: &Path) -> Option<&'static str> {
    let s = path.to_string_lossy();
    // `Contents/Library/Launch{Agents,Daemons}/` is the *installed* location
    // for an app's SMAppService/SMJobBless helper, not staging — scoring it
    // would flag every app that ships a privileged helper (§1).
    const BUNDLED_HELPER_DIRS: &[&str] = &[
        "/Contents/Library/LaunchDaemons/",
        "/Contents/Library/LaunchAgents/",
    ];
    if BUNDLED_HELPER_DIRS.iter().any(|d| s.contains(d)) {
        return None;
    }

    if s.contains("/Contents/") {
        Some("inside an .app bundle")
    } else if s.contains("/Volumes/") {
        Some("on a mounted volume")
    } else {
        None
    }
}
