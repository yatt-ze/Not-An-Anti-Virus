//! Bundle-level rules (§5.8): judgements about an `.app` as a whole, made from
//! what each member's own scan already learned. They are not per-file
//! [`Rule`](crate::engine::evaluate::Rule)s: pure over [`MemberFacts`], with
//! `engine::target` collecting the facts and applying the findings.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::engine::context::ScanContext;
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::signing_summary::SigningSummary;

mod bundle_load_from_resources;
mod bundle_signer_mismatch;

use bundle_load_from_resources::{load_signal, load_target};
use bundle_signer_mismatch::{signer_mismatch, Mismatch};

/// Weight when the main executable's signer differs from the bundle's.
const MISMATCH_WEIGHT: i32 = 4;
/// Weight when the main executable also carries no real identity.
const MISMATCH_WEAK_WEIGHT: i32 = 6;
/// Added when the main executable lacks hardened runtime and most siblings have it.
const NO_RUNTIME_BONUS: i32 = 2;
/// Weight for a load command that reaches into `Contents/Resources/`.
const LOAD_FROM_RESOURCES_WEIGHT: i32 = 6;
/// Most `@rpath/` expansions checked per member; past it the load check is a gap.
const MAX_RPATH_LOOKUPS: usize = 4096;
/// Most that bundle signals may add to one member, so a self-signed main
/// executable (+5 from `unanchored-signing-identity`) stays under Notify (§5.1).
const MAX_PER_MEMBER: i32 = 8;
/// Fewest other Mach-O members with a signing summary for a signer majority to mean anything.
const MIN_SIBLINGS: usize = 3;

pub(crate) const MISMATCH_ID: &str = "bundle-signer-mismatch";
pub(crate) const LOAD_FROM_RESOURCES_ID: &str = "bundle-load-from-resources";
const MISMATCH_CATEGORY: SignalCategory = SignalCategory::ProvenanceConcern;
const LOAD_FROM_RESOURCES_CATEGORY: SignalCategory = SignalCategory::StaticSuspicion;

/// Each bundle rule's id and the category its signal carries.
pub(crate) const RULES: [(&str, SignalCategory); 2] = [
    (MISMATCH_ID, MISMATCH_CATEGORY),
    (LOAD_FROM_RESOURCES_ID, LOAD_FROM_RESOURCES_CATEGORY),
];

/// What one scanned member contributes to the bundle signals.
#[derive(Debug, Clone, Default)]
pub(crate) struct MemberFacts {
    pub(crate) is_macho: bool,
    /// `None` when `codesign` did not run or did not apply.
    pub(crate) signing: Option<SigningSummary>,
    /// Load paths of every slice.
    pub(crate) dylibs: Vec<String>,
    /// `LC_RPATH` entries of every slice, in load-command order.
    pub(crate) rpaths: Vec<String>,
    /// Some slice's dylib list was cut short by the parser.
    pub(crate) dylibs_dropped: bool,
    /// Some slice's rpath list was cut short by the parser.
    pub(crate) rpaths_dropped: bool,
}

impl MemberFacts {
    /// Facts for `ctx`, read from state the rules already computed; nothing
    /// is spawned or parsed here. `signing` is its signing summary.
    pub(crate) fn from_context(ctx: &ScanContext, signing: Option<SigningSummary>) -> Self {
        let Some(macho) = ctx.macho_cache.get().filter(|m| m.is_macho) else {
            return MemberFacts::default();
        };
        let mut dylibs: Vec<String> = Vec::new();
        for load in macho.images.iter().flat_map(|i| &i.dylibs) {
            if !dylibs.contains(load) {
                dylibs.push(load.clone());
            }
        }
        let mut rpaths: Vec<String> = Vec::new();
        for rpath in macho.images.iter().flat_map(|i| &i.rpaths) {
            if !rpaths.contains(rpath) {
                rpaths.push(rpath.clone());
            }
        }
        MemberFacts {
            is_macho: true,
            signing,
            dylibs,
            rpaths,
            dylibs_dropped: macho.images.iter().any(|i| !i.dylibs_complete),
            rpaths_dropped: macho.images.iter().any(|i| !i.rpaths_complete),
        }
    }
}

/// A scanned member: its path under the bundle root and its facts.
pub(crate) struct Member {
    pub(crate) rel: PathBuf,
    pub(crate) facts: MemberFacts,
}

pub(crate) enum Finding {
    Signal(MatchedSignal),
    /// The check could not run; reported as a coverage gap, never as clean.
    NotApplicable(&'static str),
}

/// Findings per member index. `main` is the index of the main executable.
pub(crate) fn findings(members: &[Member], main: Option<usize>) -> Vec<(usize, Finding)> {
    let mut out = Vec::new();
    if let Some(m) = main {
        match signer_mismatch(members, m) {
            Mismatch::Clean => {}
            Mismatch::Unchecked => out.push((m, Finding::NotApplicable(MISMATCH_ID))),
            Mismatch::Fires(signal) => out.push((m, Finding::Signal(signal))),
        }
    }
    // Folded: dyld resolves against a case-insensitive volume by default.
    let by_rel: HashMap<String, usize> = members
        .iter()
        .enumerate()
        .map(|(i, m)| (fold(&m.rel), i))
        .collect();
    for (i, member) in members.iter().enumerate() {
        if in_nested_app(&member.rel) {
            continue;
        }
        match load_target(members, i, main, &by_rel) {
            Ok(Some(t)) => out.push((i, Finding::Signal(load_signal(&members[t].facts)))),
            Ok(None) => {}
            Err(()) => out.push((i, Finding::NotApplicable(LOAD_FROM_RESOURCES_ID))),
        }
    }
    cap_per_member(&mut out);
    out
}

/// Trim later signals so each member's bundle signals sum to at most
/// [`MAX_PER_MEMBER`]; one trimmed to nothing is dropped.
fn cap_per_member(out: &mut Vec<(usize, Finding)>) {
    let mut added: HashMap<usize, i32> = HashMap::new();
    out.retain_mut(|(i, finding)| {
        let Finding::Signal(signal) = finding else {
            return true;
        };
        let sum = added.entry(*i).or_default();
        signal.weight = signal.weight.min(MAX_PER_MEMBER - *sum);
        *sum += signal.weight.max(0);
        signal.weight > 0
    });
}

/// Whether any component of `rel` ends in `suffix` (ASCII case-insensitive).
fn has_suffix_component(rel: &Path, suffix: &str) -> bool {
    rel.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.to_ascii_lowercase().ends_with(suffix))
    })
}

/// Under a nested `*.app` inside the bundle.
fn in_nested_app(rel: &Path) -> bool {
    has_suffix_component(rel, ".app")
}

/// `rel` ASCII-lowercased, for comparing paths as a case-insensitive volume does.
fn fold(rel: &Path) -> String {
    rel.to_string_lossy().to_ascii_lowercase()
}

#[cfg(test)]
mod tests;
