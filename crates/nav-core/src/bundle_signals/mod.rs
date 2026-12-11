//! Bundle-level signals (§5.8): judgements about an `.app` as a whole, made
//! from what each member's own scan already learned. Pure over
//! [`MemberFacts`]; `target.rs` collects the facts and applies the findings.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use crate::model::{MatchedSignal, SignalCategory};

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

/// How a file is signed, as `codesign -dv` and the signer check classify it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigningKind {
    Unsigned,
    /// Hand-applied ad-hoc.
    AdHoc,
    /// Ad-hoc applied by the linker.
    LinkerSigned,
    /// A real identity that does not chain to an Apple anchor.
    SelfSigned,
    /// A real identity whose signature does not verify.
    Invalid,
    /// Any other real identity, Apple's included. Its Team ID is kept only
    /// when the anchor check passed; otherwise it is not comparable.
    Signed,
}

impl SigningKind {
    fn lacks_identity(self) -> bool {
        self != SigningKind::Signed
    }

    fn is_adhoc(self) -> bool {
        matches!(self, SigningKind::AdHoc | SigningKind::LinkerSigned)
    }
}

/// The parts of a file's `codesign -dv` report the bundle signals use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigningSummary {
    pub(crate) kind: SigningKind,
    pub(crate) team_id: Option<String>,
    /// CodeDirectory flags carry the hardened-runtime bit.
    pub(crate) hardened: bool,
}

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

enum Mismatch {
    Clean,
    Unchecked,
    Fires(MatchedSignal),
}

/// `bundle-signer-mismatch` for the main executable at `main`.
fn signer_mismatch(members: &[Member], main: usize) -> Mismatch {
    let main_facts = &members[main].facts;
    if !main_facts.is_macho {
        return Mismatch::Clean;
    }
    let siblings: Vec<&SigningSummary> = members
        .iter()
        .enumerate()
        .filter(|(i, m)| *i != main && m.facts.is_macho && !in_nested_app(&m.rel))
        .filter_map(|(_, m)| m.facts.signing.as_ref())
        .collect();
    let team = match majority_team(&siblings) {
        Majority::Team(team) => team,
        Majority::Unknown => return Mismatch::Unchecked,
        Majority::None => return Mismatch::Clean,
    };
    let Some(signing) = main_facts.signing.as_ref() else {
        return Mismatch::Unchecked;
    };
    match trusted_team(signing) {
        Some(t) if t == team => return Mismatch::Clean,
        // A real identity whose Team ID couldn't be read: not comparable.
        None if signing.kind == SigningKind::Signed => return Mismatch::Unchecked,
        _ => {}
    }
    let weak = signing.kind.lacks_identity();
    let mut weight = if weak {
        MISMATCH_WEAK_WEIGHT
    } else {
        MISMATCH_WEIGHT
    };
    let mut description = format!(
        "main executable is not signed by the Team ID that signed most of the app's other code ({})",
        if weak {
            "it carries no Apple-anchored identity"
        } else {
            "it has a different signer"
        }
    );
    let hardened = siblings.iter().filter(|s| s.hardened).count();
    if !signing.hardened && hardened * 2 > siblings.len() {
        weight += NO_RUNTIME_BONUS;
        description.push_str("; it also lacks the hardened runtime most of that code has");
    }
    Mismatch::Fires(MatchedSignal {
        id: MISMATCH_ID.to_string(),
        weight,
        description,
        category: SignalCategory::ProvenanceConcern,
    })
}

/// `summary`'s Team ID, only for an identity the anchor check verified:
/// `codesign -dv` prints the CodeDirectory's claim unverified.
fn trusted_team(summary: &SigningSummary) -> Option<&str> {
    (summary.kind == SigningKind::Signed)
        .then_some(summary.team_id.as_deref())
        .flatten()
}

/// What the siblings' trusted Team IDs add up to.
#[derive(Debug, PartialEq, Eq)]
enum Majority<'a> {
    Team(&'a str),
    None,
    /// No majority, but real identities with an unknown Team ID could make one.
    Unknown,
}

/// The Team ID shared by at least 2/3 of `siblings`, if there are enough of them.
fn majority_team<'a>(siblings: &[&'a SigningSummary]) -> Majority<'a> {
    if siblings.len() < MIN_SIBLINGS {
        return Majority::None;
    }
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for team in siblings.iter().filter_map(|s| trusted_team(s)) {
        *counts.entry(team).or_default() += 1;
    }
    let is_majority = |n: usize| n * 3 >= siblings.len() * 2;
    if let Some((team, _)) = counts.iter().find(|&(_, &n)| is_majority(n)) {
        return Majority::Team(team);
    }
    let unknown = siblings
        .iter()
        .filter(|s| s.kind == SigningKind::Signed && s.team_id.is_none())
        .count();
    let best = counts.values().max().copied().unwrap_or(0);
    if unknown > 0 && is_majority(best + unknown) {
        Majority::Unknown
    } else {
        Majority::None
    }
}

fn load_signal(target: &MemberFacts) -> MatchedSignal {
    let mut description =
        "loads a library from the app's Resources directory (outside any framework)".to_string();
    match target.signing.as_ref().map(|s| s.kind) {
        Some(SigningKind::Unsigned) => description.push_str("; the library is unsigned"),
        Some(kind) if kind.is_adhoc() => description.push_str("; the library is ad-hoc signed"),
        _ => {}
    }
    MatchedSignal {
        id: LOAD_FROM_RESOURCES_ID.to_string(),
        weight: LOAD_FROM_RESOURCES_WEIGHT,
        description,
        category: SignalCategory::StaticSuspicion,
    }
}

/// Index of the plain-Resources member that one of `member`'s loads reaches.
/// Each load resolves to the first bundle file dyld's search order finds.
/// `Err` when nothing fired and the `@rpath/` expansions passed
/// [`MAX_RPATH_LOOKUPS`], the member lost dylibs to the parser, or an
/// unresolved `@rpath/` load's owners lost rpaths; non-`@rpath` loads are
/// still checked past the lookup cap.
fn load_target(
    members: &[Member],
    i: usize,
    main: Option<usize>,
    by_rel: &HashMap<String, usize>,
) -> Result<Option<usize>, ()> {
    let member = &members[i];
    let main = main.map(|m| &members[m]);
    let main_rel = main.map(|m| m.rel.as_path());
    // dyld searches the loader's own rpaths, then those of the images that
    // loaded it; the main executable stands in for that chain.
    let mut rpath_owners = vec![member];
    rpath_owners.extend(main.filter(|m| !std::ptr::eq(*m, member)));
    let mut lookups = 0;
    let mut capped = false;
    let mut rpath_miss = false;
    for load in &member.facts.dylibs {
        let found = match load.strip_prefix("@rpath/") {
            None => resolve_load(load, &member.rel, main_rel)
                .and_then(|rel| by_rel.get(&fold(&rel)).copied()),
            Some(_) if capped => None,
            Some(rest) => {
                let mut found = None;
                'search: for owner in &rpath_owners {
                    for rpath in &owner.facts.rpaths {
                        lookups += 1;
                        if lookups > MAX_RPATH_LOOKUPS {
                            capped = true;
                            break 'search;
                        }
                        let expanded = format!("{rpath}/{rest}");
                        let hit = resolve_load(&expanded, &owner.rel, main_rel)
                            .and_then(|rel| by_rel.get(&fold(&rel)).copied());
                        if hit.is_some() {
                            found = hit;
                            break 'search;
                        }
                    }
                }
                rpath_miss |= found.is_none();
                found
            }
        };
        if let Some(t) = found.filter(|&t| in_plain_resources(&members[t].rel)) {
            return Ok(Some(t));
        }
    }
    // A dropped rpath matters only to an `@rpath/` load the kept ones missed.
    let rpaths_dropped = rpath_miss && rpath_owners.iter().any(|m| m.facts.rpaths_dropped);
    if capped || member.facts.dylibs_dropped || rpaths_dropped {
        Err(())
    } else {
        Ok(None)
    }
}

/// Resolve an `@loader_path/` or `@executable_path/` load path to a path
/// under the bundle root, lexically. `None` for any other form, or if it
/// leaves the bundle.
fn resolve_load(load: &str, member_rel: &Path, main_rel: Option<&Path>) -> Option<PathBuf> {
    let (base, rest) = match load.strip_prefix("@loader_path/") {
        Some(rest) => (member_rel.parent()?, rest),
        None => (main_rel?.parent()?, load.strip_prefix("@executable_path/")?),
    };
    let mut resolved = PathBuf::new();
    for component in base.join(rest).components() {
        match component {
            Component::Normal(part) => resolved.push(part),
            Component::ParentDir => {
                if !resolved.pop() {
                    return None;
                }
            }
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(resolved)
}

fn has_suffix_component(rel: &Path, suffix: &str) -> bool {
    rel.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.to_ascii_lowercase().ends_with(suffix))
    })
}

fn in_nested_app(rel: &Path) -> bool {
    has_suffix_component(rel, ".app")
}

/// Under `Contents/Resources/` and not inside a `*.framework/`.
fn in_plain_resources(rel: &Path) -> bool {
    fold(rel).starts_with("contents/resources/") && !has_suffix_component(rel, ".framework")
}

/// `rel` ASCII-lowercased, for comparing paths as a case-insensitive volume does.
fn fold(rel: &Path) -> String {
    rel.to_string_lossy().to_ascii_lowercase()
}

#[cfg(test)]
mod tests;
