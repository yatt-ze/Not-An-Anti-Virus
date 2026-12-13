//! The signer-mismatch finding: whether the main executable's signer agrees with its siblings'.

use std::collections::HashMap;

use super::bundle_load_from_resources::in_nested_app;
use super::{
    Member, MIN_SIBLINGS, MISMATCH_ID, MISMATCH_WEAK_WEIGHT, MISMATCH_WEIGHT, NO_RUNTIME_BONUS,
};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::signing_summary::{SigningKind, SigningSummary};

pub(super) enum Mismatch {
    Clean,
    Unchecked,
    Fires(MatchedSignal),
}

/// `bundle-signer-mismatch` for the main executable at `main`.
pub(super) fn signer_mismatch(members: &[Member], main: usize) -> Mismatch {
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
pub(super) fn trusted_team(summary: &SigningSummary) -> Option<&str> {
    (summary.kind == SigningKind::Signed)
        .then_some(summary.team_id.as_deref())
        .flatten()
}

/// What the siblings' trusted Team IDs add up to.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Majority<'a> {
    Team(&'a str),
    None,
    /// No majority, but real identities with an unknown Team ID could make one.
    Unknown,
}

/// The Team ID shared by at least 2/3 of `siblings`, if there are enough of them.
pub(super) fn majority_team<'a>(siblings: &[&'a SigningSummary]) -> Majority<'a> {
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
