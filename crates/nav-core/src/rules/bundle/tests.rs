use super::*;
use crate::model::SignalCategory;
use crate::rules::helpers::signing_summary::SigningKind;

const TEAM: &str = "AAAAAAAAAA";
const OTHER: &str = "BBBBBBBBBB";
const MAIN: &str = "Contents/MacOS/App";

fn summary(kind: SigningKind, team: Option<&str>, hardened: bool) -> SigningSummary {
    SigningSummary {
        kind,
        team_id: team.map(str::to_string),
        hardened,
    }
}

fn dev(team: &str, hardened: bool) -> SigningSummary {
    summary(SigningKind::Signed, Some(team), hardened)
}

fn adhoc(hardened: bool) -> SigningSummary {
    summary(SigningKind::AdHoc, None, hardened)
}

fn member(rel: &str, signing: Option<SigningSummary>, dylibs: &[&str]) -> Member {
    Member {
        rel: rel.into(),
        facts: MemberFacts {
            is_macho: true,
            signing,
            dylibs: dylibs.iter().map(|s| s.to_string()).collect(),
            rpaths: Vec::new(),
            dylibs_dropped: false,
            rpaths_dropped: false,
        },
    }
}

/// A main executable plus `n` frameworks signed by `team`.
fn bundle(main: Option<SigningSummary>, n: usize, hardened: bool) -> Vec<Member> {
    let mut v = vec![member(MAIN, main, &[])];
    for i in 0..n {
        v.push(member(
            &format!("Contents/Frameworks/F{i}.framework/Versions/A/F{i}"),
            Some(dev(TEAM, hardened)),
            &[],
        ));
    }
    v
}

fn mismatch_weight(members: &[Member]) -> Option<i32> {
    findings(members, Some(0))
        .into_iter()
        .find_map(|(i, f)| match f {
            Finding::Signal(s) if i == 0 && s.id == MISMATCH_ID => Some(s.weight),
            _ => None,
        })
}

#[test]
fn matching_main_is_clean() {
    assert_eq!(
        mismatch_weight(&bundle(Some(dev(TEAM, true)), 4, true)),
        None
    );
}

#[test]
fn other_team_scores_base() {
    let b = bundle(Some(dev(OTHER, true)), 4, true);
    assert_eq!(mismatch_weight(&b), Some(MISMATCH_WEIGHT));
}

#[test]
fn identityless_main_scores_more() {
    for kind in [
        SigningKind::Unsigned,
        SigningKind::AdHoc,
        SigningKind::LinkerSigned,
        SigningKind::SelfSigned,
        SigningKind::Invalid,
    ] {
        let b = bundle(Some(summary(kind, None, true)), 4, true);
        assert_eq!(mismatch_weight(&b), Some(MISMATCH_WEAK_WEIGHT), "{kind:?}");
    }
}

#[test]
fn missing_runtime_adds_two_and_caps_at_eight() {
    assert_eq!(
        mismatch_weight(&bundle(Some(adhoc(false)), 4, true)),
        Some(8)
    );
    let b = bundle(Some(dev(OTHER, false)), 4, true);
    assert_eq!(mismatch_weight(&b), Some(6));
}

#[test]
fn runtime_bonus_needs_a_hardened_majority() {
    let b = bundle(Some(adhoc(false)), 4, false);
    assert_eq!(mismatch_weight(&b), Some(MISMATCH_WEAK_WEIGHT));
}

#[test]
fn too_few_siblings_is_clean() {
    assert_eq!(mismatch_weight(&bundle(Some(adhoc(false)), 2, true)), None);
}

#[test]
fn no_team_majority_is_clean() {
    let mut b = bundle(Some(adhoc(false)), 0, true);
    for (i, team) in [TEAM, OTHER, "CCCCCCCCCC"].iter().enumerate() {
        b.push(member(
            &format!("Contents/Frameworks/L{i}.dylib"),
            Some(dev(team, true)),
            &[],
        ));
    }
    assert_eq!(mismatch_weight(&b), None);
}

#[test]
fn two_thirds_is_a_majority() {
    let mut b = bundle(Some(dev(OTHER, true)), 4, true);
    for (i, team) in ["CCCCCCCCCC", "DDDDDDDDDD"].iter().enumerate() {
        b.push(member(
            &format!("Contents/Frameworks/x{i}.dylib"),
            Some(dev(team, true)),
            &[],
        ));
    }
    assert_eq!(mismatch_weight(&b), Some(MISMATCH_WEIGHT));
}

#[test]
fn members_without_a_summary_do_not_count() {
    let mut b = bundle(Some(adhoc(false)), 3, true);
    for i in 0..5 {
        b.push(member(
            &format!("Contents/Frameworks/n{i}.dylib"),
            None,
            &[],
        ));
    }
    assert_eq!(mismatch_weight(&b), Some(8));
}

#[test]
fn nested_app_members_are_not_siblings() {
    let mut b = bundle(Some(adhoc(false)), 0, true);
    for i in 0..4 {
        b.push(member(
            &format!("Contents/Helpers/H.app/Contents/MacOS/h{i}"),
            Some(dev(TEAM, true)),
            &[],
        ));
    }
    assert_eq!(mismatch_weight(&b), None);
}

#[test]
fn script_main_is_clean() {
    let mut b = bundle(None, 4, true);
    b[0].facts.is_macho = false;
    assert!(findings(&b, Some(0)).is_empty());
}

#[test]
fn unchecked_main_is_not_applicable() {
    let f = findings(&bundle(None, 4, true), Some(0));
    assert!(matches!(
        f.as_slice(),
        [(0, Finding::NotApplicable(MISMATCH_ID))]
    ));
}

/// With `unanchored-signing-identity` (+5) a self-signed main executable
/// carrying the strongest mismatch must stay under Notify (§5.1).
#[test]
fn self_signed_main_stays_below_notify() {
    use crate::model::Recommendation;
    let main = summary(SigningKind::SelfSigned, None, false);
    let Some((_, Finding::Signal(mismatch))) = findings(&bundle(Some(main), 4, true), Some(0))
        .into_iter()
        .next()
    else {
        panic!("no finding");
    };
    assert_eq!(mismatch.weight, 8);
    let unanchored = MatchedSignal {
        id: "unanchored-signing-identity".into(),
        weight: 5,
        description: String::new(),
        category: SignalCategory::ProvenanceConcern,
    };
    let (score, rec) = crate::engine::evaluate::score_signals(&[unanchored, mismatch]);
    assert_eq!(score, 13);
    assert_eq!(rec, Recommendation::NoAction);
}

/// A self-signed main executable that also loads from Resources gets no
/// more than the cap in total, so it still stays under Notify.
#[test]
fn combined_signals_are_capped() {
    use crate::model::Recommendation;
    let main = summary(SigningKind::SelfSigned, None, true);
    let mut members = bundle(Some(main), 4, true);
    members[0].facts.dylibs = vec!["@executable_path/../Resources/libX.dylib".into()];
    members.push(member(
        "Contents/Resources/libX.dylib",
        Some(adhoc(false)),
        &[],
    ));
    let mut signals: Vec<MatchedSignal> = findings(&members, Some(0))
        .into_iter()
        .filter_map(|(i, f)| match f {
            Finding::Signal(s) if i == 0 => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(signals.len(), 2);
    assert_eq!(
        signals.iter().map(|s| s.weight).sum::<i32>(),
        MAX_PER_MEMBER
    );
    signals.push(MatchedSignal {
        id: "unanchored-signing-identity".into(),
        weight: 5,
        description: String::new(),
        category: SignalCategory::ProvenanceConcern,
    });
    assert_eq!(
        crate::engine::evaluate::score_signals(&signals).1,
        Recommendation::NoAction
    );
}

/// Once the cap is spent, a further signal is dropped, not kept at 0.
#[test]
fn spent_cap_drops_signal() {
    let main = summary(SigningKind::SelfSigned, None, false);
    let mut members = bundle(Some(main), 4, true);
    members[0].facts.dylibs = vec!["@executable_path/../Resources/libX.dylib".into()];
    members.push(member("Contents/Resources/libX.dylib", None, &[]));
    let f = findings(&members, Some(0));
    assert!(
        matches!(f.as_slice(), [(0, Finding::Signal(s))] if s.id == MISMATCH_ID && s.weight == 8)
    );
}

/// A Team ID claimed by a signature without a real identity is not trusted.
#[test]
fn forged_team_still_mismatches() {
    let main = summary(SigningKind::SelfSigned, Some(TEAM), true);
    assert_eq!(mismatch_weight(&bundle(Some(main), 4, true)), Some(6));
}

#[test]
fn signed_main_without_team_unchecked() {
    let main = summary(SigningKind::Signed, None, true);
    let f = findings(&bundle(Some(main), 4, true), Some(0));
    assert!(matches!(
        f.as_slice(),
        [(0, Finding::NotApplicable(MISMATCH_ID))]
    ));
}

/// Siblings whose Team ID is unknown could hold the majority: a gap,
/// never clean. An invalid sibling's claim never votes (#378).
#[test]
fn unknown_siblings_unchecked() {
    let mut b = bundle(Some(adhoc(true)), 1, true);
    for i in 0..2 {
        let unknown = summary(SigningKind::Signed, None, true);
        b.push(member(&format!("Contents/MacOS/H{i}"), Some(unknown), &[]));
    }
    let f = findings(&b, Some(0));
    assert!(matches!(
        f.as_slice(),
        [(0, Finding::NotApplicable(MISMATCH_ID))]
    ));

    let mut b = bundle(Some(adhoc(true)), 1, true);
    for i in 0..2 {
        let invalid = summary(SigningKind::Invalid, Some(TEAM), true);
        b.push(member(&format!("Contents/MacOS/H{i}"), Some(invalid), &[]));
    }
    assert!(findings(&b, Some(0)).is_empty());
}

/// dyld resolves on a case-insensitive volume, so the check does too.
#[test]
fn resources_match_ignores_case() {
    let mut members = bundle(Some(dev(TEAM, true)), 4, true);
    members[0].facts.dylibs = vec!["@executable_path/../resources/LIBX.dylib".into()];
    members.push(member("Contents/Resources/libX.dylib", None, &[]));
    assert_eq!(load_findings(&members).len(), 1);
}

fn load_findings(members: &[Member]) -> Vec<(usize, String)> {
    findings(members, Some(0))
        .into_iter()
        .filter_map(|(i, f)| match f {
            Finding::Signal(s) if s.id == LOAD_FROM_RESOURCES_ID => Some((i, s.description)),
            _ => None,
        })
        .collect()
}

/// Main (index 0), a loading member (1), then `extra` ad-hoc members.
fn loading(loader: &str, load: &str, extra: &[&str]) -> Vec<Member> {
    let mut v = vec![member(MAIN, None, &[]), member(loader, None, &[load])];
    v.extend(extra.iter().map(|p| {
        member(
            p,
            Some(summary(SigningKind::LinkerSigned, None, false)),
            &[],
        )
    }));
    v
}

/// A framework binary loading a dylib out of the app's Resources.
#[test]
fn framework_loading_a_resources_dylib_fires() {
    let b = loading(
        "Contents/Frameworks/X.framework/Versions/A/X",
        "@loader_path/../../../../Resources/libCon.dylib",
        &["Contents/Resources/libCon.dylib"],
    );
    let f = load_findings(&b);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].0, 1);
    assert!(f[0].1.contains("ad-hoc"));
}

/// A framework's own Resources directory is not the app's.
#[test]
fn load_inside_a_framework_is_clean() {
    let b = loading(
        "Contents/Resources/Breakpad.framework/Versions/A/Breakpad",
        "@loader_path/Resources/libx.dylib",
        &["Contents/Resources/Breakpad.framework/Versions/A/Resources/libx.dylib"],
    );
    assert!(load_findings(&b).is_empty());
}

/// A load path to a file the bundle does not hold proves nothing.
#[test]
fn missing_target_is_clean() {
    let b = loading(
        "Contents/Frameworks/V.dylib",
        "@executable_path/../Resources/breakpadUtilities.dylib",
        &[],
    );
    assert!(load_findings(&b).is_empty());
}

#[test]
fn executable_path_resolves_against_the_main_executable() {
    let b = loading(
        "Contents/Frameworks/deep/V.dylib",
        "@executable_path/../Resources/lib.dylib",
        &["Contents/Resources/lib.dylib"],
    );
    assert_eq!(load_findings(&b).len(), 1);
}

#[test]
fn paths_leaving_the_bundle_or_nested_apps_are_ignored() {
    let b = loading(
        "Contents/MacOS/x",
        "@loader_path/../../../Contents/Resources/lib.dylib",
        &["Contents/Resources/lib.dylib"],
    );
    assert!(load_findings(&b).is_empty());
    let b = loading(
        "Contents/Helpers/H.app/Contents/MacOS/h",
        "@loader_path/../Resources/lib.dylib",
        &["Contents/Helpers/H.app/Contents/Resources/lib.dylib"],
    );
    assert!(load_findings(&b).is_empty());
}

#[test]
fn other_load_forms_are_ignored() {
    for load in ["/usr/lib/libz.dylib", "@rpath/lib.dylib", "lib.dylib"] {
        let b = loading("Contents/MacOS/x", load, &["Contents/Resources/lib.dylib"]);
        assert!(load_findings(&b).is_empty(), "{load}");
    }
}

/// `loading` with the loader (index 1) given `rpaths`.
fn with_rpaths(loader: &str, load: &str, rpaths: &[&str], extra: &[&str]) -> Vec<Member> {
    let mut b = loading(loader, load, extra);
    b[1].facts.rpaths = rpaths.iter().map(|s| s.to_string()).collect();
    b
}

/// An absolute rpath is skipped; a trailing slash is harmless.
#[test]
fn rpath_reaches_resources() {
    let b = with_rpaths(
        "Contents/Frameworks/V.dylib",
        "@rpath/lib.dylib",
        &["/usr/lib/swift", "@loader_path/../Resources/"],
        &["Contents/Resources/lib.dylib"],
    );
    let f = load_findings(&b);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].0, 1);
}

/// A loader with no rpaths uses main's; `@loader_path` there is main's directory.
#[test]
fn main_rpaths_fallback() {
    let mut b = loading(
        "Contents/Frameworks/V.dylib",
        "@rpath/lib.dylib",
        &["Contents/Resources/lib.dylib"],
    );
    b[0].facts.rpaths = vec!["@loader_path/../Resources".to_string()];
    let f = load_findings(&b);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].0, 1);
}

/// dyld takes the first rpath that has the file, so the Frameworks copy wins.
#[test]
fn first_rpath_hit_wins() {
    let b = with_rpaths(
        "Contents/Frameworks/V.dylib",
        "@rpath/lib.dylib",
        &["@loader_path/../Frameworks", "@loader_path/../Resources"],
        &[
            "Contents/Frameworks/lib.dylib",
            "Contents/Resources/lib.dylib",
        ],
    );
    assert!(load_findings(&b).is_empty());
}

/// `@executable_path` in an rpath entry resolves against main.
#[test]
fn executable_path_rpath() {
    let b = with_rpaths(
        "Contents/Frameworks/V.dylib",
        "@rpath/lib.dylib",
        &["@executable_path/../Resources"],
        &["Contents/Resources/lib.dylib"],
    );
    assert_eq!(load_findings(&b).len(), 1);
}

/// An rpath that leaves the bundle resolves to nothing.
#[test]
fn escaping_rpath_ignored() {
    let b = with_rpaths(
        "Contents/Frameworks/V.dylib",
        "@rpath/lib.dylib",
        &["@loader_path/../../../../Resources"],
        &["Contents/Resources/lib.dylib"],
    );
    assert!(load_findings(&b).is_empty());
}

/// Past [`MAX_RPATH_LOOKUPS`] the check is a gap, not clean and not a signal.
#[test]
fn rpath_cap_is_gap() {
    let mut b = loading("Contents/Frameworks/V.dylib", "@rpath/lib.dylib", &[]);
    b[1].facts.rpaths = vec!["@loader_path/x".to_string(); MAX_RPATH_LOOKUPS + 1];
    let all = findings(&b, Some(0));
    assert!(all.iter().any(|(i, f)| *i == 1
        && matches!(f, Finding::NotApplicable(id) if *id == LOAD_FROM_RESOURCES_ID)));
    assert!(load_findings(&b).is_empty());
}

/// Dropped rpaths are a gap for an unresolved `@rpath/` load only (#370).
#[test]
fn dropped_rpath_is_gap() {
    let gap = |b: &[Member]| {
        findings(b, Some(0)).iter().any(|(i, f)| {
            *i == 1 && matches!(f, Finding::NotApplicable(id) if *id == LOAD_FROM_RESOURCES_ID)
        })
    };
    let mut b = loading("Contents/Frameworks/V.dylib", "@rpath/lib.dylib", &[]);
    b[0].facts.rpaths_dropped = true;
    assert!(gap(&b));

    let mut b = loading("Contents/Frameworks/V.dylib", "/usr/lib/libz.dylib", &[]);
    b[0].facts.rpaths_dropped = true;
    b[0].facts.dylibs_dropped = true;
    assert!(!gap(&b));
    b[1].facts.dylibs_dropped = true;
    assert!(gap(&b));
}

/// Hitting the cap still checks the member's direct loads.
#[test]
fn cap_keeps_direct_loads() {
    let mut b = loading(
        "Contents/MacOS/x",
        "@rpath/lib.dylib",
        &["Contents/Resources/lib.dylib"],
    );
    b[1].facts.rpaths = vec!["@loader_path/x".to_string(); MAX_RPATH_LOOKUPS + 1];
    b[1].facts
        .dylibs
        .push("@loader_path/../Resources/lib.dylib".into());
    assert_eq!(load_findings(&b).len(), 1);
}

#[test]
fn catalog_lists_once() {
    let catalog = crate::rules::rule_catalog();
    for rule in RULES {
        assert_eq!(
            catalog.iter().filter(|r| **r == rule).count(),
            1,
            "{rule:?}"
        );
    }
}
