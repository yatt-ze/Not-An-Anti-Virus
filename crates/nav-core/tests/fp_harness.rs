//! False-positive evaluation harness (§11.1). Known-benign and
//! synthetic-suspicious fixtures under `fixtures/`, checked against the
//! engine's output. Grow it by adding a file (or an `.app`/`.pkg` bundle
//! directory, listed as one fixture) inside a kind group directory under
//! `fixtures/benign/<group>/` or `fixtures/suspicious/<group>/` — no code
//! changes; a new group is just a new extensionless directory, and groups do
//! not nest. A new or changed fixture requires regenerating the golden snapshot below
//! (`UPDATE_GOLDEN=1 cargo test -p nav-core --test fp_harness`) and
//! committing the result.
//!
//! Guards against: a rule change pushing a benign sample over the alert
//! threshold, a suspicious fixture staying below Notify without an entry in
//! `SUB_THRESHOLD_ALLOWLIST`, making scoring nondeterministic, or (via the
//! golden snapshot) silently changing a fixture's score, recommendation,
//! fired rule ids, or scan completeness.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// Only the macOS-gated golden-snapshot test uses BTreeMap; an unconditional
// import is dead code off-macOS and trips clippy's `-D warnings`.
#[cfg(target_os = "macos")]
use std::collections::BTreeMap;

use nav_core::{
    scan_target, BudgetLimit, BudgetLimits, BudgetOutcome, EvidenceConfidence, NotWalked,
    Recommendation, ScanCompleteness, ScanResult, TargetKind, TargetScan,
};

fn fixtures_dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(sub)
}

/// A directory whose name has an extension (`Foo.app`, `Bar.pkg`) is one
/// bundle fixture.
fn is_bundle(path: &Path) -> bool {
    path.is_dir() && path.extension().is_some()
}

/// Every fixture under `fixtures/<sub>/`, sorted. Layout: `<sub>/<group>/<fixture>`,
/// where a group is an extensionless directory and a fixture is a file or an
/// extension-named bundle directory. Groups do not nest; anything else
/// (a loose top-level file, an extensionless directory inside a group)
/// panics so a misplaced fixture fails loudly.
fn list_fixtures(sub: &str) -> Vec<PathBuf> {
    let dir = fixtures_dir(sub);
    let entries = |d: &Path| -> Vec<PathBuf> {
        std::fs::read_dir(d)
            .unwrap_or_else(|e| panic!("failed to read fixtures dir {}: {e}", d.display()))
            .map(|e| e.expect("readable fixtures entry").path())
            .filter(|p| {
                !p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with('.'))
            })
            .collect()
    };
    let mut files = Vec::new();
    for group in entries(&dir) {
        assert!(
            group.is_dir() && !is_bundle(&group),
            "{} is not in a kind group: put it under {}/<group>/ (a group is a directory \
             without an extension)",
            group.display(),
            dir.display()
        );
        for fixture in entries(&group) {
            assert!(
                fixture.is_file() || is_bundle(&fixture),
                "{} is neither a file nor a bundle directory (a name with an extension): \
                 groups do not nest",
                fixture.display()
            );
            files.push(fixture);
        }
    }
    files.sort();
    assert!(
        !files.is_empty(),
        "expected at least one fixture under {}",
        dir.display()
    );
    files
}

fn scan(path: &Path) -> TargetScan {
    scan_target(path, false)
        .unwrap_or_else(|e| panic!("failed to scan fixture {}: {e}", path.display()))
}

/// Whether every scanned member was examined in full and coverage was whole
/// (§11.8): [`overall_completeness`] is `Complete`.
fn is_complete(scan: &TargetScan) -> bool {
    overall_completeness(scan) == ScanCompleteness::Complete
}

/// The worst per-member completeness, raised to at least `Partial` when
/// `!scan.coverage_complete()` (§11.8, §11.12). `Complete` for an empty scan
/// with whole coverage. Independent of which member [`TargetScan::worst`] picks.
fn overall_completeness(scan: &TargetScan) -> ScanCompleteness {
    let mut worst = scan
        .results
        .iter()
        .map(|r| r.completeness)
        .max()
        .unwrap_or(ScanCompleteness::Complete);
    if !scan.coverage_complete() {
        worst = worst.max(ScanCompleteness::Partial);
    }
    worst
}

fn has_signal(scan: &TargetScan) -> bool {
    scan.results.iter().any(|r| !r.signals.is_empty())
}

/// A suspicious fixture the scanner did not silently miss: it has a signal or,
/// off macOS (where the codesign rules are `NotApplicable`), it is at least
/// incomplete — "couldn't check", not "checked and clean" (§10/§11.8).
fn is_noticed(scan: &TargetScan) -> bool {
    has_signal(scan) || (!cfg!(target_os = "macos") && !is_complete(scan))
}

/// Sorted, deduplicated union of rule ids fired anywhere in a target scan —
/// for a single-file target this is just that file's signals; for a
/// directory/`.app` target it's the union across every scanned member.
fn fired_rule_ids(scan: &TargetScan) -> Vec<String> {
    let mut ids: Vec<String> = scan
        .results
        .iter()
        .flat_map(|r| r.signals.iter().map(|s| s.id.clone()))
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// `sub/group/filename` — the golden file's key and the metrics report's label
/// for a fixture.
fn fixture_key(sub: &str, path: &Path) -> String {
    let group = path
        .parent()
        .unwrap()
        .file_name()
        .unwrap()
        .to_string_lossy();
    format!(
        "{sub}/{group}/{}",
        path.file_name().unwrap().to_string_lossy()
    )
}

#[test]
fn benign_fixtures_never_alert() {
    for path in list_fixtures("benign") {
        let result = scan(&path);
        assert_eq!(
            result.recommendation(),
            Recommendation::NoAction,
            "benign fixture {} triggered {:?} — a rule regression pushed a known-good sample \
             over the alert threshold. Worst file: {:#?}",
            path.display(),
            result.recommendation(),
            result.worst(),
        );
    }
}

/// Suspicious fixtures allowed to stay below Notify, keyed by
/// [`fixture_key`] with the reason. Every other suspicious fixture must reach
/// Notify (§11.1). Each must still be noticed: a signal, or off macOS at
/// least an incomplete scan.
const SUB_THRESHOLD_ALLOWLIST: &[(&str, &str)] = &[
    (
        "suspicious/macho/macho_dyld_insert_bundle",
        "a baked-in insert from an unflagged path only corroborates (§5.2, #396); must still score",
    ),
    (
        "suspicious/dropper/dropper_quarantine_strip_args.sh",
        "a temp-dir download run with arguments weighs 10, under Notify (§5.2, #461); must still score",
    ),
    (
        "suspicious/dropper/dropper_heredoc_comment_line.sh",
        "a `#`-led heredoc line reads as a comment and only corroborates (§5.2, #323); must still score",
    ),
    (
        "suspicious/dropper/dropper_in_disk_image.dmg",
        "disk image contents not inspected until #86 part 2; must scan Partial, never clean",
    ),
    (
        "suspicious/dropper/dropper_in_encrypted_disk_image.dmg",
        "an encrypted disk image cannot be inspected (§6.2); must scan Partial, never clean",
    ),
    (
        "suspicious/installer/installer_scripts_disk_image_member.pkg",
        "a disk image in a pkg's Scripts is not inspected until #86 part 2; must scan Partial, never clean",
    ),
    (
        "suspicious/archives/unparsed_plist_in_zip.zip",
        "a plist-named member NAV cannot parse (UTF-7) is a gap only (§5.2, #400); must scan Partial, never clean",
    ),
    (
        "suspicious/archives/unicode_path_script_in_zip.zip",
        "a raw `note.txt` that bsdtar extracts as `run.sh` (§6.2, #356); name markers alone, must still score",
    ),
    (
        "suspicious/dropper/dropper_in_encrypted_zip.zip",
        "an encrypted member cannot be inspected (§6.2); must scan Partial, never clean",
    ),
    (
        "suspicious/dropper/dropper_in_zip_past_count_cut_record.zip",
        "a directory record past the count that does not parse is not read (§6.2); must scan Partial, never clean",
    ),
    (
        "suspicious/macho/macho_self_signed_identity",
        "an unanchored signing identity is corroboration-only by design (§5.1, #89); needs a second signal",
    ),
    (
        "suspicious/macho/macho_adhoc_modified_after_signing",
        "a signature that fails verification is corroboration-only by design (§5.1, #92); needs a second signal",
    ),
    (
        "suspicious/macho/macho_fat_adhoc_native_self_signed_slice",
        "an unanchored signing identity is corroboration-only by design (§5.1, #92); needs a second signal",
    ),
    (
        "suspicious/macho/macho_self_signed_corrupt_cms_header",
        "a signature that fails verification is corroboration-only by design (§5.1, #92); needs a second signal",
    ),
    (
        "suspicious/macho/macho_self_signed_corrupt_cms",
        "a signature that fails verification is corroboration-only by design (§5.1, #92); needs a second signal",
    ),
    (
        "suspicious/macho/macho_duplicate_code_signature",
        "exercises a parser edge case, not a complete malicious sample",
    ),
    (
        "suspicious/macho/macho_fat_malformed_slice",
        "exercises a parser edge case, not a complete malicious sample",
    ),
    (
        "suspicious/macho/macho_rpath_past_cap",
        "exercises a parser cap: the result is Partial, not a detection",
    ),
    (
        "suspicious/macho/macho_fat_many_arches",
        "exercises a parser edge case, not a complete malicious sample",
    ),
    (
        "suspicious/macho/adhoc_named_flags=0x20000",
        "exercises a parser edge case, not a complete malicious sample",
    ),
    (
        "suspicious/macho/macho_data_payload_stub",
        "payload in a standard segment is corroboration-only (§5.2, #67); needs a second signal",
    ),
    (
        "suspicious/installer/installer_distribution_js_shell_launch.pkg",
        "corroboration-only marker by design (§5.1); needs a second signal",
    ),
    (
        "suspicious/bundles/ResourcesLoad.app",
        "bundle-load-from-resources is corroboration-only (§5.8, §5.1); needs a second signal",
    ),
    (
        "suspicious/bundles/RpathLoad.app",
        "bundle-load-from-resources is corroboration-only (§5.8, §5.1); needs a second signal",
    ),
];

fn sub_threshold_reason(key: &str) -> Option<&'static str> {
    SUB_THRESHOLD_ALLOWLIST
        .iter()
        .find(|(k, _)| *k == key)
        .map(|&(_, reason)| reason)
}

#[test]
fn suspicious_fixtures_reach_notify_unless_allowlisted() {
    for path in list_fixtures("suspicious") {
        let key = fixture_key("suspicious", &path);
        let result = scan(&path);
        let reached_notify = result.recommendation() != Recommendation::NoAction;
        match sub_threshold_reason(&key) {
            None => assert!(
                reached_notify,
                "synthetic-suspicious fixture {key} scored NoAction — the scanner does not \
                 alert on content deliberately constructed to be suspicious. Fix the rules, \
                 or add it to SUB_THRESHOLD_ALLOWLIST with a reason.",
            ),
            Some(reason) => {
                assert!(
                    !reached_notify,
                    "{key} is in SUB_THRESHOLD_ALLOWLIST ({reason}) but now reaches {:?} — \
                     the allowlist entry is stale; remove it.",
                    result.recommendation(),
                );
                assert!(
                    is_noticed(&result),
                    "allowlisted fixture {key} produced no signals and scanned Complete — the \
                     scanner failed to notice content that was deliberately constructed to be \
                     suspicious.",
                );
            }
        }
    }
}

/// Each disguised member reaches Notify on its own, so no one of them can
/// carry the bundle verdict for the others (§5.8, #155).
#[test]
fn disguised_bundle_members_are_each_scored() {
    let app = fixtures_dir("suspicious/bundles").join("DisguisedResources.app");
    let scan = scan(&app);
    assert!(scan.skipped.is_empty(), "skipped: {:?}", scan.skipped);
    for member in [
        "Contents/Resources/AppIcon.icns",
        "Contents/Resources/en.lproj/helper",
        "Contents/_CodeSignature/CodeResources",
    ] {
        let r = scan
            .results
            .iter()
            .find(|r| r.path == app.join(member))
            .unwrap_or_else(|| panic!("{member} was not scanned"));
        assert_ne!(r.recommendation, Recommendation::NoAction, "{member}");
    }
}

/// A framework loading an ad-hoc dylib out of `Contents/Resources/` is
/// flagged; the same load staying inside the framework's own `Resources/`
/// is not (§5.8).
#[test]
fn resources_load_is_flagged_only_outside_a_framework() {
    let bad = scan(&fixtures_dir("suspicious/bundles").join("ResourcesLoad.app"));
    assert!(
        fired_rule_ids(&bad).contains(&"bundle-load-from-resources".to_string()),
        "{:?}",
        fired_rule_ids(&bad)
    );
    let good = scan(&fixtures_dir("benign/bundles").join("FrameworkOwnResources.app"));
    assert!(!fired_rule_ids(&good).contains(&"bundle-load-from-resources".to_string()));
}

/// The same flag fires when the load is `@rpath/` resolved through an
/// `LC_RPATH` entry (§5.8).
#[test]
fn rpath_load_is_flagged() {
    let bad = scan(&fixtures_dir("suspicious/bundles").join("RpathLoad.app"));
    assert!(
        fired_rule_ids(&bad).contains(&"bundle-load-from-resources".to_string()),
        "{:?}",
        fired_rule_ids(&bad)
    );
}

#[test]
fn scoring_is_deterministic() {
    // Run every fixture twice; require identical signal sets and scores (§11.1).
    for sub in ["benign", "suspicious"] {
        for path in list_fixtures(sub) {
            let a = scan(&path);
            let b = scan(&path);

            let ids = |t: &TargetScan| -> Vec<(PathBuf, i32, Vec<String>)> {
                t.results
                    .iter()
                    .map(|r| {
                        (
                            r.path.clone(),
                            r.score,
                            r.signals.iter().map(|s| s.id.clone()).collect(),
                        )
                    })
                    .collect()
            };

            assert_eq!(
                a.recommendation(),
                b.recommendation(),
                "nondeterministic recommendation for {}",
                path.display()
            );
            assert_eq!(
                ids(&a),
                ids(&b),
                "nondeterministic per-file signal set for {}",
                path.display()
            );
        }
    }
}

/// Per-fixture and aggregate scan metrics, reported for visibility (§11.1:
/// "track more than pass/fail: final score, matched rule IDs, runtime,
/// memory, files traversed"). Nothing here is asserted — runtime is
/// environment-dependent and would flake CI; the golden-snapshot test below
/// is the actual pass/fail gate on score/recommendation/rule_ids. Run with
/// `cargo test -p nav-core --test fp_harness report_fixture_metrics -- --nocapture`
/// to see the table.
///
/// TODO(§11.1): peak memory isn't tracked. A global-allocator hook would
/// double as a per-fixture counter, but cargo's test harness runs every
/// `#[test]` fn as a thread in one shared process with one allocator
/// instance, so counts would mix in whatever else is allocating
/// concurrently — a misattributed number is worse than an honestly absent
/// one, so this is deferred rather than faked.
#[test]
fn report_fixture_metrics() {
    let mut total_files = 0usize;
    let mut total_runtime = Duration::ZERO;

    println!();
    println!("{:-<95}", "");
    println!(
        "{:<40} {:>7} {:>7} {:>10}  rule_ids",
        "fixture", "score", "files", "runtime"
    );
    println!("{:-<95}", "");

    for sub in ["benign", "suspicious"] {
        for path in list_fixtures(sub) {
            let start = Instant::now();
            let result = scan(&path);
            let elapsed = start.elapsed();

            let files_traversed = result.results.len() + result.skipped.len();
            let score = result.worst().map(|r| r.score).unwrap_or(0);
            let rule_ids = fired_rule_ids(&result);

            total_files += files_traversed;
            total_runtime += elapsed;

            println!(
                "{:<40} {:>7} {:>7} {:>8.2}ms  {}",
                fixture_key(sub, &path),
                score,
                files_traversed,
                elapsed.as_secs_f64() * 1000.0,
                if rule_ids.is_empty() {
                    "-".to_string()
                } else {
                    rule_ids.join(",")
                },
            );
        }
    }

    println!("{:-<95}", "");
    println!(
        "total: files_traversed={total_files} runtime={:.2}ms memory=not yet tracked (see TODO above)",
        total_runtime.as_secs_f64() * 1000.0
    );
    println!();
}

/// The quantitative Phase 0a acceptance gate (§11.1, NAV-015). Turns "low
/// false-positive rate is the primary success metric" (§1, §12 go/no-go) from
/// a stated priority into a measured, asserted number, and reports the rest of
/// the corpus shape (detection coverage, verdict mix, completeness, runtime
/// percentiles) alongside it. Two things are asserted, both corpus-size
/// independent:
///   * benign false-positive rate is exactly 0 — no known-good fixture alerts;
///   * suspicious coverage is 100% — every deliberately-suspicious fixture
///     produces at least one signal (a silent miss is a gate failure); off
///     macOS, an incomplete scan also counts (see `is_noticed`).
///     Reaching Notify is gated separately by
///     `suspicious_fixtures_reach_notify_unless_allowlisted`.
///
/// Runtime percentiles are reported, never asserted (environment-dependent,
/// would flake CI). Peak memory stays honestly untracked — see the TODO on
/// `report_fixture_metrics`; a misattributed number is worse than an absent one.
#[test]
fn false_positive_gate_and_corpus_metrics() {
    let mut benign_total = 0usize;
    let mut benign_alerts = 0usize;
    let mut suspicious_total = 0usize;
    let mut suspicious_with_signal = 0usize;
    let mut suspicious_noticed = 0usize;
    let mut high_risk = 0usize;
    let mut notify = 0usize;
    let mut incomplete = 0usize;
    let mut runtimes: Vec<Duration> = Vec::new();

    for sub in ["benign", "suspicious"] {
        for path in list_fixtures(sub) {
            let start = Instant::now();
            let result = scan(&path);
            runtimes.push(start.elapsed());

            let alerted = result.recommendation() != Recommendation::NoAction;
            let noticed = is_noticed(&result);
            // "Couldn't fully examine it" is tracked separately from the verdict
            // (§11.8): the worst member's completeness, or budget coverage.
            if !is_complete(&result) {
                incomplete += 1;
            }

            match sub {
                "benign" => {
                    benign_total += 1;
                    if alerted {
                        benign_alerts += 1;
                    }
                }
                _ => {
                    suspicious_total += 1;
                    if has_signal(&result) {
                        suspicious_with_signal += 1;
                    }
                    if noticed {
                        suspicious_noticed += 1;
                    }
                    match result.recommendation() {
                        Recommendation::NotifyAndSuggestQuarantine => high_risk += 1,
                        Recommendation::Notify => notify += 1,
                        Recommendation::NoAction => {}
                    }
                }
            }
        }
    }

    let fp_rate = benign_alerts as f64 / benign_total.max(1) as f64;
    let coverage = suspicious_noticed as f64 / suspicious_total.max(1) as f64;
    let (p50, p95) = runtime_percentiles(&mut runtimes);

    println!();
    println!("{:-<72}", "");
    println!("Phase 0a false-positive acceptance gate (§11.1)");
    println!("{:-<72}", "");
    println!("benign fixtures:        {benign_total}");
    println!("benign alerts:          {benign_alerts}");
    println!(
        "false-positive rate:    {:.1}%   (gate: 0%)",
        fp_rate * 100.0
    );
    println!("suspicious fixtures:    {suspicious_total}");
    println!("  with >=1 signal:      {suspicious_with_signal}");
    if !cfg!(target_os = "macos") {
        println!(
            "  signal or incomplete: {suspicious_noticed}  (off macOS, codesign rules are N/A)"
        );
    }
    println!(
        "  coverage:             {:.1}%   (gate: 100%)",
        coverage * 100.0
    );
    println!("  high-risk (quarant.): {high_risk}");
    println!("  notify:               {notify}");
    println!(
        "partial/indeterminate:  {incomplete} of {} fixtures",
        benign_total + suspicious_total
    );
    println!(
        "runtime per fixture:    p50={:.2}ms  p95={:.2}ms",
        p50.as_secs_f64() * 1000.0,
        p95.as_secs_f64() * 1000.0
    );
    println!("peak memory:            not tracked (see report_fixture_metrics TODO)");
    println!("{:-<72}", "");
    println!();

    assert_eq!(
        benign_alerts,
        0,
        "false-positive gate: {benign_alerts} of {benign_total} benign fixtures alerted \
         (FP rate {:.1}%). Low false-positive rate is Phase 0a's primary success metric \
         (§1/§12) — a benign sample crossing the alert threshold fails the gate.",
        fp_rate * 100.0
    );
    assert_eq!(
        suspicious_noticed, suspicious_total,
        "coverage gate: only {suspicious_noticed} of {suspicious_total} suspicious fixtures \
         produced a signal or an incomplete scan — a deliberately-suspicious sample was \
         scored silently clean."
    );
}

/// (p50, p95) of `runtimes`, sorted in place. Nearest-rank, clamped — reported
/// only, so exactness past that doesn't matter.
fn runtime_percentiles(runtimes: &mut [Duration]) -> (Duration, Duration) {
    if runtimes.is_empty() {
        return (Duration::ZERO, Duration::ZERO);
    }
    runtimes.sort_unstable();
    let pick = |pct: f64| {
        let idx = ((pct * runtimes.len() as f64).ceil() as usize)
            .saturating_sub(1)
            .min(runtimes.len() - 1);
        runtimes[idx]
    };
    (pick(0.50), pick(0.95))
}

/// The deterministic, platform-stable fields snapshotted per fixture for the
/// golden-file regression gate: everything the engine promises is stable
/// across a run on a given platform, and nothing that varies with wall-clock
/// time or engine version (see `ScanResult::evaluated_at`/`engine_version`,
/// deliberately excluded).
///
/// For a directory/`.app` target this is the target-level verdict — the
/// worst scanned member's score/recommendation, via
/// `TargetScan::recommendation`/`worst` — plus the sorted union of rule ids
/// fired across every scanned member and the worst completeness anywhere in
/// the scan (see [`overall_completeness`]). For a single-file target this
/// collapses to that one file's own score/recommendation/signals/completeness.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct FixtureSnapshot {
    score: i32,
    recommendation: Recommendation,
    rule_ids: Vec<String>,
    completeness: ScanCompleteness,
}

#[cfg(target_os = "macos")]
impl FixtureSnapshot {
    fn of(scan: &TargetScan) -> Self {
        Self {
            score: scan.worst().map(|r| r.score).unwrap_or(0),
            recommendation: scan.recommendation(),
            rule_ids: fired_rule_ids(scan),
            completeness: overall_completeness(scan),
        }
    }
}

#[cfg(target_os = "macos")]
fn golden_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join("fp_snapshot.json")
}

/// Golden-snapshot regression gate (§11.1). Compares every fixture's
/// [`FixtureSnapshot`] against a committed golden file and fails with a
/// per-fixture expected-vs-actual diff on any mismatch — this is what
/// catches a rule change silently altering a known-benign sample's score,
/// or introducing an unexpectedly high-severity signal.
///
/// Gated to macOS: off-macOS the codesign/spctl rules return
/// `RuleOutcome::NotApplicable` (§5.2), so scans come back
/// `Partial` rather than `Complete`, and Mach-O/`.app`/`.pkg` fixtures would
/// snapshot differently than on the real target platform (roadmap.md §12
/// treats a golden-file format as Phase 0a scaffolding, on the assumption
/// it's evaluated where NAV actually runs). The three tests above stay
/// cross-platform since they don't depend on exact scores. No Linux golden
/// is kept on purpose: it would double the snapshot to maintain, and the
/// macOS CI runner catches score movement (revisit with #218).
///
/// To regenerate after an intentional rule change, review the resulting
/// `git diff` before committing:
/// ```sh
/// UPDATE_GOLDEN=1 cargo test -p nav-core --test fp_harness
/// ```
#[cfg(target_os = "macos")]
#[test]
fn golden_snapshot_matches_known_fixtures() {
    let mut actual: BTreeMap<String, FixtureSnapshot> = BTreeMap::new();
    for sub in ["benign", "suspicious"] {
        for path in list_fixtures(sub) {
            let key = fixture_key(sub, &path);
            actual.insert(key, FixtureSnapshot::of(&scan(&path)));
        }
    }

    let path = golden_path();

    if std::env::var("UPDATE_GOLDEN").as_deref() == Ok("1") {
        let json = serde_json::to_string_pretty(&actual).unwrap() + "\n";
        std::fs::write(&path, json)
            .unwrap_or_else(|e| panic!("failed to write golden file {}: {e}", path.display()));
        println!("wrote golden file: {}", path.display());
        return;
    }

    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "failed to read golden file {}: {e}\nGenerate it with: \
             UPDATE_GOLDEN=1 cargo test -p nav-core --test fp_harness",
            path.display()
        )
    });
    let expected: BTreeMap<String, FixtureSnapshot> = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse golden file {}: {e}", path.display()));

    let mut diffs = Vec::new();
    for (key, actual_snap) in &actual {
        match expected.get(key) {
            Some(expected_snap) if expected_snap == actual_snap => {}
            Some(expected_snap) => diffs.push(format!(
                "{key}:\n  expected: score={} recommendation={:?} rule_ids={:?} completeness={:?}\n  actual:   score={} recommendation={:?} rule_ids={:?} completeness={:?}",
                expected_snap.score,
                expected_snap.recommendation,
                expected_snap.rule_ids,
                expected_snap.completeness,
                actual_snap.score,
                actual_snap.recommendation,
                actual_snap.rule_ids,
                actual_snap.completeness,
            )),
            None => diffs.push(format!("{key}: new fixture, missing from golden file")),
        }
    }
    for key in expected.keys() {
        if !actual.contains_key(key) {
            diffs.push(format!(
                "{key}: present in golden file but no longer scanned (fixture renamed or removed?)"
            ));
        }
    }

    assert!(
        diffs.is_empty(),
        "golden snapshot mismatch — a rule change altered a known fixture's score, \
         recommendation, or fired rule ids, or a fixture was added/renamed/removed without \
         regenerating the golden file. If this is intended, regenerate with \
         `UPDATE_GOLDEN=1 cargo test -p nav-core --test fp_harness`, review the diff, and \
         commit the result.\n\n{}",
        diffs.join("\n\n")
    );
}

fn member(name: &str, rec: Recommendation, completeness: ScanCompleteness) -> ScanResult {
    ScanResult {
        path: PathBuf::from(name),
        score: if rec == Recommendation::NoAction {
            0
        } else {
            10
        },
        confidence: EvidenceConfidence::Medium,
        completeness,
        coverage_gaps: Vec::new(),
        signals: Vec::new(),
        recommendation: rec,
        engine_version: String::new(),
        evaluated_at: std::time::SystemTime::UNIX_EPOCH,
    }
}

fn synthetic(results: Vec<ScanResult>, budget: BudgetOutcome) -> TargetScan {
    TargetScan {
        root: PathBuf::from("Synthetic.app"),
        kind: TargetKind::Bundle,
        results,
        primary: None,
        skipped: Vec::new(),
        unreadable: Vec::new(),
        not_walked: NotWalked::default(),
        budget,
        bytes_used: 0,
    }
}

fn exhausted() -> BudgetOutcome {
    let mut limits = BudgetLimits::default();
    limits.insert(BudgetLimit::Files);
    BudgetOutcome::Exhausted(limits)
}

/// #596: the incomplete count and the snapshot agree whichever member wins
/// the verdict, and a finding still outranks an incomplete clean member.
#[test]
fn completeness_aggregation() {
    use Recommendation::{NoAction, Notify};
    use ScanCompleteness::{Complete, Indeterminate, Partial};

    let notify = || member("a", Notify, Complete);
    let partial = || member("b", NoAction, Partial);
    for results in [vec![notify(), partial()], vec![partial(), notify()]] {
        let scan = synthetic(results, BudgetOutcome::Within);
        assert_eq!(scan.worst().unwrap().recommendation, Notify);
        assert_eq!(overall_completeness(&scan), Partial);
        assert!(!is_complete(&scan));
    }

    let mixed = vec![
        member("a", NoAction, Partial),
        member("b", NoAction, Indeterminate),
    ];
    assert_eq!(
        overall_completeness(&synthetic(mixed, BudgetOutcome::Within)),
        Indeterminate
    );

    let lost = synthetic(vec![member("a", NoAction, Indeterminate)], exhausted());
    assert_eq!(overall_completeness(&lost), Indeterminate);
    assert!(!is_complete(&lost));

    let empty = synthetic(Vec::new(), BudgetOutcome::Within);
    assert_eq!(overall_completeness(&empty), Complete);
    assert!(is_complete(&empty));
    assert!(!is_noticed(&empty));

    let stopped = synthetic(Vec::new(), exhausted());
    assert_eq!(overall_completeness(&stopped), Partial);
    assert_eq!(is_noticed(&stopped), !cfg!(target_os = "macos"));

    let mut unreadable = synthetic(vec![member("a", NoAction, Complete)], BudgetOutcome::Within);
    unreadable
        .unreadable
        .push(PathBuf::from("Synthetic.app/Contents"));
    assert_eq!(overall_completeness(&unreadable), Partial);
    assert!(!is_complete(&unreadable));
    assert_eq!(is_noticed(&unreadable), !cfg!(target_os = "macos"));
}
