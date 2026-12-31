use super::rules_test::wrapped;
use super::*;
use nav_core::{BudgetLimit, CoverageGap, EvidenceConfidence, MatchedSignal, SignalCategory};
use std::path::PathBuf;
use std::time::SystemTime;

const STYLED: Style = Style {
    color: true,
    glyphs: true,
};

fn sig(id: &str, weight: i32, description: &str) -> MatchedSignal {
    MatchedSignal {
        id: id.into(),
        weight,
        description: description.into(),
        category: SignalCategory::StaticSuspicion,
    }
}

fn zip_sig() -> MatchedSignal {
    sig(
            UNINSPECTED_CONTAINER_ID,
            0,
            "ZIP-format file not fully inspected (setup.sh: encrypted member not inspected) — extract it and scan the files",
        )
}

fn dmg_sig() -> MatchedSignal {
    sig(
        UNINSPECTED_CONTAINER_ID,
        0,
        "disk image (UDIF) not inspected — mount it read-only and scan the volume",
    )
}

fn res(path: &str, score: i32, signals: Vec<MatchedSignal>) -> ScanResult {
    let rec = match score {
        45.. => Recommendation::NotifyAndSuggestQuarantine,
        15.. => Recommendation::Notify,
        _ => Recommendation::NoAction,
    };
    let incomplete = signals.iter().any(|s| s.id == UNINSPECTED_CONTAINER_ID);
    ScanResult {
        path: PathBuf::from(path),
        score,
        confidence: EvidenceConfidence::High,
        completeness: if incomplete {
            ScanCompleteness::Partial
        } else {
            ScanCompleteness::Complete
        },
        coverage_gaps: if incomplete {
            vec![CoverageGap::RuleIncomplete {
                rule: UNINSPECTED_CONTAINER_ID.into(),
            }]
        } else {
            Vec::new()
        },
        signals,
        recommendation: rec,
        engine_version: "test".into(),
        evaluated_at: SystemTime::UNIX_EPOCH,
    }
}

fn target(root: &str, kind: TargetKind, results: Vec<ScanResult>) -> TargetScan {
    TargetScan {
        root: PathBuf::from(root),
        kind,
        primary: None,
        skipped: Vec::new(),
        unreadable: Vec::new(),
        not_walked: Default::default(),
        results,
        budget: BudgetOutcome::Within,
        bytes_used: 0,
    }
}

fn plain(scan: &TargetScan) -> View<'_> {
    View {
        scan,
        image: None,
        walk: None,
        style: Style::PLAIN,
    }
}

fn styled(scan: &TargetScan) -> View<'_> {
    View {
        scan,
        image: None,
        walk: None,
        style: STYLED,
    }
}

fn pipe_sig(weight: i32) -> MatchedSignal {
    sig(
        "suspicious-strings",
        weight,
        "matched 2 indicator(s): download piped to a shell; references curl (URL transfer tool)",
    )
}

fn folder() -> TargetScan {
    let mut scan = target(
            "/d",
            TargetKind::Directory,
            vec![
                res("/d/clean.txt", 0, vec![]),
                res("/d/also.txt", 0, vec![]),
                res("/d/dropper.sh", 20, vec![pipe_sig(20)]),
                res(
                    "/d/Setup.pkg",
                    25,
                    vec![sig(
                        "installer-script-suspicious",
                        25,
                        "install script ./preinstall: matched 1 indicator(s): download piped to a shell",
                    )],
                ),
                res("/d/notes.md", 9, vec![pipe_sig(9)]),
                res("/d/Archive.zip", 0, vec![zip_sig()]),
                res("/d/Installer.dmg", 0, vec![dmg_sig()]),
            ],
        );
    scan.not_walked.subdirs = 4;
    scan
}

#[test]
fn folder_groups_plain() {
    let scan = folder();
    let out = scan_folder(&plain(&scan), false);
    let want = "\
Scanned 7 files in /d

Suspicious - 2 files
  Setup.pkg      install script ./preinstall: download piped to a shell  25
  dropper.sh     download piped to a shell                               20

Not fully checked - 2 files
  Archive.zip    ZIP-format file not fully inspected (setup.sh: encrypted member not inspected)
                 Extract it and scan the files.
  Installer.dmg  disk image (UDIF) not inspected
                 To check it, run: navctl scan /d/Installer.dmg

1 file with minor signals, below the alert level (--verbose lists them)
2 files with no findings

Every reason behind a score: navctl rules test <file>

4 subfolders not scanned. Add --recursive to include them.";
    assert_eq!(out, want);
}

#[test]
fn folder_verbose() {
    let scan = folder();
    let out = scan_folder(&plain(&scan), true);
    let want = "\
Scanned 7 files in /d

Suspicious - 2 files
  Setup.pkg      install script ./preinstall: download piped to a shell  25
  dropper.sh     download piped to a shell                               20

Not fully checked - 2 files
  Archive.zip    ZIP-format file not fully inspected (setup.sh: encrypted member not inspected)
                 Extract it and scan the files.
  Installer.dmg  disk image (UDIF) not inspected
                 To check it, run: navctl scan /d/Installer.dmg

Minor signals - 1 file
  notes.md       download piped to a shell  9

No findings - 2 files
  also.txt
  clean.txt

Every reason behind a score: navctl rules test <file>

4 subfolders not scanned. Add --recursive to include them.";
    assert_eq!(out, want);
}

/// Rows sort by score, then path; a long path moves its reason down.
#[test]
fn long_path_row() {
    let long_name = format!("{}.sh", "x".repeat(50));
    let scan = target(
        "/d",
        TargetKind::Directory,
        vec![
            res("/d/b.sh", 20, vec![pipe_sig(20)]),
            res("/d/a.sh", 20, vec![pipe_sig(20)]),
            res(&format!("/d/{long_name}"), 25, vec![pipe_sig(25)]),
        ],
    );
    let out = scan_folder(&plain(&scan), false);
    let want = format!(
        "\
Scanned 3 files in /d

Suspicious - 3 files
  {long_name}
{pad}download piped to a shell  25
  a.sh{gap}  download piped to a shell  20
  b.sh{gap}  download piped to a shell  20

Every reason behind a score: navctl rules test <file>",
        pad = " ".repeat(44),
        gap = " ".repeat(36),
    );
    assert_eq!(out, want);
}

#[test]
fn folder_styled() {
    let scan = target(
        "/d",
        TargetKind::Directory,
        vec![
            res("/d/dropper.sh", 20, vec![pipe_sig(20)]),
            res("/d/Installer.dmg", 0, vec![dmg_sig()]),
            res("/d/ok.txt", 0, vec![]),
        ],
    );
    let out = scan_folder(&styled(&scan), false);
    let want = "\
Scanned 3 files in /d

\x1b[1;33m▲ Suspicious - 1 file\x1b[0m
  dropper.sh     download piped to a shell  20

\x1b[35m? Not fully checked - 1 file\x1b[0m
  Installer.dmg  disk image (UDIF) not inspected
                 \x1b[2mTo check it, run: \x1b[0m\x1b[36mnavctl scan /d/Installer.dmg\x1b[0m

\x1b[32m✓ 1 file with no findings\x1b[0m

\x1b[2mEvery reason behind a score: \x1b[0m\x1b[36mnavctl rules test <file>\x1b[0m";
    assert_eq!(out, want);
}

#[test]
fn folder_all_clean() {
    let scan = target(
        "/d",
        TargetKind::Directory,
        vec![res("/d/a", 0, vec![]), res("/d/b", 0, vec![])],
    );
    assert_eq!(
        scan_folder(&plain(&scan), false),
        "Scanned 2 files in /d\n\n2 files with no findings"
    );
}

fn one(r: ScanResult) -> String {
    let scan = target(&r.path.display().to_string(), TargetKind::File, vec![r]);
    scan_unit(&plain(&scan), false)
}

#[test]
fn single_file_layouts() {
    assert_eq!(
        one(res("/d/dropper.sh", 19, vec![pipe_sig(19)])),
        "\
Suspicious  /d/dropper.sh
  download piped to a shell  +19
  Full breakdown: navctl rules test /d/dropper.sh"
    );
    let minor = sig(
        "suspicious-strings",
        14,
        "matched 1 indicator(s): download piped to a shell",
    );
    assert_eq!(
        one(res("/d/m", 14, vec![minor])),
        "\
No action, minor signals  /d/m
  download piped to a shell (14; alerts start at 15)"
    );
    let two = res(
        "/d/m2",
        8,
        vec![sig("a", 4, "first"), sig("b", 4, "second")],
    );
    assert_eq!(
        one(two),
        "\
No action, minor signals  /d/m2
  first   +4
  second  +4
  Score 8; alerts start at 15."
    );
    assert_eq!(
        one(res("/d/z.zip", 0, vec![zip_sig()])),
        "\
Not fully checked  /d/z.zip
  ZIP-format file not fully inspected (setup.sh: encrypted member not inspected)
  Extract it and scan the files."
    );
    assert_eq!(
        one(res("/d/CHANGELOG.md", 0, vec![])),
        "No findings  /d/CHANGELOG.md"
    );
}

/// An alert that is also incomplete keeps its tier and says so.
#[test]
fn alert_gap_tag() {
    let mut r = res("/d/x.pkg", 25, vec![pipe_sig(25)]);
    r.completeness = ScanCompleteness::Partial;
    r.coverage_gaps = vec![CoverageGap::RuleNotApplicable {
        rule: "macho-loader-anomaly".into(),
    }];
    assert_eq!(
        one(r),
        "\
Suspicious  /d/x.pkg (not fully checked)
  download piped to a shell  +25
  check couldn't run: macho-loader-anomaly
  Full breakdown: navctl rules test /d/x.pkg"
    );
}

#[test]
fn single_file_styled() {
    let scan = target(
        "/d/x.sh",
        TargetKind::File,
        vec![res("/d/x.sh", 19, vec![pipe_sig(19)])],
    );
    assert_eq!(
        scan_unit(&styled(&scan), false),
        "\
\x1b[1;33m▲ Suspicious\x1b[0m  /d/x.sh
  download piped to a shell  +19
  Full breakdown: \x1b[36mnavctl rules test /d/x.sh\x1b[0m"
    );
}

fn bundle() -> TargetScan {
    let unsigned = sig(
        "unsigned-installer-package",
        6,
        "installer package carries no signature",
    );
    let mut scan = target(
        "/A/X.app",
        TargetKind::Bundle,
        vec![
            res("/A/X.app/Contents/MacOS/X", 0, vec![]),
            res("/A/X.app/Contents/Resources/a.icns", 19, vec![pipe_sig(19)]),
            res("/A/X.app/Contents/Resources/b", 19, vec![pipe_sig(19)]),
            res("/A/X.app/Contents/Info.plist", 0, vec![]),
            res("/A/X.app/Contents/z.dat", 6, vec![unsigned]),
        ],
    );
    scan.primary = Some(PathBuf::from("/A/X.app/Contents/MacOS/X"));
    scan
}

#[test]
fn bundle_lists_alert_members() {
    let scan = bundle();
    let want = "\
Suspicious  /A/X.app
  App, 5 files, 2 suspicious:
  Contents/Resources/a.icns
      download piped to a shell  +19
  Contents/Resources/b
      download piped to a shell  +19
  1 file with minor signals (--verbose lists them)
  2 files with no findings
  Full breakdown: navctl rules test /A/X.app";
    assert_eq!(scan_unit(&plain(&scan), false), want);
    let verbose = scan_unit(&plain(&scan), true);
    assert!(
        verbose.contains("  Contents/z.dat\n      installer package carries no signature  +6\n"),
        "{verbose}"
    );
    assert!(
        verbose.contains("    Contents/MacOS/X (main)\n"),
        "{verbose}"
    );
}

#[test]
fn clean_bundle_line() {
    let mut scan = bundle();
    scan.results.retain(|r| r.score == 0);
    assert_eq!(
        scan_unit(&plain(&scan), false),
        "No findings  /A/X.app (app, 2 files)"
    );
}

#[test]
fn budget_stop_bundle() {
    let mut scan = bundle();
    scan.results.retain(|r| r.score == 0);
    scan.budget = BudgetOutcome::Exhausted(BudgetLimit::Files.into());
    assert_eq!(
        scan_unit(&plain(&scan), false),
        "\
Not fully checked  /A/X.app
  App, 2 files
  2 files with no findings

Scan budget reached (max-files); more of /A/X.app was not scanned."
    );
}

#[test]
fn image_member_next() {
    let scan = target(
        "/i/Foo.dmg",
        TargetKind::Directory,
        vec![
            res("/i/Foo.dmg!/Volumes/V/inner.dmg", 0, vec![dmg_sig()]),
            res("/i/Foo.dmg!/Volumes/V/ok", 0, vec![]),
        ],
    );
    let report = ImageReport {
        scan,
        volumes: 1,
        gaps: Vec::new(),
        walk_time: std::time::Duration::ZERO,
        released: true,
    };
    let view = View {
        scan: &report.scan,
        image: Some(&report),
        walk: None,
        style: Style::PLAIN,
    };
    assert_eq!(
        scan_unit(&view, false),
        "\
Not fully checked  /i/Foo.dmg
  Disk image, 2 files, 1 not fully checked:
  Foo.dmg!/Volumes/V/inner.dmg
      disk image (UDIF) not inspected
      Mount it read-only and scan the volume.
  1 file with no findings"
    );
}

#[test]
fn hostile_names() {
    let scan = target(
        "/d",
        TargetKind::Directory,
        vec![res("/d/a\x1b[2K\rb.sh", 20, vec![pipe_sig(20)])],
    );
    let out = scan_folder(&styled(&scan), false);
    assert!(out.contains("a\u{FFFD}[2K\u{FFFD}b.sh"), "{out:?}");
    // Only our own colour codes: an open and a reset each for the
    // heading and the footer's text and command.
    assert_eq!(out.matches('\x1b').count(), 6, "{out:?}");
    assert!(!out.contains('\r'));
}

#[test]
fn plain_is_ascii() {
    let scan = folder();
    let out = scan_folder(&plain(&scan), true);
    assert!(!out.contains('\x1b') && out.is_ascii(), "{out}");
    let out = rules_test(&plain(&scan));
    assert!(!out.contains('\x1b') && out.is_ascii(), "{out}");
}

#[test]
fn rules_test_single_file() {
    let mut r = res(
            "/d/x.pkg",
            25,
            vec![
                sig(
                    "unsigned-installer-package",
                    6,
                    "installer package carries no signature",
                ),
                sig(
                    "installer-script-suspicious",
                    19,
                    "install script ./preinstall: matched 2 indicator(s): download piped to a shell; references curl (URL transfer tool)",
                ),
                zip_sig(),
            ],
        );
    r.coverage_gaps.push(CoverageGap::RuleNotApplicable {
        rule: "macho-loader-anomaly".into(),
    });
    let scan = target("/d/x.pkg", TargetKind::File, vec![r]);
    assert_eq!(
        rules_test(&plain(&scan)),
        "\
Suspicious  /d/x.pkg (not fully checked)
  Score 25 - completeness Partial

   +19  installer-script-suspicious
        install script ./preinstall: download piped to a shell
        references curl (URL transfer tool)
    +6  unsigned-installer-package
        installer package carries no signature
  Not inspected: ZIP-format file not fully inspected (setup.sh: encrypted member not inspected)
                 Extract it and scan the files.
  Not inspected: check couldn't run: macho-loader-anomaly"
    );
}

#[test]
fn rules_test_folder() {
    let scan = bundle();
    let out = rules_test(&plain(&scan));
    let want = "\
Suspicious  /A/X.app
  App, 5 files, main executable Contents/MacOS/X - worst score 19 - completeness Complete

  Contents/Resources/a.icns  Suspicious, score 19
     +19  suspicious-strings
          download piped to a shell
          references curl (URL transfer tool)

  Contents/Resources/b  Suspicious, score 19
     +19  suspicious-strings
          download piped to a shell
          references curl (URL transfer tool)

  Contents/z.dat  Minor signals, score 6
      +6  unsigned-installer-package
          installer package carries no signature

No findings (2): Contents/MacOS/X (main), Contents/Info.plist

The score is the worst file's, never a sum. Suspicious from 15; high risk from 45 with two kinds of evidence.";
    assert_eq!(out, want);
}

#[test]
fn rules_test_styled_headline() {
    let scan = bundle();
    let out = rules_test(&styled(&scan));
    assert!(out.starts_with("\x1b[1;33m▲ Suspicious\x1b[0m  /A/X.app\n\x1b[2m  App, 5 files"));
}

#[test]
fn clean_names_wrap() {
    let names: Vec<String> = (0..12).map(|i| format!("file-number-{i:02}.txt")).collect();
    let lines = wrapped("No findings (12): ", &names);
    assert!(lines.len() > 1);
    assert!(lines.iter().all(|l| width(l) <= WRAP), "{lines:?}");
    assert!(lines[1].starts_with("                  file-"), "{lines:?}");
    assert_eq!(lines.join(" ").matches("file-number-").count(), 12);
}

/// A newline and a bidi override in a name are written as bytes, so
/// `terminal_safe` leaves the command alone and it pastes to the same path.
#[test]
fn control_path_command() {
    let p = Path::new("/d/a\nb\u{202E}c.dmg");
    let got = command("scan", p);
    assert_eq!(got, "navctl scan $'/d/a\\x0ab\\xe2\\x80\\xaec.dmg'");
    assert_eq!(terminal_safe(&got), got);
    assert_eq!(shell_arg(Path::new("a'b\\c\u{7}")), "$'a\\'b\\\\c\\x07'");
    let scan = target(
        "/d",
        TargetKind::Directory,
        vec![res("/d/a\nb\u{202E}c.dmg", 0, vec![dmg_sig()])],
    );
    let out = scan_folder(&plain(&scan), false);
    assert!(
        out.contains("To check it, run: navctl scan $'/d/a\\x0ab\\xe2\\x80\\xaec.dmg'"),
        "{out}"
    );
}

/// `scan` can't open an encrypted image, so it is never offered.
#[test]
fn encrypted_image_row() {
    let enc = sig(
        UNINSPECTED_CONTAINER_ID,
        0,
        "disk image (encrypted) not inspected — unlock and mount it yourself, then scan the volume",
    );
    let scan = target(
        "/d",
        TargetKind::Directory,
        vec![res("/d/x.dmg", 0, vec![enc])],
    );
    let out = scan_folder(&plain(&scan), false);
    assert!(
        out.contains(
            "  x.dmg  disk image (encrypted) not inspected\n         \
                 Unlock and mount it yourself, then scan the volume."
        ),
        "{out}"
    );
    assert!(!out.contains("navctl scan"), "{out}");
}

/// A partly checked file with evidence leads with the finding and score.
#[test]
fn unchecked_row_score() {
    let mut r = res(
        "/d/x.zip",
        6,
        vec![
            sig(
                "unsigned-installer-package",
                6,
                "installer package carries no signature",
            ),
            zip_sig(),
        ],
    );
    r.recommendation = Recommendation::NoAction;
    let scan = target(
        "/d",
        TargetKind::Directory,
        vec![r, res("/d/y.zip", 0, vec![zip_sig()])],
    );
    let out = scan_folder(&plain(&scan), false);
    let want = "\
Scanned 2 files in /d

Not fully checked - 2 files
  x.zip  installer package carries no signature  6
         ZIP-format file not fully inspected (setup.sh: encrypted member not inspected)
         Extract it and scan the files.
  y.zip  ZIP-format file not fully inspected (setup.sh: encrypted member not inspected)
         Extract it and scan the files.

Every reason behind a score: navctl rules test <file>";
    assert_eq!(out, want);
}

/// A folder row whose only gap is a scoring rule's keeps that finding.
#[test]
fn unchecked_row_reason() {
    let mut r = res("/d/x.pkg", 8, vec![pipe_sig(8)]);
    r.completeness = ScanCompleteness::Partial;
    r.coverage_gaps = vec![CoverageGap::RuleIncomplete {
        rule: "suspicious-strings".into(),
    }];
    let mut z = res(
        "/d/z.bin",
        4,
        vec![sig("unsigned-binary", 4, "binary is not code-signed")],
    );
    z.completeness = ScanCompleteness::Partial;
    z.coverage_gaps = vec![CoverageGap::RuleNotApplicable {
        rule: "high-entropy-content".into(),
    }];
    let scan = target("/d", TargetKind::Directory, vec![r, z]);
    let out = scan_folder(&plain(&scan), false);
    let want = "\
Scanned 2 files in /d

Not fully checked - 2 files
  x.pkg  download piped to a shell  8  (didn't finish)
  z.bin  binary is not code-signed  4
         check couldn't run: high-entropy-content

Every reason behind a score: navctl rules test <file>";
    assert_eq!(out, want);
}

/// A rule with a finding and an unfinished gap says so on the finding.
#[test]
fn signal_gap_tag() {
    let mut r = res("/d/x.pkg", 25, vec![pipe_sig(25)]);
    r.completeness = ScanCompleteness::Partial;
    r.coverage_gaps = vec![CoverageGap::RuleIncomplete {
        rule: "suspicious-strings".into(),
    }];
    assert_eq!(
        one(r.clone()),
        "\
Suspicious  /d/x.pkg (not fully checked)
  download piped to a shell  +25  (didn't finish)
  Full breakdown: navctl rules test /d/x.pkg"
    );
    let scan = target("/d/x.pkg", TargetKind::File, vec![r]);
    let out = rules_test(&plain(&scan));
    assert!(
        out.contains("   +25  suspicious-strings  (didn't finish)\n"),
        "{out}"
    );
    assert!(!out.contains("Not inspected"), "{out}");
}

#[test]
fn clip_ellipsis() {
    assert_eq!(Style::PLAIN.clip("abcdefghij", 6), "abc...");
    assert_eq!(STYLED.clip("abcdefghij", 6), "abcde…");
    assert_eq!(Style::PLAIN.clip("abc", 6), "abc");
}

/// Mounted images, then mount gaps, then unmounted images grouped
/// by reason in walk order.
#[test]
fn walk_notes_grouped() {
    let walk = WalkImages {
        mounted: vec!["/d/a.dmg".into()],
        gaps: vec![("/d/a.dmg".into(), "volume 2 did not mount".into())],
        unmounted: vec![
            ("/d/b.dmg".into(), "cap".into()),
            ("/d/c.dmg".into(), "mount failed: x".into()),
            ("/d/e.dmg".into(), "cap".into()),
        ],
    };
    let notes = walk_notes(&walk, |p| display_relative(Path::new("/d"), p));
    assert_eq!(
        notes,
        [
            "1 disk image mounted and scanned: a.dmg",
            "Partial coverage: a.dmg: volume 2 did not mount",
            "2 disk images not mounted, cap: b.dmg, e.dmg",
            "1 disk image not mounted, mount failed: x: c.dmg",
        ]
    );
}

/// A walk's human notes name the mounted images, leave unmounted ones to
/// the per-file block, and word the link note for image volumes (#436).
#[test]
fn walk_human_notes() {
    let mut scan = target("/d", TargetKind::Directory, vec![]);
    scan.not_walked.links_outside = 2;
    scan.not_walked.links_and_special = 2;
    let walk = WalkImages {
        mounted: vec!["/d/a.dmg".into(), "/d/s/b.dmg".into()],
        gaps: Vec::new(),
        unmounted: vec![("/d/c.dmg".into(), "cap".into())],
    };
    let view = View {
        scan: &scan,
        image: None,
        walk: Some(&walk),
        style: Style::PLAIN,
    };
    assert_eq!(
        target_notes(&view, true),
        [
            "2 disk images mounted and scanned: a.dmg, s/b.dmg",
            "2 symlinks point outside /d or the disk image they are on, not followed.",
        ]
    );
}

/// An image inside a mounted image is not offered to `navctl scan`; an
/// unmounted one in the folder still is.
#[test]
fn walk_member_next() {
    let scan = target(
        "/d",
        TargetKind::Directory,
        vec![
            res("/d/a.dmg!inner.dmg", 0, vec![dmg_sig()]),
            res("/d/b.dmg", 0, vec![dmg_sig()]),
        ],
    );
    let walk = WalkImages {
        mounted: vec!["/d/a.dmg".into()],
        ..WalkImages::default()
    };
    let view = View {
        scan: &scan,
        image: None,
        walk: Some(&walk),
        style: Style::PLAIN,
    };
    let out = scan_folder(&view, false);
    assert!(out.contains("navctl scan /d/b.dmg"), "{out}");
    assert!(!out.contains("navctl scan /d/a.dmg"), "{out}");
}

#[test]
fn budget_lists_limits() {
    let mut scan = target("/tmp/root", TargetKind::Directory, Vec::new());
    assert_eq!(budget_warning(&scan, &scan.root), None);
    assert_eq!(budget_labels(&scan), Vec::<&str>::new());
    scan.budget = BudgetOutcome::Exhausted([BudgetLimit::TotalBytes, BudgetLimit::Files].into());
    assert_eq!(
        budget_warning(&scan, &scan.root).unwrap(),
        "navctl: partial coverage — scan budget reached (max-files, max-total-bytes); \
         more of /tmp/root was not scanned"
    );
    assert_eq!(budget_labels(&scan), ["max-files", "max-total-bytes"]);
}

#[test]
fn unreadable_lists_dirs() {
    let mut scan = target("/tmp/root", TargetKind::Directory, Vec::new());
    assert_eq!(unreadable_note(&scan), None);
    scan.unreadable = vec![PathBuf::from("/tmp/root/a"), PathBuf::from("/tmp/root/b")];
    assert_eq!(
        unreadable_note(&scan).unwrap(),
        "navctl: partial coverage — 2 director(ies) could not be read under /tmp/root: \
         /tmp/root/a, /tmp/root/b"
    );
}
