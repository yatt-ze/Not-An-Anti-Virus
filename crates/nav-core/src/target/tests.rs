use super::*;
use crate::model::CoverageGap;
use std::fs;

/// A throwaway directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        // Timestamps alone collide across threads (macOS clocks are µs).
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "nav-target-{tag}-{}-{}-{:?}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        TempDir(base)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn file_target_scans_as_itself() {
    let dir = TempDir::new("file");
    let f = dir.path().join("hello.txt");
    fs::write(&f, b"hello world").unwrap();

    let scan = scan_target(&f, false).unwrap();
    assert_eq!(scan.kind, TargetKind::File);
    assert_eq!(scan.results.len(), 1);
    assert_eq!(scan.results[0].path, f);
}

#[test]
fn directory_target_scans_each_file_sorted() {
    let dir = TempDir::new("dir");
    fs::write(dir.path().join("b.txt"), b"second").unwrap();
    fs::write(dir.path().join("a.txt"), b"first").unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("sub/c.txt"), b"nested").unwrap();

    let shallow = scan_target(dir.path(), false).unwrap();
    assert_eq!(shallow.kind, TargetKind::Directory);
    let names: Vec<_> = shallow
        .results
        .iter()
        .map(|r| r.path.file_name().unwrap().to_str().unwrap().to_string())
        .collect();
    assert_eq!(names, vec!["a.txt", "b.txt"]);

    let deep = scan_target(dir.path(), true).unwrap();
    assert_eq!(deep.results.len(), 3);
    assert!(deep.results.iter().any(|r| r.path.ends_with("sub/c.txt")));
}

/// A symlinked Info.plist is never scanned and two binaries leave no
/// guessed main, so the signer gap lands on the first member.
#[test]
fn symlinked_plist_gap() {
    let dir = TempDir::new("bundle-linkplist");
    let app = dir.path().join("Evil.app");
    fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    fs::write(app.join("Contents/MacOS/a"), b"#!/bin/sh\n").unwrap();
    fs::write(app.join("Contents/MacOS/b"), b"#!/bin/sh\n").unwrap();
    fs::write(dir.path().join("real.plist"), b"<plist><dict/></plist>").unwrap();
    std::os::unix::fs::symlink(
        dir.path().join("real.plist"),
        app.join("Contents/Info.plist"),
    )
    .unwrap();

    let scan = scan_target(&app, false).unwrap();
    assert_eq!(scan.primary, None);
    assert!(scan.results[0]
        .coverage_gaps
        .contains(&CoverageGap::RuleNotApplicable {
            rule: "bundle-signer-mismatch".into()
        }));
}

/// A >1 MiB Info.plist naming `real` is unread, so the guessed `Decoy`
/// main isn't judged: the plist's result is `Partial` with the signer gap.
#[test]
fn oversized_plist_gap() {
    let dir = TempDir::new("bundle-bigplist");
    let app = dir.path().join("Decoy.app");
    fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    fs::write(app.join("Contents/MacOS/Decoy"), b"#!/bin/sh\n").unwrap();
    fs::write(app.join("Contents/MacOS/real"), b"#!/bin/sh\n").unwrap();
    let plist = format!(
        "<?xml version=\"1.0\"?><plist><!--{}--><dict><key>CFBundleExecutable</key>\
         <string>real</string></dict></plist>",
        "x".repeat(1 << 20)
    );
    fs::write(app.join("Contents/Info.plist"), plist).unwrap();

    let scan = scan_target(&app, false).unwrap();
    assert_eq!(scan.primary, Some(app.join("Contents/MacOS/Decoy")));
    let r = scan
        .results
        .iter()
        .find(|r| r.path.ends_with("Contents/Info.plist"))
        .unwrap();
    assert_ne!(r.completeness, ScanCompleteness::Complete);
    assert!(r.coverage_gaps.contains(&CoverageGap::RuleNotApplicable {
        rule: "bundle-signer-mismatch".into()
    }));
}

#[test]
fn app_bundle_scores_every_member_except_a_plist_signature_manifest() {
    let dir = TempDir::new("bundle");
    let app = dir.path().join("Widget.app");
    fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    fs::create_dir_all(app.join("Contents/Resources")).unwrap();
    fs::create_dir_all(app.join("Contents/_CodeSignature")).unwrap();
    fs::write(app.join("Contents/Info.plist"), b"<plist/>").unwrap();
    fs::write(app.join("Contents/MacOS/Widget"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(
        app.join("Contents/Resources/Assets.car"),
        b"\x00\x01\x02car",
    )
    .unwrap();
    fs::write(app.join("Contents/Resources/helper.sh"), b"#!/bin/sh\n").unwrap();
    fs::write(
        app.join("Contents/_CodeSignature/CodeResources"),
        b"<?xml version=\"1.0\"?><plist/>",
    )
    .unwrap();

    // The `recursive` flag is irrelevant for a bundle — it always
    // traverses in full.
    let scan = scan_target(&app, false).unwrap();
    assert_eq!(scan.kind, TargetKind::Bundle);
    assert_eq!(scan.primary, Some(app.join("Contents/MacOS/Widget")));

    let scanned: Vec<_> = scan
        .results
        .iter()
        .map(|r| {
            r.path
                .strip_prefix(&app)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(
        scanned,
        vec![
            "Contents/Info.plist",
            "Contents/MacOS/Widget",
            "Contents/Resources/Assets.car",
            "Contents/Resources/helper.sh"
        ]
    );

    let skipped: Vec<_> = scan
        .skipped
        .iter()
        .map(|p| p.strip_prefix(&app).unwrap().to_str().unwrap().to_string())
        .collect();
    assert_eq!(skipped, vec!["Contents/_CodeSignature/CodeResources"]);

    assert!(scan.primary_result().is_some());
}

#[test]
fn non_plist_code_resources_is_scored() {
    let dir = TempDir::new("fake-manifest");
    let app = dir.path().join("Widget.app");
    fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    fs::create_dir_all(app.join("Contents/_CodeSignature")).unwrap();
    fs::write(app.join("Contents/MacOS/Widget"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(
        app.join("Contents/_CodeSignature/CodeResources"),
        b"#!/bin/sh\necho hi\n",
    )
    .unwrap();

    let scan = scan_target(&app, false).unwrap();
    assert!(scan.skipped.is_empty());
    assert!(scan
        .results
        .iter()
        .any(|r| r.path.ends_with("_CodeSignature/CodeResources")));
}

#[test]
fn bundle_under_an_lproj_ancestor_still_scores_its_members() {
    let dir = TempDir::new("lproj-ancestor");
    let app = dir.path().join("x.lproj/Widget.app");
    fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    fs::write(app.join("Contents/Info.plist"), b"<plist/>").unwrap();
    fs::write(app.join("Contents/MacOS/Widget"), b"#!/bin/sh\necho hi\n").unwrap();

    let scan = scan_target(&app, false).unwrap();
    assert_eq!(scan.kind, TargetKind::Bundle);
    assert_eq!(scan.results.len(), 2);
    assert!(scan.skipped.is_empty());
    assert!(scan
        .results
        .iter()
        .any(|r| r.path.ends_with("Contents/MacOS/Widget")));
}

#[test]
fn missing_target_is_an_io_error_not_a_clean_verdict() {
    let dir = TempDir::new("missing");
    let err = scan_target(&dir.path().join("nope"), false).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
}

#[test]
fn default_budget_leaves_a_small_target_complete() {
    let dir = TempDir::new("budget-ok");
    fs::write(dir.path().join("a.txt"), b"a").unwrap();
    fs::write(dir.path().join("b.txt"), b"b").unwrap();
    let scan = scan_target(dir.path(), true).unwrap();
    assert_eq!(scan.budget, BudgetOutcome::Within);
    assert!(scan.coverage_complete());
}

#[test]
fn file_count_ceiling_marks_the_target_partial() {
    let dir = TempDir::new("budget-files");
    for i in 0..5 {
        fs::write(dir.path().join(format!("f{i}.txt")), b"x").unwrap();
    }
    let budget = ScanBudget {
        max_files: 2,
        ..ScanBudget::default()
    };
    let scan = scan_target_with_budget(dir.path(), true, &budget).unwrap();
    assert_eq!(scan.results.len(), 2);
    assert_eq!(
        scan.budget,
        BudgetOutcome::Exhausted(BudgetLimit::Files.into())
    );
    assert!(!scan.coverage_complete());
}

#[test]
fn depth_ceiling_marks_the_target_partial_and_stops_descent() {
    let dir = TempDir::new("budget-depth");
    fs::write(dir.path().join("top.txt"), b"t").unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("sub/deep.txt"), b"d").unwrap();

    let budget = ScanBudget {
        max_depth: 0,
        ..ScanBudget::default()
    };
    let scan = scan_target_with_budget(dir.path(), true, &budget).unwrap();
    // Only the top-level file is scored; the depth-1 file is out of budget.
    assert!(scan.results.iter().any(|r| r.path.ends_with("top.txt")));
    assert!(!scan
        .results
        .iter()
        .any(|r| r.path.ends_with("sub/deep.txt")));
    assert_eq!(
        scan.budget,
        BudgetOutcome::Exhausted(BudgetLimit::Depth.into())
    );
}

fn bytes_read_scanning(path: &Path) -> u64 {
    let ctx = ScanContext::load(path);
    scan_context(&ctx, &default_ruleset());
    ctx.bytes_read()
}

/// A Mach-O whose `__text` runs past the 8 MiB prefix is read once past
/// it (strings and entropy share one stream, #53); the budget is charged
/// the bytes actually read, so a second file that no longer fits is not
/// started.
#[test]
fn total_bytes_charges_bytes_read() {
    const MIB: usize = 1024 * 1024;
    let payload: Vec<u8> = (0..12 * MIB).map(|i| (i % 251) as u8).collect();
    let (image, _) = crate::macho::tests_support::synth_macho_64(&payload);
    let dir = TempDir::new("budget-reread");
    fs::write(dir.path().join("a"), &image).unwrap();
    fs::write(dir.path().join("b"), &image).unwrap();

    let len = image.len() as u64;
    let read = bytes_read_scanning(&dir.path().join("a"));
    assert!((len..len + MIB as u64).contains(&read), "{read}");

    // The second file's length no longer fits what the first left.
    let budget = ScanBudget {
        max_total_bytes: len + MIB as u64,
        ..ScanBudget::default()
    };
    let scan = scan_target_with_budget(dir.path(), true, &budget).unwrap();
    assert_eq!(scan.results.len(), 1);
    assert_eq!(
        scan.budget,
        BudgetOutcome::Exhausted(BudgetLimit::TotalBytes.into())
    );
    assert!(
        (len..=budget.max_total_bytes).contains(&scan.bytes_used),
        "{}",
        scan.bytes_used
    );
}

/// The files under `dir` scanned within `budget`: results, limit, spent.
fn scan_dir_within(
    dir: &Path,
    max_total_bytes: u64,
) -> (Vec<ScanResult>, Option<BudgetLimit>, u64) {
    let budget = ScanBudget {
        max_total_bytes,
        ..ScanBudget::default()
    };
    let anchor = Arc::new(ScanRoot::open(dir).unwrap());
    let walk = collect_files(&anchor, dir, true, &budget).unwrap();
    scan_within_bytes(&anchor, dir, &walk.files, &budget, &[])
}

/// A file whose reads would pass the budget is cut at it: the reads
/// it can't afford are refused, so the total never exceeds the budget
/// and the file is not reported complete (§11.12, #104).
#[test]
fn a_file_is_cut_at_its_allowance_and_the_total_never_exceeds_the_budget() {
    const MIB: usize = 1024 * 1024;
    let payload: Vec<u8> = (0..12 * MIB).map(|i| (i % 251) as u8).collect();
    let (image, _) = crate::macho::tests_support::synth_macho_64(&payload);
    let dir = TempDir::new("budget-allowance");
    fs::write(dir.path().join("a"), &image).unwrap();
    fs::write(dir.path().join("b"), b"#!/bin/sh\necho hi\n").unwrap();
    let len = image.len() as u64;
    let read = bytes_read_scanning(&dir.path().join("a"));
    assert!(read >= len);

    for max in [100, MIB as u64, len - MIB as u64, read - 1] {
        let (results, limit, spent) = scan_dir_within(dir.path(), max);
        assert!(spent <= max, "{spent} > {max}");
        assert_eq!(limit, Some(BudgetLimit::TotalBytes), "{max}");
        assert_ne!(results[0].completeness, ScanCompleteness::Complete);
        assert!(results[0]
            .coverage_gaps
            .contains(&crate::model::CoverageGap::ByteBudget));
    }
}

/// With room for the tool's whole-file read gone, `codesign` is not run:
/// its rules report not-applicable and the target the byte budget.
#[test]
fn a_tool_is_not_run_once_the_allowance_cannot_cover_the_file() {
    let (image, _) = crate::macho::tests_support::synth_macho_64(b"code");
    let dir = TempDir::new("budget-tool");
    fs::write(dir.path().join("a"), &image).unwrap();
    let len = image.len() as u64;
    let skipped = |r: &ScanResult| {
        r.coverage_gaps
            .contains(&crate::model::CoverageGap::RuleNotApplicable {
                rule: "unsigned-binary".to_string(),
            })
    };

    let (results, limit, spent) = scan_dir_within(dir.path(), len + len / 2);
    assert!(spent <= len + len / 2);
    assert_eq!(limit, Some(BudgetLimit::TotalBytes));
    assert!(skipped(&results[0]));
    assert_ne!(results[0].completeness, ScanCompleteness::Complete);
    assert!(results[0]
        .coverage_gaps
        .contains(&crate::model::CoverageGap::ByteBudget));

    let (results, limit, _) = scan_dir_within(dir.path(), 4 * len);
    assert_eq!(limit, None);
    assert!(!results[0]
        .coverage_gaps
        .contains(&crate::model::CoverageGap::ByteBudget));
    // Off macOS the tool never runs, so the rule is not applicable anyway.
    #[cfg(target_os = "macos")]
    assert!(!skipped(&results[0]));
    let _ = results;
}

/// Zips small on disk whose members inflate far past their size stop the
/// target at `TotalBytes` once the decoded bytes add up (#166).
#[test]
fn total_bytes_charges_decoded_container_bytes() {
    use crate::zip::tests_support::{plain, Spec};
    const MIB: usize = 1024 * 1024;
    let zip = plain(&[Spec::run("a.txt", b'a', MIB)]);
    assert!(zip.len() < 64 * 1024, "{}", zip.len());
    let dir = TempDir::new("budget-decoded");
    for name in ["a.zip", "b.zip", "c.zip", "d.zip"] {
        fs::write(dir.path().join(name), &zip).unwrap();
    }
    let ctx = ScanContext::load(&dir.path().join("a.zip"));
    scan_context(&ctx, &default_ruleset());
    assert_eq!(ctx.decoded_bytes(), MIB as u64);
    assert_eq!(ctx.bytes_read(), zip.len() as u64);

    let max = 5 * MIB as u64 / 2;
    let (results, limit, spent) = scan_dir_within(dir.path(), max);
    assert!(spent <= max, "{spent} > {max}");
    assert_eq!(limit, Some(BudgetLimit::TotalBytes));
    assert!(results.len() >= 3, "{}", results.len());
    // The third zip's decode is cut at its allowance, not finished.
    assert_ne!(results[2].completeness, ScanCompleteness::Complete);
}

/// A plain file decodes nothing: it is charged its reads alone.
#[test]
fn a_plain_file_is_charged_only_its_reads() {
    let dir = TempDir::new("budget-plain");
    let path = dir.path().join("a.sh");
    let script = b"#!/bin/sh\necho hi\n";
    fs::write(&path, script).unwrap();
    let ctx = ScanContext::load(&path);
    scan_context(&ctx, &default_ruleset());
    assert_eq!(ctx.decoded_bytes(), 0);
    assert_eq!(ctx.bytes_read(), script.len() as u64);
}

/// A non-Mach-O file over `MAX_STREAM_BYTES` is read only in its prefix:
/// too big for suspicious-strings to stream, so it is charged that, not
/// its length.
#[test]
fn a_large_non_macho_file_is_charged_only_what_was_read() {
    let dir = TempDir::new("budget-large-blob");
    let big = dir.path().join("a.bin");
    fs::File::create(&big)
        .unwrap()
        .set_len(MAX_STREAM_BYTES + 4096)
        .unwrap();
    let read = bytes_read_scanning(&big);
    assert!(read < 16 * 1024 * 1024, "{read}");
}

/// The walk stops at `max_files` and scoring then stops at the byte
/// limit: both are reported (§11.12).
#[test]
fn files_and_bytes_reported() {
    let dir = TempDir::new("budget-both");
    for name in ["a.bin", "b.bin", "c.bin"] {
        fs::write(dir.path().join(name), vec![0u8; 4096]).unwrap();
    }
    let budget = ScanBudget {
        max_files: 2,
        max_total_bytes: 100,
        ..ScanBudget::default()
    };
    let scan = scan_target_with_budget(dir.path(), true, &budget).unwrap();
    assert_eq!(scan.results.len(), 1);
    assert_eq!(
        scan.budget,
        BudgetOutcome::Exhausted([BudgetLimit::Files, BudgetLimit::TotalBytes].into())
    );
}

/// A subdirectory past `max_depth` and a later `max_files` stop are both
/// reported: the file stop doesn't overwrite the depth one.
#[test]
fn depth_and_files_reported() {
    let dir = TempDir::new("budget-depth-files");
    fs::create_dir(dir.path().join("a")).unwrap();
    fs::write(dir.path().join("a/deep.txt"), b"d").unwrap();
    for name in ["b.txt", "c.txt", "d.txt"] {
        fs::write(dir.path().join(name), b"x").unwrap();
    }
    let budget = ScanBudget {
        max_files: 2,
        max_depth: 0,
        ..ScanBudget::default()
    };
    let scan = scan_target_with_budget(dir.path(), true, &budget).unwrap();
    assert_eq!(scan.results.len(), 2);
    assert_eq!(
        scan.budget,
        BudgetOutcome::Exhausted([BudgetLimit::Files, BudgetLimit::Depth].into())
    );
}

/// Every limit hit is reported, collection-time and byte alike.
#[test]
fn every_limit_is_reported() {
    for fixed in [BudgetLimit::Depth, BudgetLimit::Entries] {
        let both = outcome(fixed.into(), Some(BudgetLimit::TotalBytes));
        assert_eq!(
            both,
            BudgetOutcome::Exhausted([fixed, BudgetLimit::TotalBytes].into())
        );
    }
    assert_eq!(
        outcome(BudgetLimits::default(), None),
        BudgetOutcome::Within
    );
}

#[test]
fn limits_iterate_in_order() {
    let set: BudgetLimits = [BudgetLimit::Entries, BudgetLimit::Files].into();
    assert_eq!(
        set.iter().collect::<Vec<_>>(),
        [BudgetLimit::Files, BudgetLimit::Entries]
    );
    assert!(!set.contains(BudgetLimit::Depth));
}

#[test]
fn total_bytes_ceiling_still_scans_the_first_file() {
    let dir = TempDir::new("budget-bytes");
    fs::write(dir.path().join("a.bin"), vec![0u8; 4096]).unwrap();
    fs::write(dir.path().join("b.bin"), vec![0u8; 4096]).unwrap();
    // A cap below one file's size: the first file always gets through, the
    // second trips the ceiling.
    let budget = ScanBudget {
        max_total_bytes: 100,
        ..ScanBudget::default()
    };
    let scan = scan_target_with_budget(dir.path(), true, &budget).unwrap();
    assert_eq!(scan.results.len(), 1);
    assert_eq!(
        scan.budget,
        BudgetOutcome::Exhausted(BudgetLimit::TotalBytes.into())
    );
}

#[test]
fn empty_directory_breadth_is_bounded_by_the_entry_budget() {
    let dir = TempDir::new("budget-entries");
    // No files at all — just empty subdirectories, which score no files
    // and read no bytes, so only the entry ceiling can bound them.
    for i in 0..10 {
        fs::create_dir(dir.path().join(format!("d{i}"))).unwrap();
    }
    let budget = ScanBudget {
        max_entries: 3,
        ..ScanBudget::default()
    };
    let scan = scan_target_with_budget(dir.path(), true, &budget).unwrap();
    assert!(scan.results.is_empty());
    assert_eq!(
        scan.budget,
        BudgetOutcome::Exhausted(BudgetLimit::Entries.into())
    );
    assert!(!scan.coverage_complete());
}

#[test]
fn directory_symlinks_are_not_followed() {
    let dir = TempDir::new("symlink");
    fs::create_dir(dir.path().join("real")).unwrap();
    fs::write(dir.path().join("real/x.txt"), b"x").unwrap();

    std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();
    let scan = scan_target(dir.path(), true).unwrap();
    // "real/x.txt" once, not also via "link/x.txt".
    assert_eq!(scan.results.len(), 1);
    assert_eq!(scan.not_walked.links_and_special, 1);
    assert_eq!(scan.not_walked.links_outside, 0);
    assert!(scan.coverage_complete());
}

/// A link that points outside the target is counted apart (#159),
/// dangling or not; a dangling link that stays inside is not.
#[test]
fn counts_links_outside() {
    use std::os::unix::fs::symlink;
    let outside = TempDir::new("outside");
    fs::write(outside.path().join("evil.sh"), b"x").unwrap();
    let dir = TempDir::new("links");
    fs::write(dir.path().join("a.txt"), b"x").unwrap();
    symlink("a.txt", dir.path().join("inside")).unwrap();
    symlink(outside.path().join("evil.sh"), dir.path().join("out")).unwrap();
    symlink("missing", dir.path().join("dangling")).unwrap();
    symlink(outside.path().join("gone"), dir.path().join("dangling-out")).unwrap();
    symlink("../../nowhere", dir.path().join("dangling-up")).unwrap();

    let scan = scan_target(dir.path(), false).unwrap();
    assert_eq!(scan.not_walked.links_and_special, 5);
    assert_eq!(scan.not_walked.links_outside, 3);
}

/// Without `recursive`, subdirectories are counted, not silently
/// dropped, and the target is still complete (#159).
#[test]
fn counts_skipped_subdirs() {
    let dir = TempDir::new("nonrecursive");
    fs::write(dir.path().join("readme.txt"), b"x").unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("sub/evil.sh"), b"x").unwrap();
    fs::create_dir(dir.path().join("sub2")).unwrap();

    let scan = scan_target(dir.path(), false).unwrap();
    assert_eq!(scan.results.len(), 1);
    assert_eq!(scan.not_walked.subdirs, 2);
    assert!(scan.coverage_complete());

    let scan = scan_target(dir.path(), true).unwrap();
    assert_eq!(scan.results.len(), 2);
    assert_eq!(scan.not_walked, NotWalked::default());
}

/// A `chmod 000` subdirectory is recorded, not fatal: the rest of the
/// target still scans and the target is reported partial (§11.8/§11.12).
#[test]
fn unreadable_subdirectory_is_recorded_and_traversal_continues() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("unreadable");
    fs::write(dir.path().join("readable.txt"), b"ok").unwrap();
    let locked = dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("inside.txt"), b"hidden").unwrap();

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

    // Some environments (root, certain CI containers) ignore directory
    // permission bits — skip rather than assert a bogus failure.
    if fs::read_dir(&locked).is_ok() {
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    let scan = scan_target(dir.path(), true);

    // Always restore permissions before the TempDir drops, regardless of
    // the outcome above, so cleanup can recurse into `locked`.
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();

    let scan = scan.unwrap();
    assert!(scan
        .results
        .iter()
        .any(|r| r.path.ends_with("readable.txt")));
    assert_eq!(scan.unreadable, vec![locked]);
    assert!(!scan.coverage_complete());
}

const DROPPER: &[u8] = include_bytes!("../../fixtures/suspicious/dropper.sh");

/// Walk `root`, run `swap` between the walk and the scan, then scan.
fn scan_after(root: &Path, swap: impl FnOnce()) -> Vec<ScanResult> {
    let budget = ScanBudget::default();
    let anchor = Arc::new(ScanRoot::open(root).unwrap());
    let walk = collect_files(&anchor, root, true, &budget).unwrap();
    swap();
    scan_within_bytes(&anchor, root, &walk.files, &budget, &[]).0
}

/// The listed path's result: unreadable, and nothing from outside.
fn assert_gap(results: &[ScanResult], name: &str) {
    let r = results.iter().find(|r| r.path.ends_with(name)).unwrap();
    assert!(r.coverage_gaps.contains(&CoverageGap::Unreadable), "{r:?}");
    assert_ne!(r.completeness, ScanCompleteness::Complete);
    assert_eq!(r.recommendation, Recommendation::NoAction);
    assert!(r.signals.iter().all(|s| s.weight == 0), "{r:?}");
}

/// A collected file swapped to a symlink before it is opened is a gap,
/// not a read of the link's target (§11.7, §11.8).
#[test]
fn swapped_leaf_is_gap() {
    let (root, outside) = (TempDir::new("leaf-root"), TempDir::new("leaf-out"));
    fs::write(root.path().join("note.sh"), b"echo hi\n").unwrap();
    fs::write(outside.path().join("secret.sh"), DROPPER).unwrap();
    let results = scan_after(root.path(), || {
        let note = root.path().join("note.sh");
        fs::remove_file(&note).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.sh"), note).unwrap();
    });
    assert_gap(&results, "note.sh");
}

/// A parent directory swapped to a symlink is a gap the same way.
#[test]
fn swapped_parent_is_gap() {
    let (root, outside) = (TempDir::new("parent-root"), TempDir::new("parent-out"));
    fs::create_dir(root.path().join("sub")).unwrap();
    fs::write(root.path().join("sub/note.sh"), b"echo hi\n").unwrap();
    fs::write(outside.path().join("note.sh"), DROPPER).unwrap();
    let results = scan_after(root.path(), || {
        let sub = root.path().join("sub");
        fs::rename(&sub, root.path().join("aside")).unwrap();
        std::os::unix::fs::symlink(outside.path(), sub).unwrap();
    });
    assert_gap(&results, "sub/note.sh");
}

/// A subdirectory swapped to a symlink after its parent is listed but
/// before it is listed is unreadable; no outside name is collected (§11.7).
#[test]
fn swapped_dir_not_listed() {
    let (root, outside) = (TempDir::new("list-root"), TempDir::new("list-out"));
    fs::create_dir(root.path().join("sub")).unwrap();
    fs::write(root.path().join("sub/note.sh"), b"echo hi\n").unwrap();
    fs::write(outside.path().join("outside-only.sh"), DROPPER).unwrap();
    let anchor = ScanRoot::open(root.path()).unwrap();
    let sub = root.path().join("sub");
    let walk = walk_files(&anchor, root.path(), true, &ScanBudget::default(), |rel| {
        if rel.as_os_str().is_empty() {
            fs::rename(&sub, root.path().join("aside")).unwrap();
            std::os::unix::fs::symlink(outside.path(), &sub).unwrap();
        }
    })
    .unwrap();
    assert!(walk.files.is_empty(), "{:?}", walk.files);
    assert_eq!(walk.unreadable, vec![sub]);
}

/// A target named through a symlink, and a hard link inside it, scan in
/// full: only components beneath the resolved root are refused.
#[test]
fn linked_root_scans_fully() {
    let (real, links) = (TempDir::new("linked-real"), TempDir::new("linked-via"));
    fs::create_dir_all(real.path().join("a/b")).unwrap();
    fs::write(real.path().join("a/b/drop.sh"), DROPPER).unwrap();
    fs::write(real.path().join("plain.txt"), b"hello\n").unwrap();
    fs::hard_link(real.path().join("a/b/drop.sh"), real.path().join("hard.sh")).unwrap();
    let via = links.path().join("root");
    std::os::unix::fs::symlink(real.path(), &via).unwrap();
    let scan = scan_target(&via, true).unwrap();
    assert!(scan.coverage_complete());
    assert_eq!(scan.results.len(), 3);
    for r in &scan.results {
        assert!(r.path.starts_with(&via), "{r:?}");
        assert!(!r.coverage_gaps.contains(&CoverageGap::Unreadable), "{r:?}");
    }
    for name in ["drop.sh", "hard.sh"] {
        let r = scan
            .results
            .iter()
            .find(|r| r.path.ends_with(name))
            .unwrap();
        assert_ne!(r.recommendation, Recommendation::NoAction, "{r:?}");
    }
}

/// Only a regular Mach-O directly in a volume root fires, in any volume
/// of a numbered image; the same file deeper, or as a link, does not.
#[test]
fn volume_root_files() {
    const MACHO: &[u8] = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01\x03\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    let dir = TempDir::new("volume-root");
    let volumes: Vec<PathBuf> = ["a", "b"].iter().map(|v| dir.path().join(v)).collect();
    for v in &volumes {
        fs::create_dir_all(v.join("bin")).unwrap();
        fs::write(v.join("bin/tool"), MACHO).unwrap();
    }
    fs::write(volumes[0].join("loose"), MACHO).unwrap();
    fs::write(volumes[1].join("second"), MACHO).unwrap();
    fs::write(volumes[1].join("notes.txt"), b"text").unwrap();
    std::os::unix::fs::symlink(volumes[0].join("loose"), volumes[1].join("alias")).unwrap();

    let fired = |scan: &TargetScan| -> Vec<String> {
        let mut names: Vec<String> = scan
            .results
            .iter()
            .filter(|r| {
                r.signals
                    .iter()
                    .any(|s| s.id == "disk-image-root-executable")
            })
            .map(|r| {
                r.path
                    .strip_prefix(dir.path())
                    .unwrap()
                    .display()
                    .to_string()
            })
            .collect();
        names.sort();
        names
    };
    let scan = scan_volumes(dir.path(), &volumes, &ScanBudget::default()).unwrap();
    assert_eq!(fired(&scan), ["a/loose", "b/second"]);

    // Without volume roots, the same tree gives no signal.
    let plain = scan_target(dir.path(), true).unwrap();
    assert!(fired(&plain).is_empty());
}
