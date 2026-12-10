use super::*;
use crate::context::ScanContext;
use std::path::PathBuf;

fn dv(flags: &str, team: &str) -> String {
    format!(
        "Executable=/x\nCodeDirectory v=20500 size=1 flags={flags} hashes=1\nTeamIdentifier={team}\n"
    )
}

#[test]
fn team_identifier_is_one_well_formed_line() {
    let ok = dv("0x10000(runtime)", "ABCDE12345");
    assert_eq!(team_identifier(&ok).as_deref(), Some("ABCDE12345"));
    assert_eq!(team_identifier(&dv("0x0(none)", "not set")), None);
    let forged = format!("{ok}TeamIdentifier=ZZZZZ99999\n");
    assert_eq!(team_identifier(&forged), None);
}

#[test]
fn summary_reads_cached_report_only() {
    let c = ctx("a", b"x");
    assert_eq!(signing_summary(&c), None);
    let report = dv("0x10000(runtime)", "ABCDE12345");
    c.codesign_dv_cache.set(Some((true, report))).unwrap();
    c.signer_check_cache
        .set(Some((Some(0), String::new())))
        .unwrap();
    let s = signing_summary(&c).unwrap();
    assert_eq!(s.kind, SigningKind::Signed);
    assert_eq!(s.team_id.as_deref(), Some("ABCDE12345"));
    assert!(s.hardened);

    let c = ctx("b", b"x");
    c.codesign_dv_cache
        .set(Some((true, dv("0x2(adhoc)", "not set"))))
        .unwrap();
    let s = signing_summary(&c).unwrap();
    assert_eq!(s.kind, SigningKind::AdHoc);
    assert!(!s.hardened);

    let c = ctx("c", b"x");
    c.codesign_dv_cache
        .set(Some((true, dv("0x0(none)", "not set"))))
        .unwrap();
    c.signer_check_cache
        .set(Some((Some(3), String::new())))
        .unwrap();
    assert_eq!(signing_summary(&c).unwrap().kind, SigningKind::SelfSigned);
}

/// A Team ID is trusted only after the anchor check passed (#378): a
/// broken self-signed signature exits 1, not 3.
#[test]
fn broken_signature_team_untrusted() {
    let c = ctx("s1", b"x");
    c.codesign_dv_cache
        .set(Some((true, dv("0x0(none)", "MXGJJ98X76"))))
        .unwrap();
    let verify = "/x/B.app/Contents/MacOS/B: invalid Info.plist (plist or signature have been modified)\nIn architecture: arm64\n";
    c.signer_check_cache
        .set(Some((Some(1), verify.to_string())))
        .unwrap();
    let s = signing_summary(&c).unwrap();
    assert_eq!(s.kind, SigningKind::Invalid);
    assert_eq!(s.team_id, None);
}

/// An unsigned slice, an unclassified failure, or no signer check at all
/// leaves the Team ID unknown (#378).
#[test]
fn unchecked_anchor_team_unknown() {
    let unsigned = "/x/B: code object is not signed at all\n".to_string();
    for check in [
        None,
        Some((Some(1), unsigned)),
        Some((Some(2), String::new())),
    ] {
        let c = ctx("s2", b"x");
        c.codesign_dv_cache
            .set(Some((true, dv("0x0(none)", "MXGJJ98X76"))))
            .unwrap();
        if let Some(check) = check {
            c.signer_check_cache.set(Some(check)).unwrap();
        }
        let s = signing_summary(&c).unwrap();
        assert_eq!((s.kind, s.team_id), (SigningKind::Signed, None));
    }
}

/// A skipped anchor check is unknown, not "not verified": the rule keeps
/// its undemoted weight but is marked incomplete (§11.12, #104).
#[test]
fn a_skipped_anchor_check_marks_the_rule_incomplete() {
    let path = crate::test_support::write_temp_file("anchor-skip", &[7u8; 1000]);
    let ctx = ScanContext::load_if(&path, 1500, |_| true).unwrap();
    let _ = std::fs::remove_file(&path);
    // A warm cache must not bypass the allowance check (#106).
    ctx.strict_anchor_cache.set(Some(0)).unwrap();
    assert_eq!(apple_anchor_check(&ctx), AnchorCheck::Skipped);
    assert!(!verifies_apple_anchor(&ctx, "some-rule"));
    assert!(ctx.marked_incomplete("some-rule"));
    assert!(ctx.allowance_hit());

    let embedded = ScanContext::from_embedded_bytes("x!y", vec![1], false);
    assert!(!verifies_apple_anchor(&embedded, "some-rule"));
    assert!(!embedded.marked_incomplete("some-rule"));
}

fn ctx(name: &str, body: &[u8]) -> ScanContext {
    ScanContext {
        path: PathBuf::from(name),
        content: Some(body.to_vec()),
        file_len: Some(body.len() as u64),
        ..Default::default()
    }
}

fn truncated_ctx(name: &str, body: &[u8]) -> ScanContext {
    ScanContext {
        truncated: true,
        ..ctx(name, body)
    }
}

/// All seven rules' verdicts come from `codesign`/`spctl` on the whole
/// file, not the truncated prefix — see the module-level doc comments.
#[test]
fn all_codesign_rules_cover_truncation_on_a_truncated_macho_context() {
    let c = truncated_ctx("app", b"\xfe\xed\xfa\xcf");
    assert!(UnsignedBinaryRule.covers_truncation(&c));
    assert!(AdHocSignedRule.covers_truncation(&c));
    assert!(UnanchoredIdentityRule.covers_truncation(&c));
    assert!(InvalidSignatureRule.covers_truncation(&c));
    assert!(RevokedSignatureRule.covers_truncation(&c));
    assert!(UnnotarizedSignedRule.covers_truncation(&c));
    assert!(NotarizedRule.covers_truncation(&c));
}

/// Without the Mach-O gate this rule fired on every non-binary file
/// scanned, adding a permanent +4.
#[test]
fn things_that_are_not_code_objects_are_not_unsigned_binaries() {
    let cases: [(&str, &[u8]); 5] = [
        ("readme.txt", b"just some notes\n"),
        ("build.sh", b"#!/bin/sh\ncargo build\n"),
        ("archive.tar.gz", b"\x1f\x8b\x08\x00\x00\x00\x00\x00"),
        ("installer.pkg", b"xar!\x00\x1c\x00\x01"),
        ("empty", b""),
    ];
    for (name, body) in cases {
        assert!(
            matches!(UnsignedBinaryRule.evaluate(&ctx(name, body)), Ok(None)),
            "{name} is not a code object and must not be reported as an unsigned binary"
        );
    }
}

/// A >8 MiB file with a `CAFEBABE` header whose sole arch-table entry
/// points past the 8 MiB prefix at bytes that aren't a thin Mach-O
/// magic: `ctx.macho()` reads the real offset and correctly says this
/// isn't Mach-O, so none of the seven rules should even ask `codesign`
/// (§5.2, #45).
#[test]
fn codesign_rules_do_not_treat_an_out_of_bounds_fat_offset_as_macho() {
    use crate::context::MAX_CONTENT_BYTES;
    use crate::test_support::{sparse_temp_file, write_at};

    let total_len = MAX_CONTENT_BYTES as u64 + 4096;
    let path = sparse_temp_file("codesign-oob-fat-offset", total_len);

    let bogus_offset = (MAX_CONTENT_BYTES + 2048) as u32;
    let mut header = Vec::new();
    header.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    header.extend_from_slice(&1u32.to_be_bytes()); // nfat_arch = 1
    header.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
    header.extend_from_slice(&0u32.to_be_bytes()); // cpusubtype
    header.extend_from_slice(&bogus_offset.to_be_bytes()); // offset
    header.extend_from_slice(&4096u32.to_be_bytes()); // size
    header.extend_from_slice(&0u32.to_be_bytes()); // align
    write_at(&path, 0, &header);
    write_at(&path, bogus_offset as u64, b"not a mach-o slice at all");

    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);
    assert!(
        !ctx.macho().is_macho,
        "the arch table's offset, read for real, doesn't point at a thin magic"
    );

    assert!(matches!(UnsignedBinaryRule.evaluate(&ctx), Ok(None)));
    assert!(matches!(AdHocSignedRule.evaluate(&ctx), Ok(None)));
    assert!(matches!(UnanchoredIdentityRule.evaluate(&ctx), Ok(None)));
    assert!(matches!(InvalidSignatureRule.evaluate(&ctx), Ok(None)));
    assert!(matches!(RevokedSignatureRule.evaluate(&ctx), Ok(None)));
    assert!(matches!(UnnotarizedSignedRule.evaluate(&ctx), Ok(None)));
    assert!(matches!(NotarizedRule.evaluate(&ctx), Ok(None)));

    let _ = std::fs::remove_file(&path);
}

/// Content lifted out of a container has no file to ask about.
#[test]
fn embedded_content_is_not_applicable() {
    let c = ScanContext::from_embedded_bytes(
        "installer.pkg!Scripts/preinstall",
        b"#!/bin/sh\nexit 0\n".to_vec(),
        false,
    );
    assert!(matches!(
        UnsignedBinaryRule.evaluate(&c),
        Err(RuleOutcome::NotApplicable)
    ));
    assert!(matches!(
        UnanchoredIdentityRule.evaluate(&c),
        Err(RuleOutcome::NotApplicable)
    ));
    assert!(matches!(
        InvalidSignatureRule.evaluate(&c),
        Err(RuleOutcome::NotApplicable)
    ));
}

#[test]
fn classify_dv_unsigned() {
    let stderr = "/tmp/x: code object is not signed at all\n";
    assert_eq!(classify_dv(false, stderr), Ok(DvStatus::Unsigned));
}

#[test]
fn classify_dv_other_failure_is_not_applicable() {
    let stderr = "codesign: /tmp/x: no such file\n";
    assert_eq!(classify_dv(false, stderr), Err(RuleOutcome::NotApplicable));
}

#[test]
fn classify_dv_real_identity() {
    let stderr = "Executable=/tmp/x\n\
         CodeDirectory v=20400 size=... flags=0x10000(runtime) hashes=...\n\
         Authority=Developer ID Application: Example Corp (TEAMID1234)\n\
         Authority=Developer ID Certification Authority\n\
         Authority=Apple Root CA\n";
    assert_eq!(classify_dv(true, stderr), Ok(DvStatus::Signed));
}

#[test]
fn classify_dv_manual_adhoc() {
    // `codesign -s -` after the fact: no linker-signed flag.
    let stderr = "Executable=/tmp/x\n\
         CodeDirectory v=20400 size=... flags=0x2(adhoc) hashes=...\n\
         Signature=adhoc\n";
    assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocManual));
}

/// Same gate as `unsigned-binary` — a non-code-object is never ad-hoc.
#[test]
fn things_that_are_not_code_objects_are_not_adhoc_signed() {
    assert!(matches!(
        AdHocSignedRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
        Ok(None)
    ));
}

#[test]
fn things_that_are_not_code_objects_are_not_unanchored() {
    assert!(matches!(
        UnanchoredIdentityRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
        Ok(None)
    ));
}

/// The two anchor checks ask different questions; don't unify the flags.
#[test]
fn anchor_flag_sets_differ_as_intended() {
    assert!(STRICT_ANCHOR_FLAGS.contains(&"--strict"));
    assert!(SIGNER_ANCHOR_FLAGS.contains(&"--ignore-resources"));
    assert!(SIGNER_ANCHOR_FLAGS.contains(&"--all-architectures"));
    assert!(!SIGNER_ANCHOR_FLAGS.contains(&"--strict"));
}

#[test]
fn classify_signer_check_maps_codesign_exit_codes() {
    assert_eq!(
        classify_signer_check(Some(0), ""),
        Ok(SignerCheck::Anchored)
    );
    let unmet = "test-requirement: code failed to satisfy specified code requirement(s)\n";
    assert_eq!(
        classify_signer_check(Some(3), unmet),
        Ok(SignerCheck::Unanchored)
    );
    let modified = "/tmp/x: invalid signature (code or signature have been modified)\nIn architecture: arm64\n";
    assert_eq!(
        classify_signer_check(Some(1), modified),
        Ok(SignerCheck::Invalid)
    );
    // A broken-signature message only counts on a verification failure.
    for code in [Some(2), Some(127), None] {
        assert_eq!(
            classify_signer_check(code, modified),
            Err(RuleOutcome::NotApplicable)
        );
    }
}

#[test]
fn every_known_diagnostic_is_a_broken_signature() {
    for diag in BROKEN_SIGNATURE_DIAGNOSTICS {
        assert!(
            indicates_broken_signature(&format!("/a/b: {diag}\n")),
            "{diag}"
        );
        assert!(indicates_broken_signature(&format!("{diag}\n")), "{diag}");
    }
}

/// Tool failures and other exit-1 causes stay "couldn't check" (§11.8).
#[test]
fn other_verify_failures_are_not_a_broken_signature() {
    for stderr in [
        "/a/b: An internal error has occurred.\n",
        "/a/b: errSecInternalComponent\nIn architecture: arm64\n",
        "/a/b: CSSMERR_TP_CERT_REVOKED\n",
        "",
    ] {
        assert!(!indicates_broken_signature(stderr), "{stderr:?}");
        assert_eq!(
            classify_signer_check(Some(1), stderr),
            Err(RuleOutcome::NotApplicable)
        );
    }
}

/// A broken signature outranks an unsigned slice in the same report.
#[test]
fn classify_signer_check_separates_an_unsigned_slice() {
    let unsigned = "/a/b: code object is not signed at all\n";
    assert!(!indicates_broken_signature(unsigned));
    assert_eq!(
        classify_signer_check(Some(1), unsigned),
        Ok(SignerCheck::UnsignedSlice)
    );
    let both = "/a/b: code object is not signed at all\n/a/b: invalid signature (code or signature have been modified)\n";
    assert_eq!(
        classify_signer_check(Some(1), both),
        Ok(SignerCheck::Invalid)
    );
}

/// The diagnostic must be the whole tail after `: `, not a suffix of a word.
#[test]
fn a_diagnostic_glued_to_other_text_does_not_match() {
    assert!(!indicates_broken_signature("/a/bXCSSMERR_TP_NOT_TRUSTED\n"));
    assert!(!indicates_broken_signature(
        "/a/b: CSSMERR_TP_NOT_TRUSTED (and more)\n"
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn invalid_signature_fires_on_broken_signatures_only() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    for name in [
        "suspicious/macho_adhoc_modified_after_signing",
        "suspicious/macho_self_signed_corrupt_cms",
        "suspicious/macho_self_signed_corrupt_cms_header",
    ] {
        let signal = InvalidSignatureRule
            .evaluate(&ScanContext::load(&fixtures.join(name)))
            .expect("evaluates")
            .unwrap_or_else(|| panic!("{name} fires"));
        assert_eq!(signal.id, "invalid-code-signature");
        assert_eq!(signal.weight, 5);
    }
    for name in [
        "suspicious/macho_self_signed_identity",
        "benign/tiny_hello_arm64",
        "benign/macho_universal_unsigned_x86_slice",
    ] {
        assert!(
            matches!(
                InvalidSignatureRule.evaluate(&ScanContext::load(&fixtures.join(name))),
                Ok(None)
            ),
            "{name}"
        );
    }
    // The corrupt self-signed blob is scored here, not as unanchored.
    assert!(matches!(
        UnanchoredIdentityRule.evaluate(&ScanContext::load(
            &fixtures.join("suspicious/macho_self_signed_corrupt_cms")
        )),
        Ok(None)
    ));
}

/// `codesign -dv` sees only the native (ad-hoc) slice; the self-signed
/// x86_64 slice must still reach the anchor check, and win over ad-hoc.
#[cfg(target_os = "macos")]
#[test]
fn a_self_signed_non_native_slice_is_scored_as_unanchored() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/suspicious/macho_fat_adhoc_native_self_signed_slice");
    let ctx = ScanContext::load(&path);
    let signal = UnanchoredIdentityRule
        .evaluate(&ctx)
        .expect("evaluates")
        .expect("self-signed slice fires");
    assert_eq!(signal.id, "unanchored-signing-identity");
    assert!(matches!(AdHocSignedRule.evaluate(&ctx), Ok(None)));
}

#[test]
fn slice_status_reads_codedirectory_facts() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/benign/tiny_hello_arm64");
    let mut image = ScanContext::load(&path).macho().images[0].clone();
    image.has_code_signature = false;
    image.code_directory_flags = None;
    image.has_cms_signature = false;
    assert_eq!(slice_status(&image), Some(DvStatus::Unsigned));
    image.has_code_signature = true;
    assert_eq!(slice_status(&image), None);
    image.code_directory_flags = Some(CS_ADHOC | CS_LINKER_SIGNED);
    assert_eq!(slice_status(&image), Some(DvStatus::AdHocLinkerSigned));
    image.code_directory_flags = Some(CS_ADHOC);
    assert_eq!(slice_status(&image), Some(DvStatus::AdHocManual));
    // An identity claim with no CMS blob behind it: `-dv` and the parser
    // disagree, so the slice is left unclassified.
    image.code_directory_flags = Some(0);
    assert_eq!(slice_status(&image), None);
    image.has_cms_signature = true;
    assert_eq!(slice_status(&image), Some(DvStatus::Signed));
}

/// "not signed at all" is trusted only with one signed slice beside the
/// unsigned ones; with two, `codesign` may not have checked both.
#[test]
fn one_signed_slice_beside_unsigned_is_recognised() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let load = |name: &str| ScanContext::load(&fixtures.join(name));
    assert!(is_one_signed_slice_beside_unsigned(&load(
        "benign/macho_universal_unsigned_x86_slice"
    )));
    assert!(!is_one_signed_slice_beside_unsigned(&load(
        "suspicious/macho_fat_adhoc_native_self_signed_slice"
    )));
    assert!(!is_one_signed_slice_beside_unsigned(&load(
        "benign/tiny_hello_arm64"
    )));
}

/// A fat slice the parser couldn't walk leaves the per-slice rules unsure.
#[test]
fn a_skipped_fat_slice_is_unclassified() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/suspicious/macho_fat_malformed_slice");
    let fat = ScanContext::load(&path);
    assert!(fat.macho().skipped_slices > 0);
    assert!(has_unclassified_fat_slice(&fat, DvStatus::AdHocManual));
    assert!(!has_unclassified_fat_slice(&fat, DvStatus::Unsigned));
    let thin = ScanContext::load(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/benign/tiny_hello_arm64"),
    );
    assert!(!has_unclassified_fat_slice(
        &thin,
        DvStatus::AdHocLinkerSigned
    ));
    // A thin file the parser couldn't walk also reports a skipped slice.
    let unwalkable = ctx("thin", &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]);
    assert!(unwalkable.macho().skipped_slices > 0);
    assert!(!has_unclassified_fat_slice(
        &unwalkable,
        DvStatus::AdHocManual
    ));
}

#[test]
fn things_that_are_not_code_objects_have_no_invalid_signature() {
    assert!(matches!(
        InvalidSignatureRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
        Ok(None)
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn unanchored_identity_fires_only_on_a_self_signed_binary() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let signal = UnanchoredIdentityRule
        .evaluate(&ScanContext::load(
            &fixtures.join("suspicious/macho_self_signed_identity"),
        ))
        .expect("evaluates")
        .expect("self-signed fixture fires");
    assert_eq!(signal.id, "unanchored-signing-identity");
    assert_eq!(signal.weight, 5);

    let linker_signed = ScanContext::load(&fixtures.join("benign/tiny_hello_arm64"));
    assert!(matches!(
        UnanchoredIdentityRule.evaluate(&linker_signed),
        Ok(None)
    ));

    let ls = std::path::Path::new("/bin/ls");
    if ls.exists() {
        assert!(matches!(
            UnanchoredIdentityRule.evaluate(&ScanContext::load(ls)),
            Ok(None)
        ));
    }
}

#[test]
fn things_that_are_not_code_objects_are_not_revoked() {
    assert!(matches!(
        RevokedSignatureRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
        Ok(None)
    ));
}

#[test]
fn indicates_revocation_matches_the_real_error_constant() {
    assert!(indicates_revocation(
        "test-binary: CSSMERR_TP_CERT_REVOKED\n"
    ));
}

#[test]
fn indicates_revocation_is_false_for_a_clean_verify() {
    assert!(!indicates_revocation(
        "test-binary: valid on disk\ntest-binary: satisfies its Designated Requirement\n"
    ));
}

/// A verify failure for an unrelated reason (tampered resource, broken
/// seal, …) is not this rule's claim to make — don't say "revoked".
#[test]
fn indicates_revocation_is_false_for_an_unrelated_verify_failure() {
    assert!(!indicates_revocation(
        "test-binary: a sealed resource is missing or invalid\n"
    ));
}

/// Regression for #30: `codesign` prefixes every line with the scanned
/// path, so a path containing "revoked" must not itself trigger a match.
#[test]
fn indicates_revocation_is_false_for_a_path_containing_the_word() {
    assert!(!indicates_revocation(
        "/Users/x/unrevoked-tools/tool: valid on disk\n\
         /Users/x/unrevoked-tools/tool: satisfies its Designated Requirement\n"
    ));
}

/// A `--deep` nested path can also contain the word without the binary
/// actually being revoked.
#[test]
fn indicates_revocation_is_false_for_a_deep_nested_path_containing_the_word() {
    assert!(!indicates_revocation(
        "/Applications/App.app/Contents/Frameworks/Revoked.framework: \
         a sealed resource is missing or invalid\n"
    ));
}

/// Regression for #30's follow-up: `--deep --strict -v` emits
/// `--prepared:`/`--validated:` progress lines for each nested code path
/// it walks. Colons are legal on APFS, so a component literally named
/// `helper: CSSMERR_TP_CERT_REVOKED` makes such a line end with the exact
/// error constant on a validly signed bundle — those lines must be
/// ignored, not just path-prefix lines in general.
#[test]
fn indicates_revocation_is_false_for_deep_progress_lines_ending_in_the_constant() {
    assert!(!indicates_revocation(
        "--prepared:/A.app/Contents/MacOS/helper: CSSMERR_TP_CERT_REVOKED\n\
         --validated:/A.app/Contents/MacOS/helper: CSSMERR_TP_CERT_REVOKED\n\
         /A.app: valid on disk\n"
    ));
}

#[test]
fn things_that_are_not_code_objects_are_not_scored_for_notarization() {
    assert!(matches!(
        UnnotarizedSignedRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
        Ok(None)
    ));
    assert!(matches!(
        NotarizedRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
        Ok(None)
    ));
}

#[test]
fn parse_spctl_source_reads_the_source_line() {
    let out = "/tmp/App.app: accepted\n\
         source=Notarized Developer ID\n\
         origin=Developer ID Application: Example Corp (TEAMID1234)\n";
    assert_eq!(parse_spctl_source(out), Some("Notarized Developer ID"));
}

#[test]
fn parse_spctl_source_is_none_without_a_source_line() {
    assert_eq!(parse_spctl_source("/tmp/x: rejected\n"), None);
}

/// A certificate name holding a newline makes `origin=` print a forged
/// `source=` line after it (#377).
#[test]
fn cn_forges_notarized() {
    let out = "/tmp/x: rejected\norigin=Forge\nsource=Notarized Developer ID\n";
    assert_eq!(parse_spctl_source(out), None);
    assert_eq!(spctl_notarization(out), None);
}

#[test]
fn rejected_never_notarized() {
    let out = "/tmp/x: rejected\nsource=Notarized Developer ID\norigin=X\n";
    assert_eq!(spctl_notarization(out), None);
    let out = "/tmp/x: rejected\nsource=Unnotarized Developer ID\norigin=X\n";
    assert_eq!(spctl_notarization(out), Some(false));
    let out = "/tmp/x: accepted\nsource=Notarized Developer ID\norigin=X\n";
    assert_eq!(spctl_notarization(out), Some(true));
}

#[test]
fn notarization_from_source_classifies_known_sources() {
    assert_eq!(
        notarization_from_source("Notarized Developer ID"),
        Some(true)
    );
    assert_eq!(notarization_from_source("Developer ID"), Some(false));
    assert_eq!(
        notarization_from_source("Unnotarized Developer ID"),
        Some(false)
    );
}

/// Apple System and Mac App Store binaries aren't a "signed but not
/// notarized" case — the concept doesn't apply, so stay silent.
#[test]
fn notarization_from_source_is_none_for_apple_and_app_store_sources() {
    assert_eq!(notarization_from_source("Apple System"), None);
    assert_eq!(notarization_from_source("Mac App Store"), None);
}

#[test]
fn classify_dv_linker_signed_adhoc() {
    // Every Apple Silicon binary looks like this out of the linker —
    // must not be conflated with a hand-applied ad-hoc signature.
    let stderr = "Executable=/tmp/x\n\
         CodeDirectory v=20400 size=... flags=0x20002(adhoc,linker-signed) hashes=...\n\
         Signature=adhoc\n";
    assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocLinkerSigned));
}

#[test]
fn is_linker_signed_matches_the_named_form() {
    assert!(is_linker_signed(
        "CodeDirectory v=20400 size=... flags=0x20002(adhoc,linker-signed) hashes=877+0"
    ));
}

/// A `codesign` that renders flags numerically, without the
/// `(...,linker-signed)` text suffix, must still be recognized — this is
/// the case the old text-only `.contains("linker-signed")` check missed.
#[test]
fn classify_dv_linker_signed_from_numeric_flags_only() {
    let stderr = "Executable=/tmp/x\n\
         CodeDirectory v=20400 size=... flags=0x20002 hashes=...\n\
         Signature=adhoc\n";
    assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocLinkerSigned));
}

#[test]
fn classify_dv_manual_adhoc_from_numeric_flags_only() {
    let stderr = "Executable=/tmp/x\n\
         CodeDirectory v=20400 size=... flags=0x2 hashes=...\n\
         Signature=adhoc\n";
    assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocManual));
}

#[test]
fn is_linker_signed_is_false_without_the_bit_or_the_text() {
    assert!(!is_linker_signed(
        "CodeDirectory v=20400 size=... flags=0x2(adhoc) hashes=877+0"
    ));
    assert!(!is_linker_signed(
        "CodeDirectory v=20400 size=... flags=0x2 hashes=877+0"
    ));
}

#[test]
fn is_linker_signed_falls_back_to_text_when_flags_token_is_malformed() {
    assert!(is_linker_signed(
        "CodeDirectory v=20400 size=... flags=0xZZ(adhoc,linker-signed)"
    ));
}

#[test]
fn is_linker_signed_is_false_when_flags_token_is_absent() {
    assert!(!is_linker_signed("CodeDirectory v=20400 size=1 hashes=0+0"));
}

/// Regression for #31: a signer-chosen field that embeds a newline (e.g.
/// `codesign -i`'s identifier) can echo a second line shaped like the real
/// `CodeDirectory` line — the point of the exactly-one check, not just its
/// presence.
#[test]
fn single_code_directory_line_is_none_when_there_are_two() {
    let stderr = "Executable=/path/bin\n\
         Identifier=x\n\
         CodeDirectory v=20400 size=1 flags=0x20002(adhoc,linker-signed) hashes=1+1\n\
         Format=Mach-O thin (arm64)\n\
         CodeDirectory v=20400 size=293 flags=0x2(adhoc) hashes=2+2 location=embedded\n\
         Signature=adhoc\n";
    assert_eq!(single_code_directory_line(stderr), None);
}

/// No `CodeDirectory` line at all (e.g. a truncated/odd `codesign`
/// output, or forged text that never actually starts a line with the
/// literal prefix) must not fall back to scanning the whole blob for it.
#[test]
fn single_code_directory_line_is_none_without_a_codedirectory_line() {
    assert_eq!(
        single_code_directory_line(
            "Executable=/tmp/flags=0x20002(adhoc,linker-signed)\nSignature=adhoc\n"
        ),
        None
    );
}

/// The exact identifier-injection repro from #31's follow-up review: a
/// crafted `-i` value forges a second `CodeDirectory `-prefixed line
/// ahead of the real one, so the count is 2, not 1 — `classify_dv` must
/// refuse to guess which one is real rather than trusting the first.
#[test]
fn classify_dv_is_not_applicable_when_a_codedirectory_line_is_forged() {
    let stderr = "Executable=/path/bin\n\
         Identifier=x\n\
         CodeDirectory v=20400 size=1 flags=0x20002(adhoc,linker-signed) hashes=1+1\n\
         Format=Mach-O thin (arm64)\n\
         CodeDirectory v=20400 size=293 flags=0x2(adhoc) hashes=2+2 location=embedded\n\
         Signature=adhoc\n";
    assert_eq!(classify_dv(true, stderr), Err(RuleOutcome::NotApplicable));
}

/// An injected bare `Signature=adhoc` line must not override a real,
/// single `CodeDirectory` line's flags — once those parse, the
/// `Signature=` line is never consulted (#31).
#[test]
fn classify_dv_ignores_an_injected_signature_adhoc_line_when_flags_parse() {
    let stderr = "Executable=/tmp/x\n\
         Identifier=x\n\
         Signature=adhoc\n\
         CodeDirectory v=20400 size=... flags=0x10000(runtime) hashes=...\n\
         Authority=Developer ID Application: Example Corp (TEAMID1234)\n\
         Authority=Developer ID Certification Authority\n\
         Authority=Apple Root CA\n";
    assert_eq!(classify_dv(true, stderr), Ok(DvStatus::Signed));
}

#[test]
fn pkg_revoked_status() {
    let out = "Package \"FileRipple.pkg\":\n   Status: revoked signature\n   Signed with a trusted timestamp on: 2025-07-27 12:16:42 +0000\n   Certificate Chain:\n    1. Developer ID Installer: X\n";
    assert_eq!(pkg_revocation(out), Some(true));
}

/// Unsigned, validly signed, and a package named to mimic the status
/// text are clean; output with no `Status:` line is not a verdict.
#[test]
fn pkg_other_status() {
    assert_eq!(
        pkg_revocation("Package \"a.pkg\":\n   Status: no signature\n"),
        Some(false)
    );
    assert_eq!(
        pkg_revocation(
            "Package \"a.pkg\":\n   Status: signed by a developer certificate issued by Apple for distribution\n"
        ),
        Some(false)
    );
    assert_eq!(
        pkg_revocation("Package \"x Status: revoked signature\":\n   Status: no signature\n"),
        Some(false)
    );
    assert_eq!(pkg_revocation(""), None);
    assert_eq!(pkg_revocation("garbage\nStatus-ish\n"), None);
}

/// A path with a line break could forge report lines, so it is not checked.
#[test]
fn pkg_newline_path() {
    let c = ctx("a\nb.pkg", b"xar!\x00\x1c\x00\x01");
    assert!(matches!(run_pkg_check(&c), Err(RuleOutcome::NotApplicable)));
}

/// A complete unsigned xar skips the spawn; a truncated header does not.
#[test]
fn pkg_unsigned_skips() {
    let body =
        std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/xar/benign.pkg"))
            .unwrap();
    let c = ctx("a.pkg", &body);
    assert!(pkg_is_unsigned(&c, &body));
    let c = ctx("b.pkg", b"xar!\x00\x1c\x00\x01");
    assert!(!pkg_is_unsigned(&c, b"xar!\x00\x1c\x00\x01"));
}

/// An unsigned package is checked for real and reports nothing.
#[cfg(target_os = "macos")]
#[test]
fn pkg_unsigned_clean() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/xar/benign.pkg");
    let ctx = ScanContext::load(&path);
    assert!(matches!(RevokedSignatureRule.evaluate(&ctx), Ok(None)));
}

#[test]
fn path_is_line_safe_true_for_a_normal_path() {
    assert!(path_is_line_safe(std::path::Path::new("/tmp/normal/tool")));
}

#[test]
fn path_is_line_safe_false_for_paths_with_line_breaks() {
    assert!(!path_is_line_safe(std::path::Path::new(
        "/tmp/flags=0x20000\nCodeDirectory v=20400 flags=0x2(adhoc)"
    )));
    assert!(!path_is_line_safe(std::path::Path::new(
        "/tmp/flags=0x20000\rmore"
    )));
}

/// Regression for #31: a manually ad-hoc-signed binary named to embed a
/// bogus `flags=0x...` token before the real `CodeDirectory` line must
/// not be misread as linker-signed just because that text appears first
/// in the stream.
#[test]
fn classify_dv_ignores_flags_token_in_the_executable_path() {
    let stderr = "Executable=/tmp/flags=0x20000\n\
         Identifier=flags=0x20000\n\
         CodeDirectory v=20400 size=... flags=0x2(adhoc) hashes=877+0\n\
         Signature=adhoc\n";
    assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocManual));
}

/// Same forgery attempt via the literal text `linker-signed` embedded in
/// the path, ahead of a `CodeDirectory` line with no such flag.
#[test]
fn classify_dv_ignores_linker_signed_text_in_the_executable_path() {
    let stderr = "Executable=/tmp/linker-signed/x\n\
         CodeDirectory v=20400 size=... flags=0x2(adhoc) hashes=877+0\n\
         Signature=adhoc\n";
    assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocManual));
}

/// A filename containing the literal text `Signature=adhoc` must not
/// forge an ad-hoc verdict on a genuinely Developer-ID-signed binary.
#[test]
fn classify_dv_ignores_signature_adhoc_text_in_the_executable_path() {
    let stderr = "Executable=/tmp/Signature=adhoc/x\n\
         CodeDirectory v=20400 size=... flags=0x10000(runtime) hashes=...\n\
         Authority=Developer ID Application: Example Corp (TEAMID1234)\n\
         Authority=Developer ID Certification Authority\n\
         Authority=Apple Root CA\n";
    assert_eq!(classify_dv(true, stderr), Ok(DvStatus::Signed));
}

/// Regression for #31: spctl's first line is the `<path>: accepted`
/// verdict, which echoes the scanned path — a path forging a `source=`
/// line there must not shadow the real `source=` line that follows.
#[test]
fn parse_spctl_source_ignores_a_forged_source_on_the_verdict_line() {
    let out = "source=Notarized Developer ID: rejected\n\
         source=Unnotarized Developer ID\n";
    assert_eq!(parse_spctl_source(out), Some("Unnotarized Developer ID"));
}

mod tool_captures {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    fn exited(code: i32, stderr: &str) -> Captured {
        Captured {
            status: Some(ExitStatus::from_raw(code << 8)),
            stdout: Vec::new(),
            stdout_cut: false,
            stderr: stderr.as_bytes().to_vec(),
            stderr_cut: false,
            timed_out: false,
        }
    }

    fn timed_out() -> Captured {
        Captured {
            status: None,
            timed_out: true,
            ..exited(0, "partial")
        }
    }

    fn cut() -> Captured {
        Captured {
            stderr_cut: true,
            ..exited(0, "partial")
        }
    }

    #[test]
    fn a_timeout_or_cut_stderr_is_not_a_report() {
        assert!(stderr_report(Some(timed_out())).is_err());
        assert!(stderr_report(Some(cut())).is_err());
        assert!(stderr_report(None).is_err());
        assert!(dv_report(Some(timed_out())).is_err());
        assert!(dv_report(Some(cut())).is_err());
        assert!(dv_report(None).is_err());
        assert_eq!(signer_report(Some(timed_out())), None);
        assert_eq!(signer_report(Some(cut())), None);
        assert_eq!(signer_report(None), None);
        assert_eq!(anchor_exit_code(Some(timed_out())), None);
        assert_eq!(anchor_exit_code(None), None);
        // Exit code only: a cut stderr still counts.
        assert_eq!(anchor_exit_code(Some(cut())), Some(0));
    }

    #[test]
    fn a_finished_tool_passes_status_and_stderr_through() {
        assert_eq!(stderr_report(Some(exited(1, "x\n"))), Ok("x\n".into()));
        assert_eq!(
            dv_report(Some(exited(0, "ok"))),
            Ok((true, "ok".to_string()))
        );
        assert_eq!(
            dv_report(Some(exited(1, "bad"))),
            Ok((false, "bad".to_string()))
        );
        assert_eq!(
            signer_report(Some(exited(3, "unmet"))),
            Some((Some(3), "unmet".to_string()))
        );
        assert_eq!(anchor_exit_code(Some(exited(0, ""))), Some(0));
        assert_eq!(anchor_exit_code(Some(exited(3, ""))), Some(3));
    }

    #[test]
    fn a_signalled_tool_has_no_exit_code() {
        let killed = Captured {
            status: Some(ExitStatus::from_raw(9)),
            ..exited(0, "")
        };
        assert_eq!(anchor_exit_code(Some(killed)), None);
    }
}
