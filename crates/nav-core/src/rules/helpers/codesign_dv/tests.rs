use super::*;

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

#[test]
fn slice_status_reads_codedirectory_facts() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/benign/macho/tiny_hello_arm64");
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
