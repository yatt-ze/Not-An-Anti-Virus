use super::disk_image_root_executable::{signal, ROOT_UNSIGNED_WEIGHT};
use super::uninspected_container::disk_image_description;
use super::*;
use crate::engine::context::MAX_CONTENT_BYTES;
use crate::engine::evaluate::scan_context;
use crate::model::{Recommendation, ScanCompleteness};
use crate::rules::helpers::container_kind::{disk_image_format, ENCRYPTED};
use crate::rules::helpers::container_kind::{Anchor, IMAGE_FORMATS};
use crate::test_support::write_temp_file;
use crate::test_support::{sparse_temp_file, write_at, TempDir};
use crate::{MatchedSignal, Rule, RuleOutcome, ScanContext, SignalCategory};

/// Every format the rule detects gives a recognised signal; a zip's is not.
#[test]
fn image_signal_matches() {
    for &(name, anchor, magic) in IMAGE_FORMATS {
        let len = 0x9000usize;
        let mut buf = vec![0u8; len];
        let at = match anchor {
            Anchor::Start(o) => o as usize,
            Anchor::End(back) => len - back as usize,
        };
        buf[at..at + magic.len()].copy_from_slice(magic);
        let r = scan_context(&embedded(buf), &[Box::new(UninspectedContainerRule)]);
        let sig = r
            .signals
            .first()
            .unwrap_or_else(|| panic!("{name}: no signal"));
        let mountable = name != ENCRYPTED;
        assert_eq!(
            is_mountable_image_signal(sig),
            mountable,
            "{name}: {}",
            sig.description
        );
    }
    let mut zip = MatchedSignal {
        id: UNINSPECTED_CONTAINER_ID.into(),
        weight: 0,
        description: "ZIP-format file not fully inspected (a: b)".into(),
        category: SignalCategory::Informational,
    };
    assert!(!is_mountable_image_signal(&zip));
    zip.description = disk_image_description("UDIF");
    assert!(is_mountable_image_signal(&zip));
}

fn embedded(buf: Vec<u8>) -> ScanContext {
    ScanContext::from_embedded_bytes("x.dmg", buf, false)
}

fn with_koly_at(len: usize, at: usize) -> ScanContext {
    let mut buf = vec![0u8; len];
    buf[at..at + 4].copy_from_slice(b"koly");
    embedded(buf)
}

fn fires(ctx: &ScanContext) -> bool {
    UninspectedContainerRule.evaluate(ctx).unwrap().is_some()
}

fn with_magic_at(len: usize, at: usize, magic: &[u8]) -> ScanContext {
    let mut buf = vec![0u8; len];
    buf[at..at + magic.len()].copy_from_slice(magic);
    embedded(buf)
}

fn format_of(ctx: &ScanContext) -> Option<&'static str> {
    disk_image_format(ctx).expect("readable")
}

#[test]
fn truncated_embedded_content_is_not_applicable() {
    let mut buf = vec![0u8; 1024];
    buf[512..516].copy_from_slice(b"koly");
    let ctx = ScanContext::from_embedded_bytes("x.dmg", buf, true);
    assert_eq!(
        UninspectedContainerRule.evaluate(&ctx).unwrap_err(),
        RuleOutcome::NotApplicable
    );
}

#[test]
fn each_format_is_detected_and_named() {
    let cases: &[(&str, usize, &[u8])] = &[
        ("UDIF", 0x9000 - 512, b"koly"),
        ("encrypted", 0, b"encrcdsa"),
        ("sparse", 0, b"sprs"),
        ("raw GPT", 512, b"EFI PART"),
        ("raw APFS", 32, b"NXSB"),
        ("raw HFS+", 1024, b"H+\x00\x04"),
        ("raw HFS+", 1024, b"HX\x00\x05"),
        ("ISO 9660", 0x8001, b"CD001"),
    ];
    for &(name, at, magic) in cases {
        let ctx = with_magic_at(0x9000, at, magic);
        assert_eq!(format_of(&ctx), Some(name), "{name}");
        let sig = UninspectedContainerRule.evaluate(&ctx).unwrap().unwrap();
        assert!(sig.description.starts_with(&format!("disk image ({name})")));
    }
}

#[test]
fn trailer_signature_fires() {
    let ctx = with_koly_at(1024, 1024 - 512);
    assert!(fires(&ctx));
    assert!(ctx.marked_incomplete("uninspected-container"));
}

#[test]
fn signature_elsewhere_does_not_fire() {
    for at in [0, 1024 - 511, 1024 - 4] {
        assert!(!fires(&with_koly_at(1024, at)), "koly at {at}");
    }
}

#[test]
fn short_and_plain_inputs_do_not_fire() {
    assert!(!fires(&with_koly_at(511, 0)));
    assert!(!fires(&embedded(b"#!/bin/sh\necho hi\n".repeat(100))));
    assert!(!fires(&embedded(Vec::new())));
}

#[test]
fn tail_past_the_content_cap_is_read() {
    let len = MAX_CONTENT_BYTES as u64 + 4096;
    let path = sparse_temp_file("udif-tail", len);
    write_at(&path, len - 512, b"koly");
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);
    let rules: Vec<Box<dyn Rule>> = vec![Box::new(UninspectedContainerRule)];
    let result = scan_context(&ctx, &rules);
    let _ = std::fs::remove_file(&path);
    assert_eq!(result.signals.len(), 1);
    assert_eq!(result.completeness, ScanCompleteness::Partial);
}

fn eocd(comment_len: u16, prefix: usize) -> Vec<u8> {
    let mut buf = vec![0u8; prefix];
    buf.extend_from_slice(b"PK\x05\x06");
    // One entry in total (offset 10), so it is not an empty archive.
    buf.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    buf.extend_from_slice(&comment_len.to_le_bytes());
    buf
}

#[test]
fn zip_local_header_fires() {
    let ctx = embedded(b"PK\x03\x04rest".to_vec());
    assert!(fires(&ctx));
    assert!(ctx.marked_incomplete("uninspected-container"));
    let sig = UninspectedContainerRule.evaluate(&ctx).unwrap().unwrap();
    assert!(sig.description.starts_with("ZIP-format file"));
}

#[test]
fn zip_end_record_with_empty_comment_fires() {
    assert!(fires(&embedded(eocd(0, 0))));
    assert!(fires(&embedded(eocd(0, 100))));
}

#[test]
fn zip_end_record_with_a_comment_reaching_the_end_fires() {
    let mut commented = eocd(5, 100);
    commented.extend(b"hello");
    assert!(fires(&embedded(commented)));
}

#[test]
fn zip_end_record_with_a_comment_or_elsewhere_does_not_fire() {
    assert!(!fires(&embedded(eocd(5, 100))));
    let mut late = eocd(0, 100);
    late.push(0);
    assert!(!fires(&embedded(late)));
}

#[test]
fn short_and_random_inputs_are_not_zip() {
    for buf in [
        Vec::new(),
        b"PK\x03".to_vec(),
        b"PK\x05\x06".to_vec(),
        crate::test_support::xorshift_bytes(4096),
    ] {
        assert!(!fires(&embedded(buf)));
    }
}

fn file_in(dir: &std::path::Path, rel: &str, body: &[u8]) -> ScanContext {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, body).unwrap();
    ScanContext::load(&path)
}

/// Containers inside an app bundle get no exemption (§6.2, #244).
#[test]
fn bundle_containers_flagged() {
    let tmp = TempDir::new("zip-app");
    let zip = b"PK\x03\x04rest";
    assert!(fires(&file_in(
        tmp.path(),
        "X.app/Contents/Resources/r.zip",
        zip
    )));
    let mut dmg = vec![0u8; 1024];
    dmg[512..516].copy_from_slice(b"koly");
    assert!(fires(&file_in(
        tmp.path(),
        "X.app/Contents/Resources/i.dmg",
        &dmg
    )));
}

#[test]
fn empty_zip_is_not_flagged() {
    assert!(!fires(&embedded(
        b"PK\x05\x06".iter().copied().chain([0; 18]).collect()
    )));
}

#[test]
fn disk_image_format_of_file_matches_the_rule() {
    let probe = |name: &str| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
        disk_image_format_of_file(&std::fs::File::open(path).unwrap()).unwrap()
    };
    assert_eq!(
        probe("fixtures/suspicious/dropper/dropper_in_disk_image.dmg"),
        Some("UDIF")
    );
    assert_eq!(
        probe("fixtures/suspicious/dropper/dropper_in_encrypted_disk_image.dmg"),
        Some("encrypted")
    );
    assert_eq!(probe("fixtures/suspicious/dropper/dropper.sh"), None);
}

#[test]
fn fixture_disk_image_scans_partial_and_indeterminate() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/suspicious/dropper/dropper_in_disk_image.dmg");
    let result = crate::engine::scan::scan_file(&path);
    assert!(result
        .signals
        .iter()
        .any(|s| s.id == "uninspected-container"));
    assert_eq!(result.completeness, ScanCompleteness::Partial);
    assert_eq!(result.recommendation, Recommendation::NoAction);
    assert_eq!(result.score, 0);
    assert_eq!(
        crate::engine::presentation::for_result(&result),
        crate::engine::presentation::INDETERMINATE
    );
}

/// A 64-bit thin Mach-O header, enough for the parser to accept.
const MACHO: &[u8] = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01\x03\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

/// Evaluates the rule on `body`, keeping the file until `codesign` has run.
fn eval(root: bool, body: &[u8]) -> Result<Option<MatchedSignal>, RuleOutcome> {
    let path = write_temp_file("image-root", body);
    let ctx = ScanContext {
        image_root: root,
        ..ScanContext::load(&path)
    };
    let out = DiskImageRootRule.evaluate(&ctx);
    let _ = std::fs::remove_file(&path);
    out
}

#[test]
fn outside_an_image() {
    assert!(matches!(eval(false, MACHO), Ok(None)));
}

/// An unsigned header (or no codesign, off macOS) scores the full 15.
#[test]
fn root_binary_fires() {
    let s = eval(true, MACHO)
        .unwrap()
        .expect("a Mach-O at a volume root matches");
    assert_eq!(s.weight, ROOT_UNSIGNED_WEIGHT);
    assert_eq!(s.category, SignalCategory::ProvenanceConcern);
}

#[test]
fn root_script_is_not_macho() {
    assert!(matches!(eval(true, b"#!/bin/sh\necho hi\n"), Ok(None)));
}

#[test]
fn weight_by_signing() {
    assert_eq!(signal(true).weight, 10);
    assert_eq!(signal(false).weight, 15);
    assert!(signal(false).description.contains("unreadable"));
}
