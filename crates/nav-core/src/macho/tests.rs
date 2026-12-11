//! Unit tests for the Mach-O parser.

use super::tests_support::{
    build_segments, seg, synth_fat, synth_fat_with_bogus_arches, synth_fat_with_duplicate_offsets,
    synth_macho_64, synth_macho_64_der, synth_macho_64_duplicate_code_signature,
    synth_macho_64_full, synth_macho_64_full_with_cd_flags, synth_macho_64_full_with_cds,
    synth_macho_64_full_with_cds_and_cms, synth_macho_dyld_env, synth_macho_many_commands, SegSpec,
};
use super::tests_support::{code_directory_blob, CS_HASHTYPE_SHA1, CS_HASHTYPE_SHA256};
use super::*;

/// Every slice `scan_ranged` walks, treating `data` as the whole file.
fn images(data: &[u8]) -> Vec<MachOImage> {
    scan_ranged(data).images
}

/// The first walked slice, or `None` if none could be walked.
fn first_image(data: &[u8]) -> Option<MachOImage> {
    images(data).into_iter().next()
}

fn images_and_skipped(data: &[u8]) -> (Vec<MachOImage>, usize) {
    let scan = scan_ranged(data);
    (scan.images, scan.skipped_slices)
}

fn is_macho(data: &[u8]) -> bool {
    scan_ranged(data).is_macho
}

#[test]
fn walks_every_fat_slice() {
    let (a, _, _) = synth_macho_64_full(b"aaaa", &["/usr/lib/a.dylib"], &[], false, None);
    let (b, _, _) = synth_macho_64_full(b"bbbb", &["/tmp/b.dylib"], &[], false, None);
    let fat = synth_fat(&[&a, &b]);

    let imgs = images(&fat);
    assert_eq!(imgs.len(), 2, "both slices must be walked");
    assert!(imgs[0].is_fat && imgs[1].is_fat);
    assert_eq!(imgs[0].dylibs, vec!["/usr/lib/a.dylib".to_string()]);
    assert_eq!(imgs[1].dylibs, vec!["/tmp/b.dylib".to_string()]);
}

#[test]
fn many_fat_arches_sharing_one_offset_parse_once_and_are_not_skipped() {
    // A hostile fat table can point MAX_FAT_ARCHES entries at the same
    // slice — that's one slice, not one per entry, and a duplicate of a
    // walkable slice must not count toward `skipped`.
    let (member, _, _) = synth_macho_64_full(b"shared slice", &[], &[], false, None);
    let fat = synth_fat_with_duplicate_offsets(&member, 1024);
    let (images, skipped) = images_and_skipped(&fat);
    assert_eq!(images.len(), 1);
    assert_eq!(skipped, 0);
}

#[test]
fn parses_thin_64_and_locates_text() {
    let payload = b"\x00\x01\x02\x03some machine code here";
    let (image, expected) = synth_macho_64(payload);
    let parsed = first_image(&image).expect("should parse as Mach-O");
    assert!(parsed.is_64);
    assert!(!parsed.is_fat);
    assert_eq!(parsed.text_range, Some(expected));
}

#[test]
fn text_range_points_at_the_real_payload() {
    let payload: Vec<u8> = (0..=255u8).collect();
    let (image, _) = synth_macho_64(&payload);
    let range = first_image(&image).unwrap().text_range.unwrap();
    let slice = &image[range.start as usize..range.end as usize];
    assert_eq!(slice, payload.as_slice());
}

/// xnu and dyld cap neither: 5016 commands run (#372). The walk is
/// bounded by `sizeofcmds` and the held bytes instead.
#[test]
fn walks_past_4096_commands() {
    let v = synth_macho_many_commands(5000, "/tmp/x.dylib");
    let img = first_image(&v).expect("walked");
    assert_eq!(img.dylibs, ["/tmp/x.dylib"]);
    assert_eq!(parsed_cmds_end(&v, 32, false), v.len());
}

#[test]
fn rejects_non_macho() {
    assert!(first_image(b"#!/bin/sh\necho hi\n").is_none());
    assert!(first_image(b"").is_none());
    assert!(first_image(b"\x00\x01").is_none());
    assert!(first_image(&[0u8; 4096]).is_none());
}

#[test]
fn magic_detection_matches_what_parse_accepts() {
    let (image, _) = synth_macho_64(b"code");
    assert!(is_macho(&image));
    // Fat magic alone, with no arch table entry pointing at a real slice,
    // is not enough (that's exactly what let a Java `.class` file through).
    assert!(!is_macho(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 1]));
    // Everything that is plainly not a code object.
    assert!(!is_macho(b"#!/bin/sh\n"));
    assert!(!is_macho(b"xar!"));
    assert!(!is_macho(b"just some text"));
    assert!(!is_macho(b"\x1f\x8b\x08\x00"));
    assert!(!is_macho(b""));
    assert!(!is_macho(b"\xCF\xFA"));
}

#[test]
fn rejects_java_class_sharing_fat_magic() {
    // 0xCAFEBABE followed by a Java-style minor/major version, not a real
    // fat arch table — must not be mistaken for a universal binary.
    let mut v = vec![0xCA, 0xFE, 0xBA, 0xBE];
    v.extend_from_slice(&0x0000_0034u32.to_be_bytes()); // minor=0, major=52
    v.extend_from_slice(&[0u8; 64]);
    assert!(first_image(&v).is_none());
}

#[test]
fn java_class_headers_are_not_macho() {
    // CAFEBABE + (minor=0, major=52) and (minor=0, major=65) — real Java
    // major versions (JDK 1.1 onward is 45+). The bytes following the
    // magic are all zero, so every arch-table entry this reads either
    // points at offset 0 (the CAFEBABE bytes themselves, not a thin
    // Mach-O magic) or falls outside the 64-byte constant-pool stand-in —
    // never real evidence of a slice.
    for major in [0x34u32, 0x41] {
        let mut v = vec![0xCA, 0xFE, 0xBA, 0xBE];
        v.extend_from_slice(&major.to_be_bytes());
        v.extend_from_slice(&[0u8; 64]);
        assert!(!is_macho(&v), "major {major:#x}");
        assert!(images(&v).is_empty(), "major {major:#x}");
    }
}

/// A capture that stopped short of the real object's end, so
/// `source_len` isn't authoritative (a truncated embedded member).
struct TruncatedCapture<'a>(&'a [u8]);

impl ByteSource for TruncatedCapture<'_> {
    fn source_len(&self) -> u64 {
        self.0.source_len()
    }

    fn held_len(&self) -> u64 {
        self.0.held_len()
    }

    fn source_len_is_authoritative(&self) -> bool {
        false
    }

    fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        self.0.read_range(off, len)
    }
}

#[test]
fn truncated_java_like_header_with_offset_past_eof_is_lenient() {
    // Java-shaped CAFEBABE header whose first arch offset lies past the
    // end. A complete file can only be "not a fat binary" (#46); a
    // truncated capture can't rule out a slice past it (§10/§11.8).
    let mut v = vec![0xCA, 0xFE, 0xBA, 0xBE];
    v.extend_from_slice(&0x0000_0034u32.to_be_bytes()); // minor=0, major=52
    v.extend_from_slice(&[0u8; 64]);
    // First fat_arch's offset field: bytes 16..20 (arch_off=8, +8).
    let past_eof = v.len() as u32 + 1000;
    v[16..20].copy_from_slice(&past_eof.to_be_bytes());
    assert!(!is_macho(&v), "complete read finds no evidence");
    let scan = scan_ranged(&TruncatedCapture(&v));
    assert!(scan.is_macho, "truncated read stays lenient");
    assert!(scan.skipped_slices >= 1);
    assert!(!scan.fully_examined());
}

#[test]
fn complete_class_file_with_arch_offset_in_the_last_bytes_is_not_macho() {
    // An offset 2 bytes before a true EOF can't hold a 4-byte magic.
    let mut v = vec![0xCA, 0xFE, 0xBA, 0xBE];
    v.extend_from_slice(&0x0000_0034u32.to_be_bytes());
    v.extend_from_slice(&[0u8; 64]);
    let near_eof = v.len() as u32 - 2;
    v[16..20].copy_from_slice(&near_eof.to_be_bytes());
    assert!(!is_macho(&v));
    assert!(images(&v).is_empty());
}

#[test]
fn a_real_fat_header_with_a_handful_of_arches_is_still_macho() {
    let (a, _, _) = synth_macho_64_full(b"aaaa", &[], &[], false, None);
    let (b, _, _) = synth_macho_64_full(b"bbbb", &[], &[], false, None);
    let fat = synth_fat(&[&a, &b]);
    assert!(is_macho(&fat));
    assert_eq!(images(&fat).len(), 2);
}

#[test]
fn many_bogus_arches_alongside_one_real_slice_is_still_macho() {
    // #46: the kernel runs a fat binary with far more arch entries than
    // any real toolchain emits, as long as one slice is real — an
    // arch-count cap alone must not be the discriminator.
    let (real, _, _) = synth_macho_64_full(b"real slice", &[], &[], false, None);
    let fat = synth_fat_with_bogus_arches(&real, 24);
    assert!(is_macho(&fat));
    let (images, skipped) = images_and_skipped(&fat);
    assert_eq!(images.len(), 1);
    assert_eq!(skipped, 24);
}

#[test]
fn truncated_header_does_not_panic() {
    // A valid magic followed by nothing — exercises the bounds checks.
    for len in 0..48usize {
        let mut v = vec![0xCF, 0xFA, 0xED, 0xFE];
        v.truncate(len.min(4));
        v.resize(len, 0);
        let _ = first_image(&v); // must not panic
    }
}

#[test]
fn collects_dyld_environment() {
    let image = synth_macho_dyld_env(&["DYLD_LIBRARY_PATH=/tmp/x", "FOO=1"]);
    let parsed = first_image(&image).unwrap();
    assert!(parsed.rpaths.is_empty());
    assert_eq!(
        parsed.dyld_environment,
        ["DYLD_LIBRARY_PATH=/tmp/x", "FOO=1"]
    );
    assert!(parsed.dyld_environment_complete);
}

/// An entry past the cap is a gap, and a long `:` list is read whole.
#[test]
fn dyld_environment_limits() {
    let filler = vec!["A=1"; MAX_DYLD_ENVIRONMENT + 1];
    assert!(
        !first_image(&synth_macho_dyld_env(&filler))
            .unwrap()
            .dyld_environment_complete
    );

    let mut bad_offset = synth_macho_dyld_env(&["DYLD_LIBRARY_PATH=/tmp/x"]);
    let lc = 32 + 152;
    bad_offset[lc + 8..lc + 12].copy_from_slice(&0xffffu32.to_le_bytes());
    let parsed = first_image(&bad_offset).unwrap();
    assert!(parsed.dyld_environment.is_empty() && !parsed.dyld_environment_complete);

    let long = format!("DYLD_LIBRARY_PATH={}/tmp/x", "/usr/lib:".repeat(600));
    let parsed = first_image(&synth_macho_dyld_env(&[&long])).unwrap();
    assert_eq!(parsed.dyld_environment, [long]);
}

#[test]
fn collects_dylibs_and_rpaths_in_order() {
    let (image, _, _) = synth_macho_64_full(
        b"code",
        &["/usr/lib/libSystem.B.dylib", "@rpath/libFoo.dylib"],
        &["@executable_path/../Frameworks", "/tmp/evil"],
        false,
        None,
    );
    let parsed = first_image(&image).unwrap();
    assert_eq!(
        parsed.dylibs,
        vec![
            "/usr/lib/libSystem.B.dylib".to_string(),
            "@rpath/libFoo.dylib".to_string()
        ]
    );
    assert_eq!(
        parsed.rpaths,
        vec![
            "@executable_path/../Frameworks".to_string(),
            "/tmp/evil".to_string()
        ]
    );
    assert!(!parsed.has_code_signature);
    assert_eq!(parsed.entitlements, None);
}

#[test]
fn detects_code_signature_without_entitlements() {
    let (image, _, _) = synth_macho_64_full(b"code", &[], &[], true, None);
    let parsed = first_image(&image).unwrap();
    assert!(parsed.has_code_signature);
    assert_eq!(parsed.entitlements, None);
}

#[test]
fn extracts_entitlements_xml() {
    let xml = br#"<?xml version="1.0"?><plist><dict>
            <key>com.apple.security.cs.disable-library-validation</key><true/>
        </dict></plist>"#;
    let (image, _, _) = synth_macho_64_full(b"code", &[], &[], true, Some(xml));
    let parsed = first_image(&image).unwrap();
    assert!(parsed.has_code_signature);
    assert_eq!(parsed.entitlements.as_deref(), Some(&xml[..]));
}

/// XML and DER entitlements blobs far past 256 KiB (XML padded with
/// whitespace and a comment) are read whole, as macOS honours them (#432).
#[test]
fn padded_entitlements_read_whole() {
    let pad = " ".repeat(300 * 1024);
    let comment = "x".repeat(300 * 1024);
    let xml = format!(
        "<?xml version=\"1.0\"?><plist><dict>{pad}<!--{comment}-->\
         <key>com.apple.security.cs.disable-library-validation</key><true/></dict></plist>"
    );
    let (image, _, _) = synth_macho_64_full(b"code", &[], &[], true, Some(xml.as_bytes()));
    let parsed = first_image(&image).unwrap();
    assert_eq!(parsed.entitlements.as_deref(), Some(xml.as_bytes()));
    let plist = crate::plist::parse(xml.as_bytes()).expect("parses");
    let key = "com.apple.security.cs.disable-library-validation";
    assert_eq!(
        plist.get_all(key).next().and_then(|v| v.as_bool()),
        Some(true)
    );

    let der = vec![0x70; 300 * 1024];
    let image = synth_macho_64_der(b"code", &[], None, Some(&der), None);
    let parsed = first_image(&image).unwrap();
    assert_eq!(parsed.der_entitlements.as_deref(), Some(&der[..]));
}

/// The slot-7 DER blob is recovered alongside the XML one, thin and fat.
#[test]
fn extracts_der_entitlements() {
    let xml = b"<plist><dict/></plist>";
    let der = [0x70, 0x08, 0x02, 0x01, 0x01, 0xb0, 0x03, 0x01, 0x01, 0xff];
    let thin = synth_macho_64_der(b"code", &[], Some(xml), Some(&der), Some(CS_ADHOC));
    let parsed = first_image(&thin).unwrap();
    assert_eq!(parsed.entitlements.as_deref(), Some(&xml[..]));
    assert_eq!(parsed.der_entitlements.as_deref(), Some(&der[..]));
    assert_eq!(parsed.code_directory_flags, Some(CS_ADHOC));

    let der_only = synth_macho_64_der(b"code", &[], None, Some(&der), None);
    let parsed = first_image(&der_only).unwrap();
    assert_eq!(parsed.entitlements, None);
    assert_eq!(parsed.der_entitlements.as_deref(), Some(&der[..]));

    for img in images(&synth_fat(&[&der_only, &thin])) {
        assert_eq!(img.der_entitlements.as_deref(), Some(&der[..]));
    }
}

/// A slot-7 blob with the wrong magic, or the XML magic, isn't DER.
#[test]
fn der_needs_its_magic() {
    let der = [0x70, 0x00];
    let mut image = synth_macho_64_der(b"code", &[], None, Some(&der), None);
    let at = image
        .windows(4)
        .rposition(|w| w == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS.to_be_bytes())
        .unwrap();
    image[at..at + 4].copy_from_slice(&CSMAGIC_EMBEDDED_ENTITLEMENTS.to_be_bytes());
    let parsed = first_image(&image).unwrap();
    assert_eq!(parsed.der_entitlements, None);
    assert_eq!(parsed.entitlements, None);
    assert_eq!(parsed.signature_region, SignatureRegion::Read);
}

#[test]
fn truncated_signature_region_yields_none_not_panic() {
    let xml = b"<plist><dict/></plist>";
    let (mut image, _, sig_off) = synth_macho_64_full(b"code", &[], &[], true, Some(xml));
    // Chop the file off partway through the signature blob — a truncated
    // 8 MiB capture is exactly this shape.
    image.truncate(sig_off + 4);
    let parsed = first_image(&image).unwrap();
    assert!(parsed.has_code_signature); // the load command itself is intact
    assert_eq!(parsed.entitlements, None); // but the blob region is gone
}

#[test]
fn oversized_declared_datasize_does_not_panic_or_overread() {
    let xml = b"<plist><dict/></plist>";
    let (mut image, _, sig_off) = synth_macho_64_full(b"code", &[], &[], true, Some(xml));
    // Corrupt LC_CODE_SIGNATURE's datasize to claim far more than the
    // file actually holds.
    let lc_off = image
        .windows(4)
        .position(|w| w == LC_CODE_SIGNATURE.to_le_bytes())
        .expect("LC_CODE_SIGNATURE present");
    image[lc_off + 12..lc_off + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    let parsed = first_image(&image); // must not panic
    if let Some(img) = parsed {
        assert_eq!(img.entitlements, None);
    }
    let _ = sig_off;
}

#[test]
fn code_directory_flags_are_read_back() {
    let (adhoc, _, _) =
        synth_macho_64_full_with_cd_flags(b"code", &[], &[], true, None, Some(CS_ADHOC));
    assert_eq!(
        first_image(&adhoc).unwrap().code_directory_flags,
        Some(CS_ADHOC)
    );

    let (identity, _, _) =
        synth_macho_64_full_with_cd_flags(b"code", &[], &[], true, None, Some(0x10000));
    assert_eq!(
        first_image(&identity).unwrap().code_directory_flags,
        Some(0x10000)
    );
}

#[test]
fn cms_signature_presence_requires_a_non_empty_wrapper() {
    let cds = [(CSSLOT_CODEDIRECTORY, 0u32)];

    let (no_cms, _, _) =
        synth_macho_64_full_with_cds_and_cms(b"code", &[], &[], true, None, &cds, None);
    assert!(!first_image(&no_cms).unwrap().has_cms_signature);

    let (empty_cms, _, _) =
        synth_macho_64_full_with_cds_and_cms(b"code", &[], &[], true, None, &cds, Some(0));
    assert!(!first_image(&empty_cms).unwrap().has_cms_signature);

    let (real_cms, _, _) =
        synth_macho_64_full_with_cds_and_cms(b"code", &[], &[], true, None, &cds, Some(4));
    assert!(first_image(&real_cms).unwrap().has_cms_signature);
}

#[test]
fn no_code_directory_blob_is_none_not_zero() {
    let (image, _, _) = synth_macho_64_full(b"code", &[], &[], true, None);
    assert_eq!(first_image(&image).unwrap().code_directory_flags, None);
}

/// A second `LC_CODE_SIGNATURE` has no legal meaning — rather than guess
/// which one the kernel would honor, the whole slice is malformed and a
/// thin file yields no image at all (#37).
#[test]
fn duplicate_code_signature_command_makes_the_thin_slice_malformed() {
    let entitlements = br#"<?xml version="1.0"?><plist><dict>
            <key>com.apple.security.cs.disable-library-validation</key><true/>
        </dict></plist>"#;
    let image =
        synth_macho_64_duplicate_code_signature(b"code", Some(entitlements), Some(CS_ADHOC));
    assert!(
        first_image(&image).is_none(),
        "a duplicate LC_CODE_SIGNATURE must not silently keep or erase the first \
         signature's facts"
    );
}

/// As above, but as one slice of a fat binary: the malformed slice must
/// count as skipped rather than disappear silently or take down the
/// sibling slice (#37).
#[test]
fn duplicate_code_signature_in_one_fat_slice_is_skipped() {
    let (clean, _, _) =
        synth_macho_64_full(b"clean", &["/usr/lib/libSystem.B.dylib"], &[], false, None);
    let bad = synth_macho_64_duplicate_code_signature(b"bad", None, Some(CS_ADHOC));
    let fat = synth_fat(&[&clean, &bad]);

    let (images, skipped) = images_and_skipped(&fat);
    assert_eq!(images.len(), 1);
    assert_eq!(skipped, 1);
}

/// XNU accepts a CodeDirectory in any of 5 alternate slots
/// (`CSSLOT_ALTERNATE_CODEDIRECTORIES`..+4), not just slot 0 — an
/// attacker can put its only, ad-hoc CD there (#37).
#[test]
fn ad_hoc_flag_from_alternate_codedirectory_slot_only() {
    let (image, _, _) = synth_macho_64_full_with_cds(
        b"code",
        &[],
        &[],
        true,
        None,
        &[(CSSLOT_ALTERNATE_CODEDIRECTORIES, CS_ADHOC)],
    );
    let flags = first_image(&image).unwrap().code_directory_flags.unwrap();
    assert_ne!(flags & CS_ADHOC, 0);
}

/// A signed image whose SuperBlob holds exactly `blobs` (slot, blob).
fn image_with_blobs(blobs: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let index_len = 12 + 8 * blobs.len();
    let total = index_len + blobs.iter().map(|(_, b)| b.len()).sum::<usize>();
    let mut sb = Vec::new();
    sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    sb.extend_from_slice(&(total as u32).to_be_bytes());
    sb.extend_from_slice(&(blobs.len() as u32).to_be_bytes());
    let mut cursor = index_len as u32;
    for (slot, blob) in blobs {
        sb.extend_from_slice(&slot.to_be_bytes());
        sb.extend_from_slice(&cursor.to_be_bytes());
        cursor += blob.len() as u32;
    }
    for (_, blob) in blobs {
        sb.extend_from_slice(blob);
    }
    let (mut image, _, sig_off) = synth_macho_64_full(b"code", &[], &[], true, None);
    image.truncate(sig_off);
    image.extend_from_slice(&sb);
    // LC_CODE_SIGNATURE follows the 32-byte header and the 152-byte __TEXT command.
    let lc = 32 + 152;
    assert_eq!(&image[lc..lc + 4], &LC_CODE_SIGNATURE.to_le_bytes());
    image[lc + 12..lc + 16].copy_from_slice(&(sb.len() as u32).to_le_bytes());
    image
}

fn enforced_flags(blobs: &[(u32, Vec<u8>)]) -> Option<u32> {
    let img = first_image(&image_with_blobs(blobs)).unwrap();
    assert_eq!(img.signature_region, SignatureRegion::Read);
    img.code_directory_flags
}

/// xnu takes flags from the strongest CodeDirectory only: a weaker sha1
/// decoy can't add `CS_LINKER_SIGNED` to a hand ad-hoc sha256 one (#386).
#[test]
fn strongest_cd_flags() {
    let flags = enforced_flags(&[
        (
            CSSLOT_CODEDIRECTORY,
            code_directory_blob(CS_ADHOC | CS_LINKER_SIGNED, CS_HASHTYPE_SHA1),
        ),
        (
            CSSLOT_ALTERNATE_CODEDIRECTORIES,
            code_directory_blob(CS_ADHOC, CS_HASHTYPE_SHA256),
        ),
    ]);
    assert_eq!(flags, Some(CS_ADHOC));
}

/// A stronger ad-hoc CD in an alternate slot beats an identity CD in
/// slot 0, as in xnu (#37).
#[test]
fn stronger_alternate_cd_wins() {
    let flags = enforced_flags(&[
        (
            CSSLOT_CODEDIRECTORY,
            code_directory_blob(0x10000, CS_HASHTYPE_SHA1),
        ),
        (
            CSSLOT_ALTERNATE_CODEDIRECTORIES,
            code_directory_blob(CS_ADHOC, CS_HASHTYPE_SHA256),
        ),
    ]);
    assert_eq!(flags, Some(CS_ADHOC));
}

#[test]
fn tied_cds_first_wins() {
    let flags = enforced_flags(&[
        (
            CSSLOT_CODEDIRECTORY,
            code_directory_blob(CS_ADHOC, CS_HASHTYPE_SHA256),
        ),
        (
            CSSLOT_ALTERNATE_CODEDIRECTORIES,
            code_directory_blob(CS_ADHOC | CS_LINKER_SIGNED, CS_HASHTYPE_SHA256),
        ),
    ]);
    assert_eq!(flags, Some(CS_ADHOC));
}

/// A CD whose declared length ends before `hashType` is skipped, even
/// when the next blob's bytes would read as a stronger type.
#[test]
fn short_cd_skipped() {
    let mut short = code_directory_blob(CS_ADHOC | CS_LINKER_SIGNED, CS_HASHTYPE_SHA256);
    short[4..8].copy_from_slice(&20u32.to_be_bytes());
    let flags = enforced_flags(&[
        (CSSLOT_CODEDIRECTORY, short),
        (
            CSSLOT_ALTERNATE_CODEDIRECTORIES,
            code_directory_blob(CS_ADHOC, CS_HASHTYPE_SHA1),
        ),
    ]);
    assert_eq!(flags, Some(CS_ADHOC));
}

/// A CD of a hash type xnu rejects is skipped, not ranked.
#[test]
fn unknown_hash_type_skipped() {
    let flags = enforced_flags(&[
        (
            CSSLOT_CODEDIRECTORY,
            code_directory_blob(CS_ADHOC, CS_HASHTYPE_SHA256),
        ),
        (
            CSSLOT_ALTERNATE_CODEDIRECTORIES,
            code_directory_blob(CS_ADHOC | CS_LINKER_SIGNED, 9),
        ),
    ]);
    assert_eq!(flags, Some(CS_ADHOC));
}

/// A signature region fully held, but whose CodeDirectory blob is cut
/// short by `datasize` (`blob_off + 16 > sig_end`) — distinct from a
/// truncated *capture*: the parse of the header/load-commands must still
/// succeed, and the unreadable CD must not fabricate flags.
#[test]
fn code_directory_cut_short_by_datasize_yields_none_not_panic() {
    let (mut image, _, _) =
        synth_macho_64_full_with_cd_flags(b"code", &[], &[], true, None, Some(CS_ADHOC));
    let lc_off = image
        .windows(4)
        .position(|w| w == LC_CODE_SIGNATURE.to_le_bytes())
        .expect("LC_CODE_SIGNATURE present");
    // index (12 + 8*1 entry = 20 bytes) + 12 bytes into the 44-byte CD
    // blob: sig_end lands inside the CD, short of the flags field.
    let new_datasize = 20u32 + 12;
    image[lc_off + 12..lc_off + 16].copy_from_slice(&new_datasize.to_le_bytes());
    let parsed = first_image(&image).expect("full header/load-commands still parse");
    assert_eq!(parsed.code_directory_flags, None);
}

#[test]
fn dylib_and_rpath_counts_are_capped() {
    let many: Vec<String> = (0..=MAX_RPATHS).map(|i| format!("/tmp/{i}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let (image, _, _) = synth_macho_64_full(b"code", &[], &refs, false, None);
    let parsed = first_image(&image).unwrap();
    assert_eq!(parsed.rpaths.len(), MAX_RPATHS);
    assert!(!parsed.rpaths_complete && parsed.dylibs_complete);

    let (image, _, _) = synth_macho_64_full(b"code", &[], &refs[..MAX_RPATHS], false, None);
    assert!(first_image(&image).unwrap().rpaths_complete);

    let long = format!("@executable_path/{}/x", "a".repeat(MAX_LC_STR_BYTES));
    let (image, _, _) = synth_macho_64_full(b"code", &[&long], &[], false, None);
    assert!(!first_image(&image).unwrap().dylibs_complete);
}

/// A string of exactly `MAX_LC_STR_BYTES`, NUL right after, is read whole.
#[test]
fn lc_str_at_cap_is_whole() {
    let at_cap = format!("/usr/lib/{}", "a".repeat(MAX_LC_STR_BYTES - 9));
    assert_eq!(at_cap.len(), MAX_LC_STR_BYTES);
    let (image, _, _) = synth_macho_64_full(b"code", &[&at_cap], &[], false, None);
    let img = first_image(&image).unwrap();
    assert!(img.dylibs_complete);
    assert_eq!(img.dylibs, [at_cap.as_str()]);

    let over = format!("{at_cap}a");
    let (image, _, _) = synth_macho_64_full(b"code", &[&over], &[], false, None);
    assert!(!first_image(&image).unwrap().dylibs_complete);
}

#[test]
fn counts_unwalkable_fat_arches() {
    let (good, _, _) = synth_macho_64_full(b"good", &[], &[], false, None);
    let garbage: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0];
    let fat = synth_fat(&[&good, garbage]);
    let (images, skipped) = images_and_skipped(&fat);
    assert_eq!(images.len(), 1);
    assert_eq!(skipped, 1);
}

#[test]
fn thin_and_two_clean_slices_report_zero_skipped() {
    let (thin, _) = synth_macho_64(b"code");
    assert_eq!(images_and_skipped(&thin).1, 0);

    let (a, _, _) = synth_macho_64_full(b"aaaa", &[], &[], false, None);
    let (b, _, _) = synth_macho_64_full(b"bbbb", &[], &[], false, None);
    let fat = synth_fat(&[&a, &b]);
    let (images, skipped) = images_and_skipped(&fat);
    assert_eq!(images.len(), 2);
    assert_eq!(skipped, 0);
}

#[test]
fn an_implausible_fat_header_reports_zero_skipped_not_all_skipped() {
    // Java-.class-shaped header: not a fat binary at all, so this reads
    // as "nothing declared," not "every arch skipped."
    let mut v = vec![0xCA, 0xFE, 0xBA, 0xBE];
    v.extend_from_slice(&0x0000_0034u32.to_be_bytes());
    v.extend_from_slice(&[0u8; 64]);
    assert_eq!(images_and_skipped(&v), (Vec::new(), 0));
}

#[test]
fn a_fat_table_entry_pointing_past_eof_is_skipped_and_counted() {
    let (good, _, _) = synth_macho_64_full(b"good", &[], &[], false, None);
    let mut fat = synth_fat(&[&good, &good]);
    let total_len = fat.len() as u32;
    // Corrupt the second fat_arch's offset field (bytes 36..40: the
    // second 20-byte fat_arch entry starts at 28, offset is its 3rd u32)
    // to point past EOF.
    fat[36..40].copy_from_slice(&(total_len + 1000).to_be_bytes());
    let (images, skipped) = images_and_skipped(&fat);
    assert_eq!(images.len(), 1);
    assert_eq!(skipped, 1);
}

/// A `ByteSource` that reports a `source_len` bigger than the bytes it
/// can actually serve — the shape a stale, larger `file_len` takes after
/// the real object shrank underneath a loaded `ScanContext` with no
/// handle left to serve the difference (§10/§11.8).
struct StaleLenSource<'a> {
    data: &'a [u8],
    claimed_len: u64,
}

impl ByteSource for StaleLenSource<'_> {
    fn source_len(&self) -> u64 {
        self.claimed_len
    }

    fn held_len(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        self.data.read_range(off, len)
    }
}

/// A stale `source_len` far bigger than what's actually held must not
/// make `scan_ranged` read a real magic as "not Mach-O": the full head
/// read fails (nothing to serve past the held bytes), but the magic
/// itself is still recognized from what is held, so the result stays
/// `is_macho: true` with the unwalkable slice counted as skipped — never
/// a clean bill of health (§10/§11.8).
#[test]
fn scan_ranged_recognizes_a_thin_magic_when_the_full_head_read_fails() {
    let src = StaleLenSource {
        data: &[0xFE, 0xED, 0xFA, 0xCF], // MH_MAGIC_64
        claimed_len: u64::MAX,
    };
    let scan = scan_ranged(&src);
    assert!(scan.is_macho, "a real magic must not read as not Mach-O");
    assert!(scan.images.is_empty());
    assert_eq!(scan.skipped_slices, 1);
    assert!(!scan.fully_examined());
}

/// Same shape with a fat magic: the retry only recovers the magic
/// itself, not even `nfat_arch` — still undetermined, not clean.
#[test]
fn scan_ranged_recognizes_a_fat_magic_when_the_full_head_read_fails_before_nfat() {
    let src = StaleLenSource {
        data: &[0xCA, 0xFE, 0xBA, 0xBE], // FAT_MAGIC, nfat_arch unreadable
        claimed_len: u64::MAX,
    };
    let scan = scan_ranged(&src);
    assert!(
        scan.is_macho,
        "a real fat magic must not read as not Mach-O"
    );
    assert!(scan.images.is_empty());
    assert_eq!(scan.skipped_slices, 1);
    assert!(!scan.fully_examined());
}

/// The head read fell back to a short held prefix: an arch entry lying
/// beyond it is undetermined, so the file stays Mach-O with a skip.
#[test]
fn scan_ranged_short_fallback_head_leaves_later_arch_entries_undetermined() {
    let mut data = vec![0xCA, 0xFE, 0xBA, 0xBE];
    data.extend_from_slice(&2u32.to_be_bytes()); // nfat_arch = 2
    data.extend_from_slice(&[0u8; 8]); // cputype, cpusubtype
    data.extend_from_slice(&28u32.to_be_bytes()); // first offset: held zeros
    data.extend_from_slice(&[0u8; 8]); // size, align
    data.extend_from_slice(&[0u8; 4]); // bytes at offset 28: not a magic
    assert_eq!(data.len(), 32); // second entry (bytes 28..48) not held
    let src = StaleLenSource {
        data: &data,
        claimed_len: u64::MAX,
    };
    let scan = scan_ranged(&src);
    assert!(scan.is_macho);
    assert!(scan.skipped_slices >= 1);
    assert!(!scan.fully_examined());
}

/// A complete 4-byte file starting `CAFEBABE` is too short to be a real
/// fat header at all — it must not be read as an unwalkable Mach-O
/// (§10/§11.8: this is "checked and clean," not "couldn't check").
#[test]
fn scan_ranged_short_complete_file_with_fat_magic_is_not_macho() {
    let data: &[u8] = &[0xCA, 0xFE, 0xBA, 0xBE];
    let scan = scan_ranged(data);
    assert!(!scan.is_macho);
    assert_eq!(scan.skipped_slices, 0);
}

/// A `ByteSource` wrapping `data` but reporting a caller-chosen
/// `held_len` instead of `data.len()` — lets a test exercise the
/// offset-read path (bytes genuinely past what's in memory) against a
/// plain in-memory buffer, which would otherwise report its whole length
/// as held (§5.2, #45).
struct LimitedHeldSource<'a> {
    data: &'a [u8],
    held: u64,
}

impl ByteSource for LimitedHeldSource<'_> {
    fn source_len(&self) -> u64 {
        self.data.source_len()
    }

    fn held_len(&self) -> u64 {
        self.held
    }

    fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        self.data.read_range(off, len)
    }
}

/// A slice declaring more load-command bytes than `MAX_SIZEOFCMDS`, past
/// what's held in memory, is unwalkable by offset — it must count as
/// skipped, not silently vanish or take the sibling slice down with it.
#[test]
fn scan_ranged_counts_an_oversized_sizeofcmds_slice_as_skipped_past_the_held_bytes() {
    let (good, _, _) =
        synth_macho_64_full(b"good", &["/usr/lib/libSystem.B.dylib"], &[], false, None);
    let (mut bad, _, _) = synth_macho_64_full(b"bad", &[], &[], false, None);
    let huge = (MAX_SIZEOFCMDS as u32) + 1;
    bad[20..24].copy_from_slice(&huge.to_le_bytes()); // sizeofcmds, LE u32 @ offset 20
    let fat = synth_fat(&[&good, &bad]);

    let scan = scan_ranged(&LimitedHeldSource {
        data: &fat,
        held: 0,
    });
    assert!(scan.is_macho);
    assert_eq!(scan.images.len(), 1);
    assert_eq!(scan.skipped_slices, 1);
}

/// A thin Mach-O with a >2 MiB filler load command followed by a real
/// `LC_LOAD_DYLIB`, entirely inside the in-memory prefix: `MAX_SIZEOFCMDS`
/// must not stop this from walking to the dylib (§5.2, #45).
#[test]
fn scan_ranged_walks_past_an_oversized_filler_command_when_all_held() {
    let filler_len = MAX_SIZEOFCMDS + 4096;
    let bytes = tests_support::build_thin_with_filler_then_dylib(filler_len, "/tmp/evil.dylib");
    assert!(bytes.len() < crate::context::MAX_CONTENT_BYTES);

    let scan = scan_ranged(&bytes[..]);
    assert!(scan.is_macho);
    let image = scan.images.first().expect("the thin slice must be walked");
    assert_eq!(image.dylibs, vec!["/tmp/evil.dylib".to_string()]);
}

/// A thin Mach-O whose declared `sizeofcmds` overruns the whole (complete,
/// non-truncated) file, not just `MAX_SIZEOFCMDS`: none of that excess is
/// real I/O to bound, so the slice must still be walked up to EOF rather
/// than skipped outright (§5.2, #45).
#[test]
fn scan_ranged_walks_a_thin_slice_whose_sizeofcmds_overruns_the_whole_file() {
    let (mut bytes, _, _) = synth_macho_64_full(b"evil", &["/tmp/evil.dylib"], &[], false, None);
    let huge = 0x1000_0000u32; // far beyond both MAX_SIZEOFCMDS and the file itself
    bytes[20..24].copy_from_slice(&huge.to_le_bytes()); // sizeofcmds, LE u32 @ offset 20

    let scan = scan_ranged(&bytes[..]);
    assert!(scan.is_macho);
    assert_eq!(scan.skipped_slices, 0);
    let image = scan
        .images
        .first()
        .expect("the thin slice must still be walked");
    assert_eq!(image.dylibs, vec!["/tmp/evil.dylib".to_string()]);
}

/// An ≤8 MiB fat file of decoy slices, each declaring `sizeofcmds` near
/// `MAX_SIZEOFCMDS`, followed by one real, malicious slice: the whole
/// file is held in memory, so none of it should be charged against the
/// ranged budget, leaving it for the real slice (§5.2, #45).
#[test]
fn scan_ranged_decoy_slices_within_the_held_prefix_do_not_exhaust_the_budget() {
    const DECOY_COUNT: usize = 32;
    const DECOY_HEADER_LEN: usize = 32; // mach_header_64
    let (real, _, _) = synth_macho_64_full(b"evil", &["/tmp/evil.dylib"], &[], false, None);

    let nfat = DECOY_COUNT + 1;
    let header_len = 8 + 20 * nfat;
    let decoys_start = (header_len + 15) & !15;
    let real_off = decoys_start + DECOY_COUNT * DECOY_HEADER_LEN;

    let mut fat = Vec::new();
    fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    fat.extend_from_slice(&(nfat as u32).to_be_bytes());
    for i in 0..DECOY_COUNT {
        let off = decoys_start + i * DECOY_HEADER_LEN;
        fat.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
        fat.extend_from_slice(&(i as u32).to_be_bytes()); // cpusubtype (distinct)
        fat.extend_from_slice(&(off as u32).to_be_bytes()); // offset
        fat.extend_from_slice(&(DECOY_HEADER_LEN as u32).to_be_bytes()); // size
        fat.extend_from_slice(&0u32.to_be_bytes()); // align
    }
    fat.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
    fat.extend_from_slice(&(DECOY_COUNT as u32).to_be_bytes()); // cpusubtype
    fat.extend_from_slice(&(real_off as u32).to_be_bytes()); // offset
    fat.extend_from_slice(&(real.len() as u32).to_be_bytes()); // size
    fat.extend_from_slice(&0u32.to_be_bytes()); // align

    fat.resize(decoys_start, 0);
    for _ in 0..DECOY_COUNT {
        // A minimal, hollow (ncmds=0) mach_header_64 declaring a huge
        // sizeofcmds — real bytes, no load commands to actually walk.
        fat.extend_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]); // magic
        fat.extend_from_slice(&[0u8; 16]); // cputype, cpusubtype, filetype, ncmds=0
        fat.extend_from_slice(&(MAX_SIZEOFCMDS as u32).to_le_bytes()); // sizeofcmds
        fat.extend_from_slice(&[0u8; 8]); // flags, reserved
    }
    assert_eq!(fat.len(), real_off);
    fat.extend_from_slice(&real);

    // Pad well past every decoy's declared (header + sizeofcmds) span so
    // the whole file — decoys included — is genuinely all held.
    let min_len = decoys_start + DECOY_HEADER_LEN + MAX_SIZEOFCMDS + 4096;
    fat.resize(fat.len().max(min_len), 0);
    assert!(
        fat.len() < 8 * 1024 * 1024,
        "fixture must stay an <=8 MiB file"
    );

    let scan = scan_ranged(&fat[..]);
    assert!(scan.is_macho);
    let evil = scan
        .images
        .iter()
        .find(|img| img.dylibs.contains(&"/tmp/evil.dylib".to_string()))
        .expect("the real slice, last in the table, must still be examined");
    assert_eq!(evil.dylibs, vec!["/tmp/evil.dylib".to_string()]);
}

/// A `ByteSource` wrapper that counts every byte actually served, so a
/// test can confirm `scan_ranged` never reads past its own budget.
struct CountingSource<'a> {
    data: &'a [u8],
    served: std::cell::Cell<u64>,
}

impl ByteSource for CountingSource<'_> {
    fn source_len(&self) -> u64 {
        self.data.source_len()
    }

    fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let bytes = self.data.read_range(off, len)?;
        self.served.set(self.served.get() + bytes.len() as u64);
        Some(bytes)
    }
}

/// A `ByteSource` holding nothing in memory that records every range read.
struct RecordingSource<'a> {
    data: &'a [u8],
    reads: std::cell::RefCell<Vec<Range<u64>>>,
}

impl ByteSource for RecordingSource<'_> {
    fn source_len(&self) -> u64 {
        self.data.source_len()
    }

    fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        self.reads.borrow_mut().push(off..off + len as u64);
        self.data.read_range(off, len)
    }
}

/// Past what's held, each fat slice's header is read once: classify,
/// probe and load-command reads never overlap, and the result matches a
/// fully held scan.
#[test]
fn fat_slice_headers_are_read_once() {
    let (a, _, _) = synth_macho_64_full(b"a", &["/usr/lib/libA.dylib"], &[], true, None);
    let (b, _, _) = synth_macho_64_full(b"b", &["/usr/lib/libB.dylib"], &[], true, None);
    let offs = [0x10000usize, 0x20000];
    let mut fat = Vec::new();
    fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes());
    for (m, off) in [&a, &b].iter().zip(offs) {
        fat.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
        fat.extend_from_slice(&0u32.to_be_bytes()); // cpusubtype
        fat.extend_from_slice(&(off as u32).to_be_bytes());
        fat.extend_from_slice(&(m.len() as u32).to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes()); // align
    }
    for (m, off) in [&a, &b].iter().zip(offs) {
        fat.resize(off, 0);
        fat.extend_from_slice(m);
    }

    let src = RecordingSource {
        data: &fat,
        reads: std::cell::RefCell::new(Vec::new()),
    };
    let scan = scan_ranged(&src);
    assert_eq!(scan, scan_ranged(&fat[..]));
    assert_eq!(scan.images.len(), 2);
    let mut reads = src.reads.into_inner();
    reads.sort_by_key(|r| r.start);
    for pair in reads.windows(2) {
        assert!(pair[0].end <= pair[1].start, "{reads:?}");
    }
}

/// `read_known` with the held boundary inside the unknown rest charges
/// only the bytes past it, and a fat slice whose load commands straddle
/// that boundary scans as it does fully held.
#[test]
fn read_known_straddling_held_prefix() {
    let (a, _, _) = synth_macho_64_full(b"a", &["/usr/lib/libA.dylib"], &[], true, None);
    let (b, _, _) = synth_macho_64_full(b"b", &["/usr/lib/libB.dylib"], &[], true, None);
    let fat = synth_fat(&[&a, &b]);
    let off = fat_arch_offset(&fat, false, 1).unwrap();
    let held = off + 40; // inside slice b's load commands, past its probe
    let src = LimitedHeldSource { data: &fat, held };

    let len = 200;
    let mut budget = RangeBudget { remaining: 1000 };
    let known = &fat[off as usize..off as usize + 32];
    let got = read_known(&src, &mut budget, off, len, known).unwrap();
    assert_eq!(&got[..], &fat[off as usize..off as usize + len]);
    assert_eq!(budget.remaining, 1000 - (off + len as u64 - held));

    assert_eq!(scan_ranged(&src), scan_ranged(&fat[..]));
    assert_eq!(scan_ranged(&src).images.len(), 2);
}

/// A hostile fat table of `MAX_FAT_ARCHES` distinct offsets, each
/// pointing at its own big-ish (but otherwise ordinary) valid slice, must
/// stop reading once `MAX_RANGED_BYTES` is exhausted rather than walk
/// every declared arch — and must never read more than that budget while
/// doing it (#45; the fat-table analogue of #46's bogus-arch flood).
#[test]
fn scan_ranged_hostile_fat_table_stops_at_the_ranged_budget() {
    // One real slice with a single, deliberately huge LC_RPATH so each
    // copy of it is "big-ish" (~80 KiB) without needing thousands of
    // load commands.
    let huge_rpath = format!("/{}", "a".repeat(79_800));
    let (slice, _, _) = synth_macho_64_full(b"code", &[], &[&huge_rpath], false, None);

    let count = MAX_FAT_ARCHES as usize;
    let header_len = 8 + 20 * count;
    let stride = (slice.len() + 15) & !15; // 16-byte aligned, as `synth_fat` does
    let mut offsets = Vec::with_capacity(count);
    let mut cursor = (header_len + 15) & !15;
    for _ in 0..count {
        offsets.push(cursor);
        cursor += stride;
    }

    let total_slice_bytes = count as u64 * stride as u64;
    assert!(
        total_slice_bytes > MAX_RANGED_BYTES,
        "the fixture must actually exceed the budget to exercise it"
    );

    let mut fat = Vec::new();
    fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    fat.extend_from_slice(&(count as u32).to_be_bytes());
    for (i, &off) in offsets.iter().enumerate() {
        fat.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
        fat.extend_from_slice(&(i as u32).to_be_bytes()); // cpusubtype (distinct)
        fat.extend_from_slice(&(off as u32).to_be_bytes()); // offset
        fat.extend_from_slice(&(slice.len() as u32).to_be_bytes()); // size
        fat.extend_from_slice(&0u32.to_be_bytes()); // align
    }
    for &off in &offsets {
        fat.resize(off, 0);
        fat.extend_from_slice(&slice);
    }

    let counting = CountingSource {
        data: &fat,
        served: std::cell::Cell::new(0),
    };
    let scan = scan_ranged(&counting);

    assert!(scan.is_macho);
    assert!(
        scan.images.len() < count,
        "the budget must leave some declared arches unread"
    );
    assert_eq!(scan.images.len() + scan.skipped_slices, count);
    assert!(
        counting.served.get() <= MAX_RANGED_BYTES,
        "read {} bytes against a {MAX_RANGED_BYTES}-byte budget",
        counting.served.get()
    );
}

/// A signature region whose `dataoff + datasize` runs past an
/// authoritative source length is never read and is `PastEof`;
/// `has_code_signature` stays true (the load command itself is intact).
#[test]
fn scan_ranged_signature_past_source_len_is_past_eof() {
    let (mut image, _, sig_off) = synth_macho_64_full(b"code", &[], &[], true, None);
    let lc_off = image
        .windows(4)
        .position(|w| w == LC_CODE_SIGNATURE.to_le_bytes())
        .expect("LC_CODE_SIGNATURE present");
    let real_len = (image.len() - sig_off) as u32;
    let huge = real_len + 1000; // runs 1000 bytes past the end of the file
    image[lc_off + 12..lc_off + 16].copy_from_slice(&huge.to_le_bytes());

    let scan = scan_ranged(&image[..]);
    assert!(scan.is_macho);
    let img = scan.images.first().expect("thin slice should still parse");
    assert!(img.has_code_signature);
    assert_eq!(img.signature_region, SignatureRegion::PastEof);
    assert!(scan.fully_examined());
}

/// A read signature region whose SuperBlob can't be walked is `Malformed`
/// on both parse paths, and not fully examined.
#[test]
fn unwalkable_superblob_is_malformed_on_both_parse_paths() {
    use super::tests_support::{synth_macho_64_bad_superblob, SuperBlobFault};
    for fault in [
        SuperBlobFault::BadMagic,
        SuperBlobFault::TooManyBlobs,
        SuperBlobFault::ShortRegion,
        SuperBlobFault::IndexPastRegion,
        SuperBlobFault::BlobOffsetOutside,
    ] {
        let image = synth_macho_64_bad_superblob(fault);
        let parsed = first_image(&image).expect("parses");
        assert_eq!(
            parsed.signature_region,
            SignatureRegion::Malformed,
            "{fault:?}"
        );
        assert!(!parsed.signature_region.is_determined());
        let scan = scan_ranged(&image[..]);
        let img = scan.images.first().expect("thin slice");
        assert_eq!(
            img.signature_region,
            SignatureRegion::Malformed,
            "{fault:?}"
        );
        assert!(!scan.fully_examined());
    }
}

/// A valid SuperBlob stays `Read` on both parse paths.
#[test]
fn valid_superblob_stays_read_on_both_parse_paths() {
    let (image, _, _) = synth_macho_64_full(b"code", &[], &[], true, None);
    assert_eq!(
        first_image(&image).unwrap().signature_region,
        SignatureRegion::Read
    );
    let scan = scan_ranged(&image[..]);
    assert_eq!(scan.images[0].signature_region, SignatureRegion::Read);
    assert!(scan.fully_examined());
}

#[test]
fn text_found_past_a_nul() {
    let mut text = seg(
        b"__TEXT\0x",
        0x1000,
        0x2000,
        vec![(b"__text\0y", 0x400, 0x1800, 0)],
    );
    text.initprot = 5;
    let bytes = build_segments(true, &[text], &[], 0x3000);
    let img = first_image(&bytes).unwrap();
    assert_eq!(img.text_range, Some(0x1800..0x1c00));
    // Exemption lists still compare the whole field.
    assert!(!img.segments[0].is_named(b"__TEXT"));
}

#[test]
fn filetype_is_read_from_the_header() {
    let bytes = build_segments(true, &multi_segment_specs(), &[], 0x5000);
    assert_eq!(first_image(&bytes).unwrap().filetype, 2);
    let obj = tests_support::build_segments_typed(true, MH_OBJECT, &[], &[], 0x100);
    assert_eq!(first_image(&obj).unwrap().filetype, MH_OBJECT);
}

fn multi_segment_specs() -> Vec<SegSpec> {
    let mut data = seg(
        b"__DATA",
        0x3000,
        0x1000,
        vec![
            (b"__data", 0x100, 0x3000, 0),
            (b"__bss", 0x2000, 0, S_ZEROFILL),
        ],
    );
    data.maxprot = 3;
    data.initprot = 3;
    vec![
        seg(
            b"__TEXT",
            0x1000,
            0x2000,
            vec![
                (b"__text", 0x400, 0x1800, 0x8000_0400),
                (b"__const", 0x80, 0x1c00, 0),
            ],
        ),
        data,
        seg(b"__CUSTOM", 0x4000, 0x500, vec![]),
    ]
}

fn assert_multi_segment(img: &MachOImage) {
    assert!(img.segments_complete);
    assert_eq!(img.segments.len(), 3);
    let (text, data, custom) = (&img.segments[0], &img.segments[1], &img.segments[2]);
    assert!(text.is_named(b"__TEXT") && !text.is_named(b"__TEX"));
    assert_eq!(text.file_range, Some(0x1000..0x3000));
    assert_eq!((text.maxprot, text.initprot), (7, 5));
    assert_eq!(text.sections.len(), 2);
    assert!(text.sections[0].is_named(b"__text"));
    assert_eq!(text.sections[0].file_range, Some(0x1800..0x1c00));
    assert_eq!(text.sections[0].flags, 0x8000_0400);
    assert!(text.sections[1].is_named(b"__const"));
    assert_eq!(text.sections[1].file_range, Some(0x1c00..0x1c80));

    assert!(data.is_named(b"__DATA"));
    assert_eq!((data.maxprot, data.initprot), (3, 3));
    assert_ne!(data.maxprot & VM_PROT_WRITE, 0);
    assert_eq!(data.maxprot & VM_PROT_EXECUTE, 0);
    assert_eq!(data.sections[0].file_range, Some(0x3000..0x3100));
    assert!(data.sections[1].is_named(b"__bss"));
    assert_eq!(data.sections[1].file_range, None);
    assert_eq!(data.sections[1].flags & SECTION_TYPE, S_ZEROFILL);

    assert!(custom.is_named(b"__CUSTOM"));
    assert!(custom.sections.is_empty());
    assert_eq!(custom.file_range, Some(0x4000..0x4500));
    // text_range is unchanged by segment collection.
    assert_eq!(img.text_range, text.sections[0].file_range);
}

#[test]
fn collects_every_segment_and_section_64() {
    let bytes = build_segments(true, &multi_segment_specs(), &[], 0x5000);
    assert_multi_segment(&first_image(&bytes).unwrap());
}

#[test]
fn collects_every_segment_and_section_32() {
    let bytes = build_segments(false, &multi_segment_specs(), &[], 0x5000);
    let img = first_image(&bytes).unwrap();
    assert!(!img.is_64);
    assert_multi_segment(&img);
}

#[test]
fn fat_second_slice_segments_are_absolute_and_distinct() {
    let first = build_segments(true, &multi_segment_specs(), &[], 0x5000);
    let mut specs = multi_segment_specs();
    specs[0].sects[0].1 = 0x40; // make the slices differ
    let second = build_segments(true, &specs, &[], 0x5000);
    let fat = synth_fat(&[&first, &second]);

    let imgs = images(&fat);
    assert_eq!(imgs.len(), 2);
    assert_ne!(imgs[0].segments, imgs[1].segments);
    let off = imgs[1].segments[0].file_range.clone().unwrap().start;
    assert!(off > 0x1000, "ranges must be absolute, not slice-relative");
    assert_eq!(
        imgs[1].segments[0].sections[0].file_range,
        imgs[1].text_range
    );
}

#[test]
fn lying_nsects_collects_only_fitting_sections_and_walk_continues() {
    let mut sg = seg(
        b"__TEXT",
        0x1000,
        0x1000,
        vec![(b"__text", 0x10, 0x1000, 0), (b"__const", 0x10, 0x1100, 0)],
    );
    sg.nsects = Some(0xFFFF);
    let dylib = tests_support::lc_str_command(LC_LOAD_DYLIB, "/usr/lib/after.dylib");
    let bytes = build_segments(true, &[sg], &[dylib], 0x2000);
    let img = first_image(&bytes).unwrap();
    assert!(!img.segments_complete);
    assert_eq!(img.segments.len(), 1);
    assert_eq!(img.segments[0].sections.len(), 2);
    assert_eq!(img.dylibs, vec!["/usr/lib/after.dylib".to_string()]);
    assert_eq!(img.text_range, Some(0x1000..0x2000)); // nsects > MAX_NSECTS: segment fallback
}

#[test]
fn section_cap_marks_segments_incomplete_and_stops_at_the_cap() {
    let per_seg = 512usize;
    let nsegs = MAX_SECTIONS_PER_IMAGE / per_seg + 1;
    let specs: Vec<SegSpec> = (0..nsegs)
        .map(|_| seg(b"__S", 0, 0, vec![(b"__s", 1, 0x100, 0); per_seg]))
        .collect();
    let bytes = build_segments(true, &specs, &[], 0x200);
    let img = first_image(&bytes).unwrap();
    assert!(!img.segments_complete);
    let total: usize = img.segments.iter().map(|s| s.sections.len()).sum();
    assert_eq!(total, MAX_SECTIONS_PER_IMAGE);
}

#[test]
fn truncated_command_walk_marks_segments_incomplete() {
    let bytes = build_segments(true, &multi_segment_specs(), &[], 0x5000);
    assert!(images(&bytes)[0].segments_complete);
    // Header (32) + __TEXT command (72 + 2*80 = 232) + part of __DATA's.
    let cut = 32 + 232 + 100;
    let imgs = images(&bytes[..cut]);
    assert_eq!(imgs.len(), 1);
    assert!(!imgs[0].segments_complete);
    assert_eq!(imgs[0].segments.len(), 1);
    assert!(imgs[0].segments[0].is_named(b"__TEXT"));
}

#[test]
fn segment_cap_marks_segments_incomplete_and_walk_continues() {
    let specs: Vec<SegSpec> = (0..MAX_SEGMENTS + 1)
        .map(|_| seg(b"__S", 0, 0, vec![]))
        .collect();
    let dylib = tests_support::lc_str_command(LC_LOAD_DYLIB, "/usr/lib/after.dylib");
    let bytes = build_segments(true, &specs, &[dylib], 0x10);
    let img = first_image(&bytes).unwrap();
    assert!(!img.segments_complete);
    assert_eq!(img.segments.len(), MAX_SEGMENTS);
    assert_eq!(img.dylibs.len(), 1);
}

#[cfg(target_os = "macos")]
#[test]
fn usr_bin_true_segments_match_text_range() {
    let bytes = std::fs::read("/usr/bin/true").unwrap();
    let images = images(&bytes);
    assert!(!images.is_empty());
    for img in &images {
        let text = img
            .segments
            .iter()
            .find(|s| s.is_named(b"__TEXT"))
            .expect("__TEXT segment");
        let sect = text
            .sections
            .iter()
            .find(|s| s.is_named(b"__text"))
            .expect("__text section");
        assert!(sect.file_range.is_some());
        assert_eq!(sect.file_range, img.text_range);
        assert!(img.segments.iter().any(|s| s.is_named(b"__LINKEDIT")));
    }
}

/// Slices whose load commands overlap one already walked are skipped,
/// whatever the table order, so held bytes aren't re-parsed (#369).
#[test]
fn overlapping_slices_walked_once() {
    for reverse in [false, true] {
        let bytes = super::tests_support::overlapping_slices(64, 64, 1000, reverse);
        let scan = scan_ranged(bytes.as_slice());
        assert_eq!(scan.images.len(), 1, "reverse={reverse}");
        assert_eq!(scan.skipped_slices, 63, "reverse={reverse}");
        assert_eq!(scan.images[0].dylibs.len(), 64);
    }
}

/// Slices whose signatures overlap one already parsed keep it unread,
/// so a shared blob is parsed once (#369).
#[test]
fn shared_signature_parsed_once() {
    let xml = b"<plist><dict><key>k</key><true/></dict></plist>";
    for reverse in [false, true] {
        let bytes = super::tests_support::shared_signature_slices(16, xml, reverse);
        let scan = scan_ranged(bytes.as_slice());
        assert_eq!(scan.images.len(), 16, "reverse={reverse}");
        assert_eq!(scan.skipped_slices, 0, "reverse={reverse}");
        let (read, unread): (Vec<_>, Vec<_>) = scan
            .images
            .iter()
            .partition(|img| img.signature_region == SignatureRegion::Read);
        assert_eq!(read.len(), 1, "reverse={reverse}");
        assert_eq!(scan.images[0].signature_region, SignatureRegion::Read);
        assert_eq!(read[0].entitlements.as_deref(), Some(&xml[..]));
        assert_eq!(read[0].code_directory_flags, Some(super::CS_ADHOC));
        for img in unread {
            assert!(img.has_code_signature);
            assert_eq!(img.signature_region, SignatureRegion::Unread);
            assert_eq!(img.entitlements, None);
            assert_eq!(img.code_directory_flags, None);
        }
    }
}
