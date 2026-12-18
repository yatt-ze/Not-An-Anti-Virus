use super::*;

macro_rules! vector {
    ($name:literal) => {
        include_bytes!(concat!("../../../fixtures/formats/cpio/", $name, ".cpio")).as_slice()
    };
}

fn all_vectors() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("odc_valid", vector!("odc_valid")),
        ("newc_valid", vector!("newc_valid")),
        ("real_scripts", vector!("real_scripts")),
        ("system_odc", vector!("system_odc")),
        ("system_newc", vector!("system_newc")),
        ("bad_magic", vector!("bad_magic")),
        ("odc_non_octal", vector!("odc_non_octal")),
        ("newc_non_hex", vector!("newc_non_hex")),
        ("odc_namesize_zero", vector!("odc_namesize_zero")),
        ("odc_namesize_huge", vector!("odc_namesize_huge")),
        ("odc_filesize_huge", vector!("odc_filesize_huge")),
        ("newc_namesize_huge", vector!("newc_namesize_huge")),
        ("newc_filesize_huge", vector!("newc_filesize_huge")),
        ("odc_truncated_header", vector!("odc_truncated_header")),
        ("odc_truncated_name", vector!("odc_truncated_name")),
        ("odc_truncated_data", vector!("odc_truncated_data")),
        ("odc_no_trailer", vector!("odc_no_trailer")),
        ("empty", vector!("empty")),
        ("odc_trailer_only", vector!("odc_trailer_only")),
        ("odc_name_traversal", vector!("odc_name_traversal")),
        ("odc_name_absolute", vector!("odc_name_absolute")),
        ("odc_name_non_utf8", vector!("odc_name_non_utf8")),
        ("odc_entry_bomb", vector!("odc_entry_bomb")),
    ]
}

#[test]
fn reads_a_synthetic_odc_archive() {
    let a = parse(vector!("odc_valid"), &CpioLimits::default()).expect("should be cpio");
    assert!(a.is_complete());
    assert_eq!(a.entries.len(), 1);
    assert_eq!(a.entries[0].name, "preinstall");
    assert_eq!(a.entries[0].data, b"#!/bin/sh\nexit 0\n");
    assert!(a.entries[0].is_regular_file());
}

#[test]
fn reads_a_synthetic_newc_archive() {
    let a = parse(vector!("newc_valid"), &CpioLimits::default()).expect("should be cpio");
    assert!(a.is_complete());
    assert_eq!(a.entries.len(), 1);
    assert_eq!(a.entries[0].name, "preinstall");
    assert_eq!(a.entries[0].data, b"#!/bin/sh\nexit 0\n");
}

/// The archive a real `pkgbuild` package carries — synthetic headers can't
/// prove we read what the real tool emits.
#[test]
fn reads_the_real_pkgbuild_scripts_archive() {
    let a = parse(vector!("real_scripts"), &CpioLimits::default()).expect("should be cpio");
    assert!(a.is_complete(), "halted: {:?}", a.halted);
    let names: Vec<&str> = a.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec![".", "./preinstall"]);

    let script = a
        .entries
        .iter()
        .find(|e| e.name == "./preinstall")
        .expect("preinstall present");
    assert!(script.is_regular_file());
    let text = String::from_utf8_lossy(script.data);
    assert!(text.contains("curl -fsSL"));
    assert!(text.contains("base64 -d"));
    assert!(text.contains("osascript -e"));
    // The directory entry carries no data.
    let dir = a.entries.iter().find(|e| e.name == ".").expect("dir entry");
    assert!(!dir.is_regular_file());
    assert!(dir.data.is_empty());
}

/// Archives written by `/usr/bin/cpio` itself, in both formats.
#[test]
fn reads_archives_written_by_the_system_tool() {
    for name in ["system_odc", "system_newc"] {
        let bytes: &[u8] = if name == "system_odc" {
            vector!("system_odc")
        } else {
            vector!("system_newc")
        };
        let a = parse(bytes, &CpioLimits::default()).unwrap_or_else(|| panic!("{name}"));
        assert!(a.is_complete(), "{name} halted: {:?}", a.halted);
        let mut names: Vec<&str> = a.entries.iter().map(|e| e.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["postinstall", "preinstall"], "{name}");
        for e in &a.entries {
            assert_eq!(
                String::from_utf8_lossy(e.data),
                format!("#!/bin/sh\necho {}\n", e.name),
                "{name}/{}",
                e.name
            );
        }
    }
}

/// The full chain: `.pkg` heap bytes are gzip, and only after inflating a
/// cpio archive. Testing the layers separately would miss a mismatch.
#[test]
fn gzip_then_cpio_recovers_the_install_script() {
    let heap_bytes = include_bytes!("../../../fixtures/formats/gzip/real_scripts.in").as_slice();
    let archive_bytes = crate::formats::inflate::gzip_decompress(heap_bytes, 1 << 20)
        .expect("heap entry should be a gzip stream");
    let a = parse(&archive_bytes, &CpioLimits::default()).expect("should inflate to cpio");
    assert!(a.is_complete());
    let script = a
        .entries
        .iter()
        .find(|e| e.name.ends_with("preinstall"))
        .expect("preinstall present");
    assert!(String::from_utf8_lossy(script.data).contains("curl -fsSL"));
}

#[test]
fn non_cpio_input_is_not_a_cpio_archive() {
    assert!(parse(b"", &CpioLimits::default()).is_none());
    assert!(parse(b"#!/bin/sh\n", &CpioLimits::default()).is_none());
    assert!(parse(vector!("empty"), &CpioLimits::default()).is_none());
    // Right shape, wrong magic.
    assert!(parse(vector!("bad_magic"), &CpioLimits::default()).is_none());
}

#[test]
fn an_archive_of_only_a_trailer_is_complete_and_empty() {
    let a = parse(vector!("odc_trailer_only"), &CpioLimits::default()).expect("cpio");
    assert!(a.is_complete());
    assert!(a.entries.is_empty());
}

/// A truncated or malformed archive must surface as a halt, never a clean
/// short read (§10, §11.8).
#[test]
fn damage_halts_rather_than_reporting_a_clean_archive() {
    for name in [
        "odc_truncated_header",
        "odc_truncated_name",
        "odc_truncated_data",
        "odc_no_trailer",
        "odc_non_octal",
        "newc_non_hex",
        "odc_namesize_zero",
        "odc_namesize_huge",
        "odc_filesize_huge",
        "newc_namesize_huge",
        "newc_filesize_huge",
    ] {
        let bytes = all_vectors()
            .into_iter()
            .find(|(n, _)| *n == name)
            .map(|(_, b)| b)
            .expect("vector present");
        match parse(bytes, &CpioLimits::default()) {
            None => {} // not cpio at all is also acceptable
            Some(a) => assert!(
                !a.is_complete(),
                "{name}: damaged archive reported as complete with {} entries",
                a.entries.len()
            ),
        }
    }
}

/// Corrupts `ino`, a field this reader never consumes — pins the
/// all-fields strictness in `read_odc`/`read_newc`.
#[test]
fn garbage_in_an_unused_field_is_still_malformed() {
    for (name, bytes) in [
        ("odc_non_octal", vector!("odc_non_octal")),
        ("newc_non_hex", vector!("newc_non_hex")),
    ] {
        let a = parse(bytes, &CpioLimits::default())
            .unwrap_or_else(|| panic!("{name}: magic is intact, so this is still cpio"));
        assert_eq!(a.halted, Some(CpioHalt::Malformed), "{name}");
        assert!(a.entries.is_empty(), "{name}");
    }
}

#[test]
fn cut_short_is_the_member_whose_body_ran_out() {
    let cfg = CpioLimits::default();

    let a = parse(vector!("odc_valid"), &cfg).expect("cpio");
    assert!(a.cut_short.is_none());

    let a = parse(vector!("odc_truncated_data"), &cfg).expect("cpio");
    assert_eq!(a.halted, Some(CpioHalt::Truncated));
    assert!(a.entries.is_empty());
    let cut = a.cut_short.expect("cut-short member");
    assert_eq!(cut.name, "preinstall");
    assert!(cut.is_regular_file());
    assert!(cut.data.ends_with(b"#!/"));
    assert!(vector!("odc_truncated_data").ends_with(cut.data));

    // newc: cut eight bytes into the 17-byte body of `preinstall`.
    let newc = &vector!("newc_valid")[..0x84];
    let a = parse(newc, &cfg).expect("cpio");
    assert_eq!(a.halted, Some(CpioHalt::Truncated));
    let cut = a.cut_short.expect("cut-short member");
    assert_eq!(cut.name, "preinstall");
    assert_eq!(cut.data, b"#!/bin/s");

    // A bad magic after a whole member.
    let mut bytes = vector!("odc_no_trailer").to_vec();
    bytes.extend_from_slice(b"garbage-after-the-first-member");
    let a = parse(&bytes, &cfg).expect("cpio");
    assert_eq!(a.halted, Some(CpioHalt::Malformed));
    assert!(a.cut_short.is_none());

    // Truncated inside a header and inside a name.
    for name in [
        vector!("odc_truncated_header"),
        vector!("odc_truncated_name"),
    ] {
        let a = parse(name, &cfg).expect("cpio");
        assert_eq!(a.halted, Some(CpioHalt::Truncated));
        assert!(a.cut_short.is_none());
    }
}

#[test]
fn entry_limit_halts_the_walk() {
    let limits = CpioLimits {
        max_entries: 16,
        ..CpioLimits::default()
    };
    let a = parse(vector!("odc_entry_bomb"), &limits).expect("cpio");
    assert_eq!(a.halted, Some(CpioHalt::EntryLimit));
    assert_eq!(a.entries.len(), 16);
}

#[test]
fn byte_limit_halts_the_walk() {
    let limits = CpioLimits {
        max_total_bytes: 4,
        ..CpioLimits::default()
    };
    // odc_valid's single entry is 17 bytes, over the 4-byte ceiling.
    let a = parse(vector!("odc_valid"), &limits).expect("cpio");
    assert_eq!(a.halted, Some(CpioHalt::ByteLimit));
    assert!(a.entries.is_empty());
}

/// Names are reported exactly as recorded — a traversal or absolute name
/// is evidence for a rule, and must survive intact to be scored.
#[test]
fn hostile_names_are_reported_verbatim() {
    let a = parse(vector!("odc_name_traversal"), &CpioLimits::default()).expect("cpio");
    assert_eq!(
        a.entries.first().map(|e| e.name.as_str()),
        Some("../../../etc/passwd")
    );

    let a = parse(vector!("odc_name_absolute"), &CpioLimits::default()).expect("cpio");
    assert_eq!(
        a.entries.first().map(|e| e.name.as_str()),
        Some("/etc/passwd")
    );

    let a = parse(vector!("odc_name_non_utf8"), &CpioLimits::default()).expect("cpio");
    let e = a.entries.first().expect("one entry");
    assert!(e.name_lossy, "invalid UTF-8 in a name should be flagged");
    assert!(e.name.contains('\u{FFFD}'));
}

/// A truncated archive may still parse cleanly (block padding after the
/// trailer), but no prefix may yield *more* entries than the whole
/// archive — the signature of a reader running off its buffer.
#[test]
fn no_prefix_yields_more_than_the_whole_archive() {
    for (name, bytes) in all_vectors() {
        let full = parse(bytes, &CpioLimits::default())
            .map(|a| a.entries.len())
            .unwrap_or(0);
        for n in 0..bytes.len().min(600) {
            let Some(a) = parse(&bytes[..n], &CpioLimits::default()) else {
                continue;
            };
            assert!(
                a.entries.len() <= full,
                "{name}: prefix of {n} bytes yielded {} entries, whole archive has {full}",
                a.entries.len()
            );
        }
    }
}

#[test]
fn byte_corruption_never_panics_or_hangs() {
    for (_, bytes) in all_vectors() {
        for i in (0..bytes.len().min(400)).step_by(3) {
            for bit in [0u8, 3, 7] {
                let mut v = bytes.to_vec();
                if let Some(b) = v.get_mut(i) {
                    *b ^= 1 << bit;
                }
                let _ = parse(&v, &CpioLimits::default());
            }
        }
    }
}

// --- Streaming walk ---------------------------------------------------

/// Streams `data` in `chunk`-byte pieces.
fn stream(data: &[u8], chunk: usize, limits: StreamLimits) -> (Vec<StreamedMember>, StreamEnd) {
    let mut walk = CpioStream::new(limits);
    let mut members = Vec::new();
    for piece in data.chunks(chunk.max(1)) {
        members.extend(walk.push(piece));
    }
    let (last, end) = walk.finish();
    members.extend(last);
    (members, end)
}

/// [`parse`]'s view of `data` in [`stream`]'s terms, with no byte ceiling.
fn parsed_as_stream(data: &[u8], max_entries: usize) -> (Vec<StreamedMember>, StreamEnd) {
    let limits = CpioLimits {
        max_entries,
        max_total_bytes: usize::MAX,
    };
    let member = |e: &CpioEntry, end| StreamedMember {
        name: e.name.clone(),
        name_lossy: e.name_lossy,
        mode: e.mode,
        data: e.data.to_vec(),
        end,
    };
    match parse(data, &limits) {
        None => (
            Vec::new(),
            StreamEnd::NotCpio {
                raw: data.to_vec(),
                more: false,
            },
        ),
        Some(a) => (
            a.entries
                .iter()
                .map(|e| member(e, MemberEnd::Whole))
                .collect(),
            StreamEnd::Archive {
                halted: a.halted,
                cut_short: a.cut_short.as_ref().map(|e| member(e, MemberEnd::CutShort)),
            },
        ),
    }
}

const UNCAPPED: StreamLimits = StreamLimits {
    max_entries: 16,
    max_member_bytes: usize::MAX,
};

/// Without a cap in play, the stream sees what `parse` sees, however the
/// input is split: every vector, its prefixes, and some bit flips.
#[test]
fn a_stream_walks_as_parse_does_however_it_is_split() {
    for (name, bytes) in all_vectors() {
        let mut inputs: Vec<Vec<u8>> = (0..bytes.len().min(300))
            .map(|n| bytes[..n].to_vec())
            .collect();
        inputs.push(bytes.to_vec());
        // A newc member after an odc one, at an offset newc never aligns to.
        inputs.push([odc("a", b""), bytes.to_vec()].concat());
        for i in (0..bytes.len().min(200)).step_by(7) {
            let mut v = bytes.to_vec();
            v[i] ^= 0x10;
            inputs.push(v);
        }
        for input in &inputs {
            let want = parsed_as_stream(input, UNCAPPED.max_entries);
            for chunk in [1, 5, 76, 110, 111, 4096] {
                assert_eq!(
                    stream(input, chunk, UNCAPPED),
                    want,
                    "{name}: {} bytes in {chunk}-byte pieces",
                    input.len()
                );
            }
        }
    }
}

fn odc(name: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "070707000000000000100644000000000000000001000000{:011o}{:06o}{:011o}",
        0,
        name.len() + 1,
        body.len()
    )
    .into_bytes();
    v.extend_from_slice(name.as_bytes());
    v.push(0);
    v.extend_from_slice(body);
    v
}

/// A body over the cap is kept up to it and read past; the walk goes on.
#[test]
fn a_member_over_the_cap_is_kept_up_to_it_and_read_past() {
    let limits = StreamLimits {
        max_entries: 16,
        max_member_bytes: 100,
    };
    let big = vec![b'x'; 250];
    let archive = [
        odc("pad", &big),
        odc("preinstall", b"echo hi\n"),
        odc("TRAILER!!!", b""),
    ]
    .concat();
    for chunk in [1, 7, 100, 4096] {
        let (members, end) = stream(&archive, chunk, limits);
        assert_eq!(members.len(), 2, "{chunk}");
        assert_eq!(members[0].end, MemberEnd::OverCap);
        assert_eq!(members[0].data, &big[..100]);
        assert_eq!(members[1].end, MemberEnd::Whole);
        assert_eq!(members[1].data, b"echo hi\n");
        assert_eq!(
            end,
            StreamEnd::Archive {
                halted: None,
                cut_short: None
            }
        );
    }
    // Exactly the cap is whole; cut inside an over-cap body is cut short.
    let (members, _) = stream(&odc("f", &big[..100]), 9, limits);
    assert_eq!(members[0].end, MemberEnd::Whole);
    let (members, end) = stream(&odc("f", &big)[..200], 9, limits);
    assert!(members.is_empty());
    let StreamEnd::Archive {
        halted: Some(CpioHalt::Truncated),
        cut_short: Some(cut),
    } = end
    else {
        panic!("{end:?}");
    };
    assert_eq!((cut.end, cut.data.len()), (MemberEnd::CutShort, 100));
}

/// Bodies are walked in place: only an unfinished header is copied.
#[test]
fn a_stream_copies_only_unfinished_headers() {
    let limits = StreamLimits {
        max_entries: 16,
        max_member_bytes: 100,
    };
    let archive = [odc("big", &[b'x'; 5000]), odc("next", b"")].concat();
    let mut walk = CpioStream::new(limits);
    // Through the first body and into the second header.
    let members = walk.push(&archive[..archive.len() - 40]);
    assert_eq!(members.len(), 1);
    assert!(walk.buf.len() <= NEWC_HEADER, "{}", walk.buf.len());
    // The last header is short of the lookahead until the end.
    assert!(walk.push(&archive[archive.len() - 40..]).is_empty());
    let (members, _) = walk.finish();
    assert_eq!(members.len(), 1);
}

/// The other ceilings: names, member count, and non-cpio bytes kept.
#[test]
fn stream_limits_halt_or_bound_the_walk() {
    let limits = StreamLimits {
        max_entries: 2,
        max_member_bytes: 8,
    };
    let halted = |data: &[u8]| match stream(data, 3, limits).1 {
        StreamEnd::Archive { halted, .. } => halted,
        StreamEnd::NotCpio { .. } => panic!("cpio"),
    };
    assert_eq!(halted(&odc("a-long-name", b"")), Some(CpioHalt::ByteLimit));
    let three = [odc("a", b""), odc("b", b""), odc("c", b"")].concat();
    assert_eq!(halted(&three), Some(CpioHalt::EntryLimit));
    assert_eq!(stream(&three, 3, limits).0.len(), 2);
    assert_eq!(
        stream(b"#!/bin/sh\necho hi\n", 3, limits).1,
        StreamEnd::NotCpio {
            raw: b"#!/bin/s".to_vec(),
            more: true
        }
    );
    assert_eq!(
        stream(b"0707", 3, limits).1,
        StreamEnd::NotCpio {
            raw: b"0707".to_vec(),
            more: false
        }
    );
}

#[test]
fn numeric_fields_reject_anything_but_digits() {
    assert_eq!(parse_radix(b"000755", 8), Some(0o755));
    assert_eq!(parse_radix(b"0000001C", 16), Some(28));
    assert_eq!(parse_radix(b"", 8), None);
    assert_eq!(parse_radix(b"00 755", 8), None);
    assert_eq!(parse_radix(b"+00755", 8), None); // from_str_radix would accept
    assert_eq!(parse_radix(b"00075\0", 8), None);
    assert_eq!(parse_radix(b"000778", 8), None); // 8 is not an octal digit
    assert_eq!(parse_radix(b"FFFFFFFF", 16), Some(0xFFFF_FFFF));
}

/// A `TRAILER!!!` without its NUL is a member, as in libarchive; the walk
/// reads on to the members after it.
#[test]
fn nul_less_trailer() {
    let mut fake = format!(
        "070707000000000000100644000000000000000001000000{:011o}{:06o}{:011o}",
        0, 10, 0
    )
    .into_bytes();
    fake.extend_from_slice(b"TRAILER!!!");
    let data = [
        odc("readme", b"echo hi\n"),
        fake,
        odc("postinstall", b"echo marker\n"),
        odc("TRAILER!!!", b""),
    ]
    .concat();
    let names = ["readme", "TRAILER!!!", "postinstall"];
    let a = parse(&data, &CpioLimits::default()).expect("cpio");
    assert!(a.is_complete());
    let got: Vec<_> = a.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(got, names);
    let (members, end) = stream(&data, 7, UNCAPPED);
    let got: Vec<_> = members.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(got, names);
    assert!(matches!(end, StreamEnd::Archive { halted: None, .. }));
}
