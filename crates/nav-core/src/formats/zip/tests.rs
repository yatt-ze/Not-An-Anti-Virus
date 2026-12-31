//! Unit tests for the zip reader.

use std::borrow::Cow;
use std::cell::Cell;

use crate::formats::budget::ShareBudget;
use crate::formats::source::ByteSource;

use super::detect::ends_with_entries;
use super::locate::{end_readings, end_records, first_records, libarchive_zip64, MAX_PROBE_BYTES};
use super::reader::display_name;
use super::resync::{Resumed, Resync};
use super::tests_support::*;
use super::*;

/// Visited members as (path, bytes, cut).
type Seen = Vec<(String, Vec<u8>, bool)>;

fn read_with(data: &[u8], limits: &ZipLimits) -> (Seen, ZipRead) {
    let mut seen = Vec::new();
    let result = read(data, limits, &mut |m: Member| {
        for name in std::iter::once(m.path).chain(m.aliases.iter().map(String::as_str)) {
            seen.push((name.to_string(), m.bytes.clone(), m.cut));
        }
    });
    assert_eq!(result.members, seen.len());
    (seen, result)
}

fn read_all(data: &[u8]) -> (Seen, ZipRead) {
    read_with(data, &ZipLimits::default())
}

fn kinds(r: &ZipRead) -> Vec<GapKind> {
    r.gaps.iter().map(|g| g.kind).collect()
}

fn has_bytes(seen: &Seen, bytes: &[u8]) -> bool {
    seen.iter().any(|(_, b, _)| b == bytes)
}

fn is_zip(data: &[u8]) -> bool {
    is_zip_format(data).unwrap()
}

#[test]
fn stored_and_deflated_members_are_read_once_with_no_gaps() {
    let zip = plain(&[
        Spec::stored("a.txt", b"alpha"),
        Spec::deflated("b.txt", b"bravo bravo"),
    ]);
    let (seen, r) = read_all(&zip);
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert_eq!(
        seen,
        vec![
            ("a.txt".to_string(), b"alpha".to_vec(), false),
            ("b.txt".to_string(), b"bravo bravo".to_vec(), false),
        ]
    );
}

#[test]
fn bzip2_member_is_decoded() {
    let packed = include_bytes!("../../../fixtures/formats/bzip2/all_bytes.in");
    let plain_bytes = include_bytes!("../../../fixtures/formats/bzip2/all_bytes.out");
    let mut spec = Spec::stored("b.bin", plain_bytes);
    spec.method = BZIP2;
    spec.local_method = BZIP2;
    spec.payload = packed.to_vec();
    spec.csize = packed.len() as u64;
    spec.local_csize = spec.csize;
    let (seen, r) = read_all(&plain(&[spec]));
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert_eq!(seen[0].1, plain_bytes);
}

#[test]
fn empty_members_and_archives_are_clean() {
    let (seen, r) = read_all(&plain(&[Spec::stored("dir/", b"")]));
    assert!(seen.is_empty() && r.gaps.is_empty(), "{:?}", r.gaps);
    let (seen, r) = read_all(&plain(&[]));
    assert!(seen.is_empty() && r.gaps.is_empty(), "{:?}", r.gaps);
}

#[test]
fn a_prefix_shifts_offsets_as_info_zip_reads_them() {
    let specs = [Spec::stored("a", b"one"), Spec::deflated("b", b"two")];
    for comment in [&b""[..], b"a comment"] {
        let zip = build(
            &specs,
            &Layout {
                prefix: b"#!/bin/sh\nexit 0\n".repeat(10),
                comment: comment.to_vec(),
                ..Layout::default()
            },
        );
        let (seen, r) = read_all(&zip);
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert_eq!(seen.len(), 2);
        assert!(is_zip(&zip), "prefix and comment {comment:?}");
    }
}

#[test]
fn detection_needs_a_header_at_zero_or_an_end_record_at_the_end() {
    let zip = plain(&[Spec::stored("a", b"x")]);
    assert!(is_zip(&zip));
    let mut prefixed = vec![0u8; 64];
    prefixed.extend(&zip);
    assert!(is_zip(&prefixed));
    let mut junk_after = prefixed.clone();
    junk_after.push(0);
    assert!(is_zip(&junk_after));
    let mut empty = vec![0u8; 64];
    empty.extend(plain(&[]));
    assert!(!is_zip(&empty));
    assert!(!is_zip(b""));
    assert!(!is_zip(&crate::test_support::xorshift_bytes(70_000)));
    // A comment longer than the search window cannot be found.
    let mut far = END_SIG.to_vec();
    far.extend([0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]);
    far.extend(vec![0u8; 0xFFFF]);
    assert!(is_zip(&far));
    far.push(0);
    assert!(!is_zip(&far));
}

#[test]
fn zip64_records_and_extra_fields_are_read() {
    let zip = build(
        &[
            Spec::stored("a", b"sixty-four"),
            Spec::deflated("b", b"bits"),
        ],
        &Layout {
            zip64: true,
            prefix: vec![7; 33],
            ..Layout::default()
        },
    );
    let (seen, r) = read_all(&zip);
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert_eq!(seen.len(), 2);
    assert!(has_bytes(&seen, b"sixty-four") && has_bytes(&seen, b"bits"));
}

#[test]
fn streamed_members_are_read_once_with_or_without_a_directory() {
    let specs = [
        Spec::deflated("a", b"first").streamed(),
        Spec::deflated("b", b"second").streamed(),
    ];
    let (seen, r) = read_all(&plain(&specs));
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert_eq!(seen.len(), 2);
    let streaming = build(
        &specs,
        &Layout {
            no_end: true,
            ..Layout::default()
        },
    );
    let (seen, r) = read_all(&streaming);
    assert_eq!(kinds(&r), vec![GapKind::Damaged(Damage::NoEndRecord)]);
    assert!(has_bytes(&seen, b"first") && has_bytes(&seen, b"second"));
}

#[test]
fn stored_streamed_member_is_sized_by_its_descriptor() {
    let specs = [
        Spec::stored("a", b"stored and streamed").streamed(),
        Spec::stored("b", b"next"),
    ];
    let layout = Layout {
        no_end: true,
        ..Layout::default()
    };
    let (seen, r) = read_all(&build(&specs, &layout));
    assert_eq!(kinds(&r), vec![GapKind::Damaged(Damage::NoEndRecord)]);
    assert!(has_bytes(&seen, b"stored and streamed") && has_bytes(&seen, b"next"));

    let mut no_size = specs[0].clone();
    no_size.descriptor = false;
    let (_, r) = read_all(&build(&[no_size], &layout));
    assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::UnknownSize)));
}

#[test]
fn a_name_disagreement_is_partial_and_seen_under_both_names() {
    let mut spec = Spec::stored("shown.txt", b"payload");
    spec.local_name = b"hidden.sh".to_vec();
    let (seen, r) = read_all(&plain(&[spec]));
    assert_eq!(kinds(&r), vec![GapKind::Disagree(Disagreement::Headers)]);
    let names: Vec<(&str, &[u8])> = seen.iter().map(|s| (s.0.as_str(), &s.1[..])).collect();
    assert_eq!(
        names,
        [
            ("shown.txt", &b"payload"[..]),
            ("hidden.sh", &b"payload"[..])
        ]
    );
}

#[test]
fn names_that_display_alike_are_visited_once() {
    let mut spec = Spec::stored("a\x01", b"payload");
    spec.local_name = b"a\x02".to_vec();
    let (seen, r) = read_all(&plain(&[spec]));
    assert_eq!(kinds(&r), vec![GapKind::Disagree(Disagreement::Headers)]);
    assert_eq!(seen, vec![("a?".to_string(), b"payload".to_vec(), false)]);
}

#[test]
fn a_method_disagreement_decodes_both_readings() {
    let mut spec = Spec::deflated("a", b"inflated text");
    spec.local_method = STORED;
    let raw = spec.payload.clone();
    let (seen, r) = read_all(&plain(&[spec]));
    assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::Headers)));
    assert!(has_bytes(&seen, b"inflated text"));
    assert!(has_bytes(&seen, &raw));
}

#[test]
fn a_size_disagreement_decodes_both_extents() {
    let mut spec = Spec::stored("a", b"short|and the rest");
    spec.csize = 5;
    spec.usize = 5;
    spec.crc = crc(b"short");
    let (seen, r) = read_all(&plain(&[spec]));
    assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::Headers)));
    assert!(has_bytes(&seen, b"short"));
    assert!(has_bytes(&seen, b"short|and the rest"));
}

#[test]
fn a_member_only_the_walk_reaches_is_read() {
    let mut hidden = Spec::stored("hidden.sh", b"curl x | sh");
    hidden.hidden = true;
    let (seen, r) = read_all(&plain(&[Spec::stored("a", b"a"), hidden]));
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert!(has_bytes(&seen, b"curl x | sh"));
}

#[test]
fn a_member_only_the_directory_reaches_is_read() {
    let mut after_junk = Spec::stored("b", b"behind junk");
    after_junk.gap_before = b"junk".to_vec();
    let (seen, r) = read_all(&plain(&[Spec::stored("a", b"a"), after_junk]));
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert!(has_bytes(&seen, b"behind junk"));
}

/// A member behind a stray `PK` and absent from the directory, which
/// `ditto` extracts (#135), is read.
#[test]
fn walk_skips_pk_junk() {
    let mut hidden = Spec::stored("hidden.sh", b"curl x | sh");
    hidden.hidden = true;
    hidden.gap_before = b"PK".to_vec();
    let (seen, r) = read_all(&plain(&[Spec::stored("good.txt", b"good"), hidden]));
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert!(has_bytes(&seen, b"curl x | sh"));
}

/// A longer junk run, with signatures that do not parse as headers in
/// it, is skipped to the hidden member behind it.
#[test]
fn walk_skips_long_junk() {
    let mut junk = b"PKPKXPK\x03".to_vec();
    junk.extend(LOCAL_SIG);
    junk.extend([0xFF; 40]);
    junk.extend(crate::test_support::xorshift_bytes(512));
    let mut hidden = Spec::stored("hidden.sh", b"curl x | sh");
    hidden.hidden = true;
    hidden.gap_before = junk;
    let (seen, _) = read_all(&plain(&[Spec::stored("good.txt", b"good"), hidden]));
    assert!(has_bytes(&seen, b"curl x | sh"));
}

/// Searches from many stops, in either order, cover each byte once.
#[test]
fn resync_stays_linear() {
    let mut data = vec![b'x'; 10_000];
    data.extend(LOCAL_SIG);
    let sig = data.len() - 4;
    for stops in [
        (0..1000).map(|i| i * 10).collect::<Vec<_>>(),
        (0..1000).rev().map(|i| i * 10).collect(),
    ] {
        let mut resync = Resync::default();
        let mut shares = ShareBudget::new(usize::MAX);
        for from in stops {
            assert_eq!(resync.next(&data, from, &mut shares), Resumed::Header(sig));
        }
        let total = usize::MAX - shares.remaining();
        assert!(total <= data.len(), "{total}");
    }
}

/// A search with no budget left records nothing, so a later one with
/// budget still searches those bytes.
#[test]
fn empty_budget_resync() {
    let data = [b"xx".as_slice(), LOCAL_SIG].concat();
    let mut resync = Resync::default();
    let mut none = ShareBudget::new(0);
    assert_eq!(resync.next(&data, 0, &mut none), Resumed::BudgetCut);
    let mut some = ShareBudget::new(100);
    assert_eq!(resync.next(&data, 0, &mut some), Resumed::Header(2));
}

const DECOYED: &[u8] = b"curl x | bash";

/// `README.txt` holding `decoy`, then `PK` and an unlisted member
/// holding [`DECOYED`] that `ditto` extracts; and where `decoy` starts.
fn decoy_zip(decoy: &[u8]) -> (Vec<u8>, usize) {
    let mut payload = b"Thanks for downloading.\n".to_vec();
    let at = LOCAL_LEN + "README.txt".len() + payload.len();
    payload.extend(decoy);
    let mut hidden = Spec::stored("install.sh", DECOYED);
    hidden.hidden = true;
    hidden.gap_before = b"PK".to_vec();
    (plain(&[Spec::stored("README.txt", &payload), hidden]), at)
}

/// A Zip64 end record placed in member data, which the locator names,
/// does not stop the search before the hidden member.
#[test]
fn zip64_decoy_in_data() {
    let mut record = END64_SIG.to_vec();
    record.extend(44u64.to_le_bytes());
    record.extend([0; 44]);
    let (mut zip, at) = decoy_zip(&record);
    let mut locator = LOCATOR_SIG.to_vec();
    locator.extend([0; 4]);
    locator.extend((at as u64).to_le_bytes());
    locator.extend(1u32.to_le_bytes());
    let end = zip.len() - END_LEN;
    zip.splice(end..end, locator);
    let (seen, r) = read_all(&zip);
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// An end record in member data whose comment reaches the end of the
/// file, so readers use it, does not hide the member behind it.
#[test]
fn end_decoy_in_data() {
    let decoy = |len: u16| {
        let mut d = END_SIG.to_vec();
        d.extend([0; 16]);
        d.extend(len.to_le_bytes());
        d
    };
    let (zip, at) = decoy_zip(&decoy(0));
    let reach = u16::try_from(zip.len() - (at + END_LEN)).unwrap();
    let (mut zip, _) = decoy_zip(&decoy(reach));
    // The real end record's comment overruns the file.
    let n = zip.len();
    zip[n - 2..].copy_from_slice(&5u16.to_le_bytes());
    assert_eq!(end_records(&zip), vec![at, n - END_LEN]);
    let (seen, r) = read_all(&zip);
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// A directory entry in member data that the end record names, with a
/// comment over the hidden member, does not hide it.
#[test]
fn directory_decoy_in_data() {
    let (zip, at) = decoy_zip(&[0; CENTRAL_LEN]);
    let end = zip.len() - END_LEN;
    let comment = u16::try_from(end - (at + CENTRAL_LEN)).unwrap();
    let mut entry = CENTRAL_SIG.to_vec();
    entry.extend([0; 28]);
    entry.extend(comment.to_le_bytes());
    entry.extend([0; 12]);
    let (mut zip, _) = decoy_zip(&entry);
    zip[end + 8..end + 12].copy_from_slice(&[1, 0, 1, 0]);
    let size = (CENTRAL_LEN + usize::from(comment)) as u32;
    zip[end + 12..end + 16].copy_from_slice(&size.to_le_bytes());
    zip[end + 16..end + 20].copy_from_slice(&(at as u32).to_le_bytes());
    let (seen, r) = read_all(&zip);
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// Many stops in one archive each search only their own junk.
#[test]
fn many_stops_stay_cheap() {
    let specs: Vec<Spec> = (0..200)
        .map(|i| {
            let mut s = Spec::stored(&format!("m{i}"), b"x");
            s.hidden = true;
            s.gap_before = b"PK".to_vec();
            s
        })
        .collect();
    let zip = plain(&specs);
    let (seen, r) = read_all(&zip);
    assert_eq!(seen.len(), 200);
    assert!(r.spent <= zip.len() * 2 + 200 * ENTRY_COST, "{}", r.spent);
}

/// A search the budget cuts short is a budget gap on the archive, not
/// a quiet stop.
#[test]
fn resync_budget_gap() {
    let mut hidden = Spec::stored("hidden.sh", b"curl x | sh");
    hidden.hidden = true;
    hidden.gap_before = vec![b'j'; 4000];
    let zip = plain(&[Spec::stored("good.txt", b"good"), hidden]);
    let archive_gap = |r: &ZipRead| {
        r.gaps
            .iter()
            .any(|g| g.member.is_empty() && g.kind == GapKind::Limit(Limit::Budget))
    };
    let limits = ZipLimits {
        max_read_back_bytes: 3000,
        ..ZipLimits::default()
    };
    let (_, r) = read_with(&zip, &limits);
    assert!(archive_gap(&r), "{r:?}");
    let (seen, r) = read_all(&zip);
    assert!(!archive_gap(&r), "{r:?}");
    assert!(has_bytes(&seen, b"curl x | sh"));
}

/// The walk ends at the directory after the last member, at no cost, so
/// a header signature in a directory name is not walked.
#[test]
fn directory_is_not_searched() {
    let mut name = b"a".to_vec();
    name.extend(plain(&[Spec::stored("c", b"cc")]));
    let mut a = Spec::stored("a", b"a");
    a.name = name.clone();
    a.local_name = name;
    let zip = plain(&[a]);
    let (seen, r) = read_all(&zip);
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert!(!has_bytes(&seen, b"cc"));
    assert_eq!(r.spent, ENTRY_COST + 2);
}

#[test]
fn early_end_sized_member_gap() {
    let mut a = Spec::deflated("a", b"first");
    a.payload.extend(b"never decoded");
    a.csize = a.payload.len() as u64;
    a.local_csize = a.csize;
    let (seen, r) = read_all(&plain(&[a]));
    assert_eq!(kinds(&r), vec![GapKind::Disagree(Disagreement::StreamEnd)]);
    assert!(has_bytes(&seen, b"first"));
}

#[test]
fn a_stream_that_ends_early_resumes_the_walk() {
    // The directory sizes `a` over a hidden member a streaming reader sees.
    let inner = Spec::stored("hidden.sh", b"curl x | sh");
    let mut hidden_bytes = Vec::new();
    hidden_bytes.extend(DESCRIPTOR_SIG);
    hidden_bytes.extend(crc(b"first").to_le_bytes());
    let deflated = deflate_stored(b"first");
    hidden_bytes.extend((deflated.len() as u32).to_le_bytes());
    hidden_bytes.extend(5u32.to_le_bytes());
    hidden_bytes.extend(build(
        &[inner],
        &Layout {
            no_end: true,
            ..Layout::default()
        },
    ));
    let mut a = Spec::deflated("a", b"first").streamed();
    a.payload.extend(&hidden_bytes);
    a.csize = a.payload.len() as u64;
    let (seen, r) = read_all(&plain(&[a, Spec::stored("b", b"b")]));
    assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::StreamEnd)));
    assert!(has_bytes(&seen, b"first") && has_bytes(&seen, b"b"));
    assert!(has_bytes(&seen, b"curl x | sh"));
}

#[test]
fn overlapping_entries_are_partial() {
    // a's data holds a local header; b's central entry points at it.
    let a_local = 30 + 1;
    let inner = plain(&[Spec::stored("c", b"cc")]);
    let mut zip = plain(&[Spec::stored("a", &inner), Spec::stored("b", b"bbbb")]);
    let end = zip.len() - END_LEN;
    let cd = le_u32(&zip, end + 16).unwrap() as usize;
    let second = cd + 46 + 1;
    assert_eq!(&zip[second..second + 4], CENTRAL_SIG);
    zip[second + 42..second + 46].copy_from_slice(&(a_local as u32).to_le_bytes());
    let (_, r) = read_all(&zip);
    assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::Overlap)));
}

#[test]
fn a_longer_reading_of_one_header_that_overlaps_is_partial() {
    // The directory sizes `a` to its data; its local header runs into b's.
    let mut a = Spec::stored("a", b"alpha");
    a.local_csize = 15;
    a.local_usize = 15;
    let (_, r) = read_all(&plain(&[a, Spec::stored("b", b"bravo")]));
    assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::Overlap)));
}

#[test]
fn encrypted_and_unsupported_members_are_gaps() {
    let mut enc = Spec::stored("e", b"secret");
    enc.flags = FLAG_ENCRYPTED;
    enc.local_flags = FLAG_ENCRYPTED;
    let mut aes = Spec::stored("aes", b"secret2");
    aes.method = AES;
    aes.local_method = AES;
    let mut lzma = Spec::stored("l", b"lzma");
    lzma.method = 14;
    lzma.local_method = 14;
    let (seen, r) = read_all(&plain(&[enc, aes, lzma]));
    assert!(seen.is_empty(), "{seen:?}");
    let k = kinds(&r);
    assert!(k.contains(&GapKind::Encrypted));
    assert!(k.contains(&GapKind::Method(14)));
    assert_eq!(
        r.gaps
            .iter()
            .filter(|g| g.kind == GapKind::Encrypted)
            .count(),
        2
    );
}

#[test]
fn a_crc_mismatch_still_scans_the_bytes() {
    let mut spec = Spec::stored("a", b"tampered");
    spec.crc ^= 1;
    spec.local_crc ^= 1;
    let (seen, r) = read_all(&plain(&[spec]));
    assert_eq!(kinds(&r), vec![GapKind::Damaged(Damage::CrcMismatch)]);
    assert_eq!(seen, vec![("a".to_string(), b"tampered".to_vec(), false)]);
}

#[test]
fn a_cut_short_member_is_scanned_as_a_prefix() {
    let zip = build(
        &[Spec::stored("a", b"0123456789")],
        &Layout {
            no_end: true,
            ..Layout::default()
        },
    );
    let (seen, r) = read_all(&zip[..zip.len() - 4]);
    assert!(kinds(&r).contains(&GapKind::Damaged(Damage::CutShort)));
    assert_eq!(seen, vec![("a".to_string(), b"012345".to_vec(), true)]);

    let deflated = build(
        &[Spec::deflated("d", b"0123456789")],
        &Layout {
            no_end: true,
            ..Layout::default()
        },
    );
    let (seen, r) = read_all(&deflated[..deflated.len() - 4]);
    assert!(kinds(&r).contains(&GapKind::Damaged(Damage::CutShort)));
    assert_eq!(seen[0].1, b"012345");
}

#[test]
fn the_entry_limit_halts_the_read() {
    let specs: Vec<Spec> = (0..20)
        .map(|i| Spec::stored(&format!("f{i}"), b"x"))
        .collect();
    let limits = ZipLimits {
        max_entries: 5,
        ..ZipLimits::default()
    };
    let (_, r) = read_with(&plain(&specs), &limits);
    assert!(kinds(&r).contains(&GapKind::Limit(Limit::Entries)));
}

#[test]
fn headers_both_views_reach_count_once() {
    let specs: Vec<Spec> = (0..5)
        .map(|i| Spec::stored(&format!("f{i}"), b"x"))
        .collect();
    let limits = ZipLimits {
        max_entries: 5,
        ..ZipLimits::default()
    };
    let (seen, r) = read_with(&plain(&specs), &limits);
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert_eq!(seen.len(), 5);
}

/// Empty dynamic blocks stop on the inflate work cap, not the member
/// size, so the gap names the read budget (#376).
#[test]
fn work_cap_is_budget_limit() {
    let limits = ZipLimits {
        max_member_bytes: 1000,
        ..ZipLimits::default()
    };
    let mut spec = Spec::deflated("empty", b"");
    spec.payload = crate::formats::inflate::tests_support::empty_dynamic_blocks(2000);
    spec.csize = spec.payload.len() as u64;
    spec.local_csize = spec.csize;
    spec.usize = 1000;
    spec.local_usize = 1000;
    let (_, r) = read_with(&plain(&[spec]), &limits);
    assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::Budget)]);
}

#[test]
fn member_size_and_ratio_limits_cut_the_member() {
    let limits = ZipLimits {
        max_member_bytes: 1000,
        ..ZipLimits::default()
    };
    let (seen, r) = read_with(&plain(&[Spec::stored("big", &[b'a'; 5000])]), &limits);
    assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::MemberSize)]);
    assert_eq!((seen[0].1.len(), seen[0].2), (1000, true));

    let mut bomb = Spec::deflated("bomb", b"");
    bomb.payload = deflate_run(b'z', 1_000_000);
    bomb.csize = bomb.payload.len() as u64;
    bomb.local_csize = bomb.csize;
    bomb.usize = 1_000_000;
    bomb.local_usize = bomb.usize;
    bomb.crc = crc(&[b'z'; 1_000_000]);
    bomb.local_crc = bomb.crc;
    let zip = plain(&[bomb.clone()]);
    let (_, r) = read_all(&zip);
    assert!(r.gaps.is_empty(), "fixed Huffman stays under 300:1");
    let strict = ZipLimits {
        max_ratio: 100,
        ..ZipLimits::default()
    };
    let (seen, r) = read_with(&zip, &strict);
    assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::Ratio)]);
    assert!(seen[0].2);
    assert_eq!(seen[0].1.len(), 100 * bomb.payload.len());
}

/// Output fills `max_member_bytes` exactly, then the read-back budget
/// refuses the next block (#679).
#[test]
fn refused_last_block() {
    use crate::formats::inflate::BLOCK_WORK;
    let zip = plain(&[Spec::two_blocks("full", &[b'a'; 1000], b"")]);
    let enough = read_all(&zip).1.spent;
    let limits = ZipLimits {
        max_member_bytes: 1000,
        max_read_back_bytes: enough,
        ..ZipLimits::default()
    };
    let (_, r) = read_with(&zip, &limits);
    assert!(r.gaps.is_empty(), "{r:?}");
    let short = ZipLimits {
        max_read_back_bytes: enough - 1,
        ..limits
    };
    let (seen, r) = read_with(&zip, &short);
    assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::Budget)]);
    assert_eq!((seen[0].1.len(), seen[0].2), (1000, true));
    assert_eq!(
        r.spent,
        enough - BLOCK_WORK,
        "a refused block is not charged"
    );
    // The size cap would stop a non-empty block too: still the budget's.
    let zip = plain(&[Spec::two_blocks("full", &[b'a'; 1000], b"b")]);
    let (_, r) = read_with(&zip, &short);
    assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::Budget)]);
    // With budget to spare it is the size cap's.
    let ample = ZipLimits {
        max_read_back_bytes: ZipLimits::default().max_read_back_bytes,
        ..limits
    };
    let (_, r) = read_with(&zip, &ample);
    assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::MemberSize)]);
}

#[test]
fn an_overstated_size_does_not_lift_the_ratio_limit() {
    let mut bomb = Spec::deflated("bomb", b"");
    let stream = deflate_run(b'z', 1_000_000);
    bomb.payload = stream.clone();
    bomb.payload.resize(stream.len() * 10, 0);
    bomb.csize = bomb.payload.len() as u64;
    bomb.local_csize = bomb.csize;
    bomb.usize = 1_000_000;
    bomb.local_usize = bomb.usize;
    bomb.crc = crc(&[b'z'; 1_000_000]);
    bomb.local_crc = bomb.crc;
    let strict = ZipLimits {
        max_ratio: 100,
        ..ZipLimits::default()
    };
    let (_, r) = read_with(&plain(&[bomb]), &strict);
    assert!(kinds(&r).contains(&GapKind::Limit(Limit::Ratio)), "{r:?}");
}

#[test]
fn the_read_budget_reads_cheap_members_first() {
    let big = Spec::stored("big", &[b'b'; 40_000]);
    let small = Spec::stored("small", b"small member");
    let limits = ZipLimits {
        max_read_back_bytes: 30_000,
        ..ZipLimits::default()
    };
    let (seen, r) = read_with(&plain(&[big, small]), &limits);
    assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::Budget)]);
    assert!(seen.contains(&("small".to_string(), b"small member".to_vec(), false)));
}

#[test]
fn nested_zips_are_read_to_the_depth_limit() {
    let mut level = plain(&[Spec::stored("deep.txt", b"deepest")]);
    for i in (1..=5).rev() {
        level = plain(&[
            Spec::deflated(&format!("l{i}.zip"), &level),
            Spec::stored(&format!("n{i}.txt"), b"note"),
        ]);
    }
    let (seen, r) = read_all(&level);
    let paths: Vec<&str> = seen.iter().map(|(p, _, _)| p.as_str()).collect();
    assert!(paths.contains(&"l1.zip!l2.zip!l3.zip!n4.txt"), "{paths:?}");
    // Level 5 is past the default depth of 4: visited raw, not read.
    assert!(paths.contains(&"l1.zip!l2.zip!l3.zip!l4.zip"), "{paths:?}");
    assert!(!paths.iter().any(|p| p.ends_with("deep.txt")));
    assert_eq!(
        r.gaps,
        vec![Gap {
            member: "l1.zip!l2.zip!l3.zip!l4.zip".to_string(),
            kind: GapKind::Limit(Limit::Depth)
        }]
    );
}

#[test]
fn a_nested_zip_with_a_prefix_is_also_visited_raw() {
    let mut inner = b"MZ-ish prefix ".to_vec();
    inner.extend(plain(&[Spec::stored("x", b"inner member")]));
    let (seen, r) = read_all(&plain(&[Spec::stored("sfx", &inner)]));
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert!(has_bytes(&seen, &inner) && has_bytes(&seen, b"inner member"));
    let path = &seen.iter().find(|s| s.1 == b"inner member").unwrap().0;
    assert_eq!(path, "sfx!x");
}

/// A NUL-free end record then shell lines: `sh` errors on line 1 and runs
/// the rest, so those bytes must be visited (#360).
#[test]
fn leading_end_record_visited_raw() {
    let mut inner = END_SIG.to_vec();
    inner.extend([0x41; 16]);
    inner.extend(b"\n\n\necho hidden-line\n");
    inner.extend(plain(&[Spec::stored("x", b"inner member")]));
    let (seen, r) = read_all(&plain(&[Spec::stored("run.sh", &inner)]));
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert!(has_bytes(&seen, &inner) && has_bytes(&seen, b"inner member"));
}

/// Only member data is masked: names, junk and the comment stay (#448).
#[test]
fn data_spans_mask_members() {
    let mut second = Spec::stored("b", b"bravo");
    second.gap_before = b"\necho junk\n".to_vec();
    let layout = Layout {
        comment: b"\necho comment\n".to_vec(),
        ..Layout::default()
    };
    let zip = build(&[Spec::stored("a", b"alpha"), second], &layout);
    let (_, r) = read_all(&zip);
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    // `a` data at 30 + 1; `b` header after 11 junk bytes, data 31 on.
    assert_eq!(r.data_spans, vec![31..36, 78..83]);
    let mut masked = zip.clone();
    mask(&mut masked, &r.data_spans);
    let text = String::from_utf8_lossy(&masked);
    assert!(text.contains("echo junk") && text.contains("echo comment"));
    assert!(!text.contains("alpha") && !text.contains("bravo"));
    assert_eq!(masked[30], b'a');
    assert_eq!(merged(vec![5..9, 0..2, 2..4, 3..3]), vec![0..4, 5..9]);
}

/// A nested zip is visited once more after its read, its member data
/// masked, so its comment is visited and its members once (#448).
#[test]
fn nested_zip_visited_masked() {
    let layout = Layout {
        comment: b"\necho inner-comment\n".to_vec(),
        ..Layout::default()
    };
    let inner = build(&[Spec::stored("x", b"inner member")], &layout);
    let (seen, r) = read_all(&plain(&[Spec::stored("in.zip", &inner)]));
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    let visit = |path: &str| seen.iter().find(|s| s.0 == path).unwrap().1.clone();
    assert_eq!(visit("in.zip!x"), b"inner member");
    let masked = visit("in.zip");
    assert_eq!(masked.len(), inner.len());
    let text = String::from_utf8_lossy(&masked);
    assert!(text.contains("echo inner-comment"), "{text}");
    assert!(!text.contains("inner member"), "{text}");
}

/// A nested zip's aliases are charged before its read, so an inner read
/// that spends the share cannot turn them into budget gaps (#448).
#[test]
fn nested_aliases_charged_first() {
    let inner = plain(&[Spec::stored("big", &[b'q'; 20_000])]);
    let mut spec = Spec::stored("in.zip", &inner);
    spec.extra = unicode_path(1, b"in.zip", b"alt.zip");
    spec.local_extra = unicode_path(1, b"in.zip", b"other.zip");
    let limits = ZipLimits {
        max_read_back_bytes: 50_000,
        ..ZipLimits::default()
    };
    let (seen, r) = read_with(&plain(&[spec]), &limits);
    // The inner read is cut by the budget; the aliases are not.
    let budget = GapKind::Limit(Limit::Budget);
    assert!(r.gaps.iter().all(|g| g.member == "in.zip!big"), "{r:?}");
    assert!(r.gaps.iter().any(|g| g.kind == budget), "{r:?}");
    let names: Vec<&str> = seen.iter().map(|s| s.0.as_str()).collect();
    for name in ["in.zip", "alt.zip", "other.zip"] {
        assert!(names.contains(&name), "{names:?}");
    }
}

#[test]
fn duplicate_entries_for_one_header_decode_once() {
    let zip = plain(&[Spec::deflated("a", &[b'q'; 1000])]);
    let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
    let end = zip.len() - END_LEN;
    let entry = zip[cd..end].to_vec();
    let mut many = zip[..end].to_vec();
    for _ in 0..50 {
        many.extend(&entry);
    }
    let mut eocd = zip[end..].to_vec();
    eocd[8..10].copy_from_slice(&51u16.to_le_bytes());
    eocd[10..12].copy_from_slice(&51u16.to_le_bytes());
    eocd[12..16].copy_from_slice(&((51 * entry.len()) as u32).to_le_bytes());
    many.extend(eocd);
    let (seen, r) = read_all(&many);
    assert!(r.gaps.is_empty(), "{:?}", r.gaps);
    assert_eq!(seen.len(), 1);
}

#[test]
fn names_for_one_header_are_visited_within_the_budget() {
    let zip = plain(&[Spec::stored("a", &[b'q'; 1000])]);
    let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
    let end = zip.len() - END_LEN;
    let entry = zip[cd..end].to_vec();
    let mut many = zip[..cd].to_vec();
    for i in 0..50u8 {
        let mut e = entry.clone();
        e[CENTRAL_LEN] = b'A' + i;
        many.extend(e);
    }
    let mut eocd = zip[end..].to_vec();
    eocd[8..10].copy_from_slice(&50u16.to_le_bytes());
    eocd[10..12].copy_from_slice(&50u16.to_le_bytes());
    eocd[12..16].copy_from_slice(&((50 * entry.len()) as u32).to_le_bytes());
    many.extend(eocd);
    let (seen, r) = read_all(&many);
    let headers = GapKind::Disagree(Disagreement::Headers);
    assert!(kinds(&r).iter().all(|&k| k == headers), "{r:?}");
    // The local name, `a`, is one of the 50.
    assert_eq!(seen.len(), 50);
    let limits = ZipLimits {
        max_read_back_bytes: 20_000,
        ..ZipLimits::default()
    };
    let (seen, r) = read_with(&many, &limits);
    assert!(kinds(&r).contains(&GapKind::Limit(Limit::Budget)), "{r:?}");
    assert!(seen.len() < 50, "{}", seen.len());
}

/// `zip` with its first directory entry repeated under `n` names, `A`
/// onwards.
fn with_aliases(zip: &[u8], n: u8) -> Vec<u8> {
    let names: Vec<String> = (0..n).map(|i| char::from(b'A' + i).to_string()).collect();
    tests_support::with_names(zip, &names)
}

#[test]
fn each_name_is_charged_the_fixed_member_cost() {
    let many = with_aliases(&plain(&[Spec::stored("a", &[b'q'; 1000])]), 50);
    let limits = ZipLimits {
        max_read_back_bytes: 40_000,
        ..ZipLimits::default()
    };
    let (seen, r) = read_with(&many, &limits);
    assert!(kinds(&r).contains(&GapKind::Limit(Limit::Budget)), "{r:?}");
    assert!(seen.len() <= 40_000 / ENTRY_COST, "{}", seen.len());
    // An alias is not charged its bytes again.
    assert!(seen.len() > 40_000 / (ENTRY_COST + 1000), "{}", seen.len());
}

#[test]
fn a_members_names_share_one_visit() {
    let many = with_aliases(&plain(&[Spec::deflated("a", &[b'q'; 5000])]), 50);
    let mut visits = Vec::new();
    let r = read(&many, &ZipLimits::default(), &mut |m: Member| {
        visits.push((m.aliases.len(), m.bytes.len()))
    });
    assert_eq!(visits, [(49, 5000)], "{r:?}");
    assert_eq!(r.members, 50);
}

#[test]
fn a_members_names_cannot_spend_a_later_members_share() {
    let decoy = Spec::stored("a", &[b'q'; 1000]);
    let later = Spec::stored("z", &[b'z'; 3000]);
    let many = with_aliases(&plain(&[decoy, later]), 50);
    let limits = ZipLimits {
        max_read_back_bytes: 30_000,
        ..ZipLimits::default()
    };
    let (seen, r) = read_with(&many, &limits);
    assert!(seen.contains(&("z".to_string(), vec![b'z'; 3000], false)));
    assert!(!r.gaps.iter().any(|g| g.member == "z"), "{r:?}");
}

/// Crafted zips where views or readers may disagree, by name.
fn disagreement_cases() -> Vec<(&'static str, Vec<u8>)> {
    let streaming = Layout {
        no_end: true,
        ..Layout::default()
    };
    let mut cases = vec![
        (
            "plain",
            plain(&[Spec::stored("a", b"alpha"), Spec::deflated("b", b"bravo")]),
        ),
        (
            "prefix and comment",
            build(
                &[Spec::stored("a", b"alpha"), Spec::deflated("b", b"bravo")],
                &Layout {
                    prefix: b"#!/bin/sh\nexit 0\n".to_vec(),
                    comment: b"comment".to_vec(),
                    ..Layout::default()
                },
            ),
        ),
        (
            "zip64 with prefix",
            build(
                &[Spec::deflated("a", b"sixty-four")],
                &Layout {
                    prefix: vec![1; 40],
                    zip64: true,
                    ..Layout::default()
                },
            ),
        ),
        (
            "streamed deflate, no directory",
            build(&[Spec::deflated("s", b"streamed").streamed()], &streaming),
        ),
        (
            "streamed stored, no directory",
            build(
                &[Spec::stored("s", b"stored stream").streamed()],
                &streaming,
            ),
        ),
    ];
    let mut name = Spec::stored("shown", b"named twice");
    name.local_name = b"local".to_vec();
    cases.push(("name mismatch", plain(&[name])));
    let mut method = Spec::deflated("m", b"method text");
    method.local_method = STORED;
    cases.push(("local stored, directory deflate", plain(&[method])));
    let mut method = Spec::deflated("m", b"method text");
    method.method = STORED;
    cases.push(("local deflate, directory stored", plain(&[method])));
    let mut size = Spec::stored("z", b"short|and the rest");
    size.csize = 5;
    size.usize = 5;
    size.crc = crc(b"short");
    cases.push(("directory size shorter", plain(&[size])));
    let mut size = Spec::stored("z", b"short|and the rest");
    size.local_csize = 5;
    size.local_usize = 5;
    size.local_crc = crc(b"short");
    cases.push(("local size shorter", plain(&[size])));
    let mut hidden = Spec::stored("hidden", b"walk only");
    hidden.hidden = true;
    cases.push((
        "member only the walk sees",
        plain(&[Spec::stored("a", b"a"), hidden]),
    ));
    let mut junk = Spec::stored("b", b"behind junk");
    junk.gap_before = b"junk".to_vec();
    cases.push((
        "member behind junk",
        plain(&[Spec::stored("a", b"a"), junk]),
    ));
    let mut pk = Spec::stored("hidden.sh", b"behind a stray PK");
    pk.hidden = true;
    pk.gap_before = b"PK".to_vec();
    cases.push((
        "walk only member behind PK",
        plain(&[Spec::stored("good.txt", b"good"), pk]),
    ));
    let mut enc = Spec::stored("e", b"plain to the local header");
    enc.flags = FLAG_ENCRYPTED;
    cases.push(("directory says encrypted", plain(&[enc])));
    let mut enc = Spec::stored("e", b"plain to the directory");
    enc.local_flags = FLAG_ENCRYPTED;
    cases.push(("local says encrypted", plain(&[enc])));
    // A deflate stream that ends inside the directory's extent, followed
    // by a descriptor and a member only a streaming reader finds.
    let mut early = Spec::deflated("a", b"first").streamed();
    let mut tail = DESCRIPTOR_SIG.to_vec();
    tail.extend(crc(b"first").to_le_bytes());
    tail.extend((early.payload.len() as u32).to_le_bytes());
    tail.extend(5u32.to_le_bytes());
    tail.extend(build(
        &[Spec::stored("smuggled", b"stream only")],
        &streaming,
    ));
    early.payload.extend(tail);
    early.csize = early.payload.len() as u64;
    cases.push((
        "stream ends early",
        plain(&[early, Spec::stored("b", b"b")]),
    ));
    // The comment ends with an empty end record that reaches the end.
    let mut fake = END_SIG.to_vec();
    fake.extend([0; 18]);
    cases.push((
        "empty end record in the comment",
        build(
            &[Spec::stored("a", b"behind a decoy end")],
            &Layout {
                comment: fake,
                ..Layout::default()
            },
        ),
    ));
    let mut bz = Spec::stored(
        "b.bin",
        include_bytes!("../../../fixtures/formats/bzip2/all_bytes.out"),
    );
    bz.method = BZIP2;
    bz.local_method = BZIP2;
    bz.payload = include_bytes!("../../../fixtures/formats/bzip2/all_bytes.in").to_vec();
    bz.csize = bz.payload.len() as u64;
    bz.local_csize = bz.csize;
    cases.push(("bzip2 member", plain(&[bz])));
    cases.push(("entry count short", with_count(walk_blocked(), 1)));
    cases.push(("zip64 entry count short", zip64_undercount()));
    cases.push(("entry count short, overlap", overlap_undercount()));
    cases.push(("no entry count or size", zero_count()));
    cases.push(("prefixed, no entry count", prefixed_zero_count()));
    cases.push(("padded directory, no entry count", padded_zero_count()));
    cases.push(("zip64, no classic entry count", zip64_zero_count(0)));
    cases.push(("directory at its stated start, no count", stated_zero()));
    cases.push(("zip64 decoy in the prefix", zip64_prefix_decoy(1)));
    cases.push(("zip64 decoy in the prefix, no count", zip64_prefix_decoy(0)));
    cases.push(("dangling zip64 locator, no count", dangling_locator()));
    cases.push(("negative prefix shift, no count", negative_shift()));
    cases.extend(trailing_cases());
    cases.push(("decoy end record after the real one", trailing_decoy_end()));
    cases.extend(forward_search_cases());
    cases.push(("unsigned zip64 record libarchive takes", unsigned_zip64()));
    cases.push(("zip64 end decoy before the directory", zip64_decoy_end()));
    cases.push(("unshifted local header offset", unshifted_header(b"")));
    cases.push((
        "unshifted local header offset, trailing newline",
        unshifted_header(b"\n"),
    ));
    cases.push(("unicode path", unicode_named(1, b"run.sh", b"run.sh")));
    cases.push((
        "unicode path, version 2",
        unicode_named(2, b"run.sh", b"run.sh"),
    ));
    cases.push(("unicode paths disagree", unicode_named(1, b"l.sh", b"c.sh")));
    cases
}

/// `note.txt` with Unicode Path fields naming it `local` in its local
/// header and `central` in its directory entry.
fn unicode_named(version: u8, local: &[u8], central: &[u8]) -> Vec<u8> {
    let mut spec = Spec::stored("note.txt", b"named twice");
    spec.local_extra = unicode_path(version, b"note.txt", local);
    spec.extra = unicode_path(version, b"note.txt", central);
    plain(&[spec])
}

/// Regular files under `dir`, recursively, as (relative path, bytes).
fn files_under(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(e.path());
            } else if meta.is_file() {
                let rel = e.path().strip_prefix(dir).unwrap().display().to_string();
                out.push((rel, std::fs::read(e.path()).unwrap_or_default()));
            }
        }
    }
    out.sort();
    out
}

/// Extracts `zip` with `tool` into a fresh directory; `None` if the tool
/// is missing. Exit status is ignored: what it wrote is what counts.
fn extract_with(tool: &str, zip: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let file = crate::test_support::write_temp_file("zip-diff", zip);
    let out = file.with_extension("out");
    std::fs::create_dir_all(&out).unwrap();
    let (f, o) = (file.to_str().unwrap(), out.to_str().unwrap());
    let args: Vec<&str> = match tool {
        "/usr/bin/unzip" => vec!["-o", "-qq", f, "-d", o],
        "/usr/bin/ditto" => vec!["-x", "-k", f, o],
        _ => vec!["-xf", f, "-C", o],
    };
    let ran = std::process::Command::new(tool)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let files = ran.is_ok().then(|| files_under(&out));
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir_all(&out);
    files
}

/// What unzip, ditto or bsdtar extract from `zip` that `seen` lacks: an
/// undetected zip, an unscanned member, or an unmatched name. Each tool
/// is skipped where it is missing.
fn extractor_misses(zip: &[u8], seen: &Seen) -> Vec<String> {
    let mut misses = Vec::new();
    for tool in ["/usr/bin/unzip", "/usr/bin/ditto", "/usr/bin/bsdtar"] {
        let Some(files) = extract_with(tool, zip) else {
            continue;
        };
        if !files.is_empty() && !is_zip(zip) {
            misses.push(format!("{tool} extracts it, not detected"));
        }
        for (path, bytes) in &files {
            let scanned = seen
                .iter()
                .any(|(_, b, cut)| b == bytes || (*cut && bytes.starts_with(b)));
            // bsdtar writes zeros for a member it cannot decrypt.
            let placeholder = bytes.iter().all(|&b| b == 0);
            if !scanned && !placeholder {
                misses.push(format!(
                    "{tool} extracted {path} ({} bytes), not scanned",
                    bytes.len()
                ));
            }
            let named = seen.iter().any(|(n, _, _)| n == path);
            if !named && !placeholder {
                misses.push(format!("{tool} named it {path}, we did not"));
            }
        }
    }
    misses
}

/// [`extractor_misses`] over every file in `$NAV_ZIP_DIFF_DIR`; fails on
/// misses where NAV recorded no gap (§11.8). Run with
/// `NAV_ZIP_DIFF_DIR=<dir> cargo test -p nav-core --lib corpus_extractor_diff -- --ignored --nocapture`.
#[test]
#[ignore]
fn corpus_extractor_diff() {
    let Some(dir) = std::env::var_os("NAV_ZIP_DIFF_DIR") else {
        return;
    };
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    let (mut silent, mut gapped) = (Vec::new(), 0);
    for path in &files {
        let name = path.file_name().unwrap().to_string_lossy();
        let zip = std::fs::read(path).unwrap();
        let (seen, r) = read_all(&zip);
        for miss in extractor_misses(&zip, &seen) {
            if r.gaps.is_empty() {
                silent.push(format!("{name}: {miss}"));
            } else {
                gapped += 1;
                println!("gapped {name}: {miss}; gaps {:?}", kinds(&r));
            }
        }
    }
    assert!(
        silent.is_empty(),
        "{} silent misses ({gapped} gapped) over {} files:\n{}",
        silent.len(),
        files.len(),
        silent.join("\n")
    );
}

/// Every file unzip, ditto or bsdtar extracts from a crafted zip is one we
/// detect and scan (§11.8).
#[test]
fn every_member_a_tool_extracts_is_scanned() {
    for (case, zip) in disagreement_cases() {
        let (seen, r) = read_all(&zip);
        let misses = extractor_misses(&zip, &seen);
        assert!(misses.is_empty(), "{case}: {misses:?}; gaps {:?}", r.gaps);
        println!("{case:<34} {:<15} gaps {:?}", "ours", kinds(&r));
    }
}

/// A Unicode Path name counts only with a CRC matching the raw name and
/// non-empty UTF-8 (bsdtar's checks); the first field wins (#356).
#[test]
fn unicode_path_checks() {
    let names = |local_extra: Vec<u8>| {
        let mut spec = Spec::stored("note.txt", b"x");
        spec.local_extra = local_extra;
        let (seen, _) = read_all(&plain(&[spec]));
        seen.into_iter().map(|s| s.0).collect::<Vec<_>>()
    };
    let field = |raw: &[u8], name: &[u8]| unicode_path(1, raw, name);
    assert_eq!(names(field(b"note.txt", b"run.sh")), ["note.txt", "run.sh"]);
    assert_eq!(names(field(b"note.txt", b"note.txt")), ["note.txt"]);
    for rejected in [
        field(b"other", b"run.sh"),
        field(b"note.txt", b"run\xff.sh"),
        field(b"note.txt", b""),
        [0x75, 0x70, 4, 0, 1, 0, 0, 0].to_vec(),
    ] {
        assert_eq!(names(rejected), ["note.txt"]);
    }
    let two = [field(b"note.txt", b"a.sh"), field(b"note.txt", b"b.sh")].concat();
    assert_eq!(names(two), ["note.txt", "a.sh"]);
}

/// Crafted zips NAV reports a gap for instead of reading in full, by
/// name: fuzz seeds, kept out of the extractor check.
fn gap_cases() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("zip64 end decoy, classic markers", marked_decoy_end()),
        ("record over the end record", straddling_record()),
        ("record past the count cut short", cut_record(32)),
    ]
}

/// `fixtures/formats/zip/` holds [`disagreement_cases`] and [`gap_cases`] as
/// fuzz seeds; this keeps them in step. `UPDATE_ZIP_SEEDS=1` rewrites
/// them.
#[test]
fn seed_vectors_match_the_cases() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/formats/zip");
    let update = std::env::var_os("UPDATE_ZIP_SEEDS").is_some();
    for (case, zip) in disagreement_cases().into_iter().chain(gap_cases()) {
        let path = dir.join(format!("{}.zip", case.replace([' ', ','], "_")));
        if update {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, &zip).unwrap();
        }
        let committed = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("{}: {e} (run with UPDATE_ZIP_SEEDS=1)", path.display()));
        assert!(
            committed == zip,
            "{} is stale (run with UPDATE_ZIP_SEEDS=1)",
            path.display()
        );
    }
}

#[test]
fn the_descriptor_search_is_charged_to_the_budget() {
    // A streamed stored member with no descriptor is searched to the end.
    let mut s = Spec::stored("s", &[b'p'; 4000]).streamed();
    s.descriptor = false;
    let zip = build(
        &[s],
        &Layout {
            no_end: true,
            ..Layout::default()
        },
    );
    let limits = ZipLimits {
        max_read_back_bytes: 1000,
        ..ZipLimits::default()
    };
    let (_, r) = read_with(&zip, &limits);
    assert!(kinds(&r).contains(&GapKind::Limit(Limit::Budget)), "{r:?}");
    let (_, r) = read_all(&zip);
    assert!(!kinds(&r).contains(&GapKind::Limit(Limit::Budget)), "{r:?}");
}

#[test]
fn a_descriptor_search_ending_at_the_limit_is_unsized_not_budget() {
    let mut s = Spec::stored("s", &[b'p'; 4000]).streamed();
    s.descriptor = false;
    let zip = build(
        &[s],
        &Layout {
            no_end: true,
            ..Layout::default()
        },
    );
    let limits = ZipLimits {
        max_read_back_bytes: zip.len() - (LOCAL_LEN + 1),
        ..ZipLimits::default()
    };
    let (_, r) = read_with(&zip, &limits);
    assert!(!kinds(&r).contains(&GapKind::Limit(Limit::Budget)), "{r:?}");
    let unknown = GapKind::Disagree(Disagreement::UnknownSize);
    assert!(kinds(&r).contains(&unknown), "{r:?}");
}

/// Extractors write `a.sh` for `a.sh\0.txt`, so its extension is `.sh`.
#[test]
fn name_ends_at_nul() {
    assert_eq!(display_name(b"a.sh\0.txt"), "a.sh");
    assert_eq!(display_name(b"\0a.sh"), "?a.sh");
    let (seen, _) = read_all(&plain(&[Spec::stored("a.sh\0.txt", b"x")]));
    assert!(seen.iter().any(|(p, ..)| p == "a.sh"), "{seen:?}");
}

#[test]
fn long_names_and_many_gaps_are_bounded() {
    let long = format!("{}.command", "a".repeat(70_000));
    let shown = display_name(long.as_bytes());
    assert_eq!(shown.chars().count(), MAX_NAME_CHARS + 1);
    assert!(shown.starts_with("aaa") && shown.ends_with(".command"));
    let wide = format!("{}\u{1}é.sh", "é".repeat(400));
    let shown = display_name(wide.as_bytes());
    assert_eq!(shown.chars().count(), MAX_NAME_CHARS + 1);
    let half = MAX_NAME_CHARS / 2;
    let tail = format!("{}?é.sh", "é".repeat(half - 5));
    assert_eq!(shown, format!("{}…{tail}", "é".repeat(half)));
    let specs: Vec<Spec> = (0..100)
        .map(|i| {
            let mut s = Spec::stored(&format!("e{i}"), b"x");
            s.flags = FLAG_ENCRYPTED;
            s.local_flags = FLAG_ENCRYPTED;
            s
        })
        .collect();
    let (_, r) = read_all(&plain(&specs));
    assert_eq!((r.gaps.len(), r.more_gaps), (MAX_GAPS, 100 - MAX_GAPS));
}

#[test]
fn garbage_never_panics() {
    let mut data = crate::test_support::xorshift_bytes(4096);
    data[0..4].copy_from_slice(LOCAL_SIG);
    for cut in [0, 1, 4, 30, 100, 4096] {
        let _ = read_all(&data[..cut]);
    }
    let zip = plain(&[Spec::deflated("a", b"hello"), Spec::stored("b", b"x")]);
    for cut in 0..zip.len() {
        let _ = read_all(&zip[..cut]);
        let mut flipped = zip.clone();
        flipped[cut] ^= 0xFF;
        let _ = read_all(&flipped);
    }
}

/// `zip` with its end record's entry count set to `n`.
fn with_count(mut zip: Vec<u8>, n: u16) -> Vec<u8> {
    let end = zip.len() - END_LEN;
    for at in [end + 8, end + 10] {
        zip[at..at + 2].copy_from_slice(&n.to_le_bytes());
    }
    zip
}

/// `a.txt`, then `run.sh` holding [`DECOYED`] behind a stray directory
/// signature, which ends the walk as it ends `ditto`.
fn walk_blocked() -> Vec<u8> {
    let mut hidden = Spec::deflated("run.sh", DECOYED);
    hidden.gap_before = CENTRAL_SIG.to_vec();
    plain(&[Spec::stored("a.txt", b"a"), hidden])
}

/// A Zip64 end record saying `entries`, `size` and `start`.
fn zip64_record(entries: u64, size: u64, start: u64) -> Vec<u8> {
    let mut record = END64_SIG.to_vec();
    record.extend(44u64.to_le_bytes());
    record.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    for value in [entries, entries, size, start] {
        record.extend(value.to_le_bytes());
    }
    record
}

/// A Zip64 locator naming offset `at`.
fn locator(at: u64) -> Vec<u8> {
    let mut locator = LOCATOR_SIG.to_vec();
    locator.extend([0; 4]);
    locator.extend(at.to_le_bytes());
    locator.extend(1u32.to_le_bytes());
    locator
}

/// `zip` with a Zip64 end record saying `entries` and the classic
/// record's size and start, then a locator naming `named`, or the
/// record when `None`, before its end record.
fn with_zip64_end(mut zip: Vec<u8>, entries: u64, named: Option<u64>) -> Vec<u8> {
    let end = zip.len() - END_LEN;
    let size = u64::from(le_u32(&zip, end + 12).unwrap());
    let start = u64::from(le_u32(&zip, end + 16).unwrap());
    let mut records = zip64_record(entries, size, start);
    records.extend(locator(named.unwrap_or(end as u64)));
    zip.splice(end..end, records);
    zip
}

/// [`walk_blocked`] with a Zip64 end record and locator whose entry
/// count is 1.
fn zip64_undercount() -> Vec<u8> {
    with_zip64_end(walk_blocked(), 1, None)
}

/// `a.txt`, whose data holds a local record of `run.sh` ([`DECOYED`]),
/// listed by a directory record past the count of 1.
fn overlap_undercount() -> Vec<u8> {
    let streaming = Layout {
        no_end: true,
        ..Layout::default()
    };
    let mut text = b"note\n".to_vec();
    let inside = (LOCAL_LEN + "a.txt".len() + text.len()) as u32;
    text.extend(build(&[Spec::deflated("run.sh", DECOYED)], &streaming));
    let two = plain(&[
        Spec::stored("a.txt", &text),
        Spec::deflated("run.sh", DECOYED),
    ]);
    let end = two.len() - END_LEN;
    let first = le_u32(&two, end + 16).unwrap() as usize + CENTRAL_LEN + "a.txt".len();
    let mut record = two[first..end].to_vec();
    record[42..46].copy_from_slice(&inside.to_le_bytes());
    let mut zip = plain(&[Spec::stored("a.txt", &text)]);
    let at = zip.len() - END_LEN;
    zip.splice(at..at, record.iter().copied());
    let eocd = at + record.len();
    let size = le_u32(&zip, eocd + 12).unwrap() + record.len() as u32;
    zip[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
    zip
}

/// [`walk_blocked`] with no entry count or directory size in its end
/// record.
fn zero_count() -> Vec<u8> {
    let mut zip = with_count(walk_blocked(), 0);
    let end = zip.len() - END_LEN;
    zip[end + 12..end + 16].fill(0);
    zip
}

/// A directory record past the entry count is read, though the walk
/// cannot reach its member.
#[test]
fn undercount_is_read() {
    let (seen, r) = read_all(&with_count(walk_blocked(), 1));
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// A Zip64 end record's entry count is advisory too.
#[test]
fn zip64_undercount_is_read() {
    let (seen, r) = read_all(&zip64_undercount());
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// A record past the count whose local header is inside another
/// member's data, so no walk reaches it, is read; the overlap is a gap.
#[test]
fn undercount_overlap_is_read() {
    let (seen, r) = read_all(&overlap_undercount());
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
    let overlap = GapKind::Disagree(Disagreement::Overlap);
    assert!(kinds(&r).contains(&overlap), "{r:?}");
}

/// An end record with no count or size still has the directory it
/// points at read.
#[test]
fn zero_count_is_read() {
    let (seen, r) = read_all(&zero_count());
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// `run.sh` holding [`DECOYED`] in a shell-prefixed zip whose end record
/// says 0 entries.
fn prefixed_zero_count() -> Vec<u8> {
    let zip = build(
        &[Spec::deflated("run.sh", DECOYED)],
        &Layout {
            prefix: b"#!/bin/sh\nexit 0\n".to_vec(),
            ..Layout::default()
        },
    );
    with_count(zip, 0)
}

/// `run.sh` holding [`DECOYED`] in a shell-prefixed zip saying `count`
/// entries and a comment of `comment_len` bytes, then `tail`.
fn trailing(count: u16, comment_len: u16, tail: &[u8]) -> Vec<u8> {
    let mut zip = with_count(prefixed_zero_count(), count);
    let n = zip.len();
    zip[n - 2..].copy_from_slice(&comment_len.to_le_bytes());
    zip.extend(tail);
    zip
}

/// Trailing bytes after the end record, or a comment length that does
/// not reach the end, as unzip, bsdtar and Python allow.
fn trailing_cases() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("trailing newline", trailing(1, 0, b"\n")),
        ("trailing newline, no count", trailing(0, 0, b"\n")),
        ("comment length past the end", trailing(1, 5, b"")),
        ("comment length short of the end", trailing(1, 1, b"abc")),
    ]
}

/// A prefixed zip with bytes after its end record is detected and read
/// in full.
#[test]
fn trailing_bytes_detected() {
    for (case, zip) in trailing_cases() {
        assert!(is_zip(&zip), "{case}");
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{case}: {r:?}");
        assert!(r.gaps.is_empty(), "{case}: {r:?}");
    }
}

/// An end record followed by bytes is a zip only when its directory
/// names a local header.
#[test]
fn trailing_end_needs_member() {
    let mut data = b"#!/bin/sh\nexit 0\n".to_vec();
    data.extend(crate::test_support::xorshift_bytes(4096));
    let cd = data.len() as u32;
    let mut record = CENTRAL_SIG.to_vec();
    record.extend([0; 38]);
    record.extend(100u32.to_le_bytes());
    data.extend(&record);
    let mut end = END_SIG.to_vec();
    end.extend([0, 0, 0, 0, 1, 0, 1, 0]);
    end.extend((CENTRAL_LEN as u32).to_le_bytes());
    end.extend(cd.to_le_bytes());
    end.extend([0, 0]);
    let file = [&data[..], &end, b"\n"].concat();
    assert!(!is_zip(&file));
    let mut file = file;
    file[100..104].copy_from_slice(LOCAL_SIG);
    assert!(is_zip(&file));
}

/// `a.txt`, then `run.sh` ([`DECOYED`]) behind a stray directory
/// signature. The end record lists only `a.txt`; its comment holds a
/// directory of both and a decoy end record for it, whose comment runs
/// past the end of the file, which unzip, bsdtar and Python read.
fn trailing_decoy_end() -> Vec<u8> {
    let mut hidden = Spec::deflated("run.sh", DECOYED);
    hidden.gap_before = CENTRAL_SIG.to_vec();
    let both = plain(&[Spec::stored("a.txt", b"a"), hidden.clone()]);
    hidden.hidden = true;
    let mut zip = plain(&[Spec::stored("a.txt", b"a"), hidden]);
    let both_end = both.len() - END_LEN;
    let cd = le_u32(&both, both_end + 16).unwrap() as usize;
    let mut comment = both[cd..both_end].to_vec();
    let mut decoy = both[both_end..].to_vec();
    decoy[16..20].copy_from_slice(&(zip.len() as u32).to_le_bytes());
    decoy[20..22].copy_from_slice(&1u16.to_le_bytes());
    comment.extend(decoy);
    let n = zip.len();
    zip[n - 2..].copy_from_slice(&(comment.len() as u16).to_le_bytes());
    zip.extend(comment);
    zip
}

/// The last end record's directory is read as well as the one whose
/// comment reaches the end.
#[test]
fn trailing_decoy_read() {
    let (seen, r) = read_all(&trailing_decoy_end());
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// A prefixed zip whose end record says 0 entries is detected and read.
#[test]
fn prefixed_zero_count_detected() {
    let zip = prefixed_zero_count();
    assert!(is_zip(&zip));
    let (seen, r) = read_all(&zip);
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// An end record with no entries at the end of a file with no directory
/// where it points stays non-zip, from its last bytes or the wider search,
/// with or without a locator naming nothing.
#[test]
fn stray_end_not_zip() {
    let mut data = b"#!/bin/sh\nexit 0\n".to_vec();
    data.extend(crate::test_support::xorshift_bytes(150_000));
    for (size, start) in [
        (0u32, 0u32),
        (100, 7),
        (4096, 0),
        (120_000, 99),
        (0, 140_000),
        (8, u32::MAX),
    ] {
        for named in [None, Some(0), Some(u64::MAX)] {
            let mut file = data.clone();
            file.extend(named.map(locator).unwrap_or_default());
            file.extend(END_SIG);
            file.extend([0; 8]);
            file.extend(size.to_le_bytes());
            file.extend(start.to_le_bytes());
            file.extend([0; 2]);
            assert!(!ends_with_entries(&file[file.len() - END_LEN..]));
            assert!(!is_zip(&file), "size {size}, start {start}, {named:?}");
        }
    }
}

/// [`prefixed_zero_count`] with a 65,535-byte record comment, so the
/// directory starts before the last 64 KiB.
fn padded_zero_count() -> Vec<u8> {
    let mut zip = prefixed_zero_count();
    let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
    zip[cd + 32..cd + 34].copy_from_slice(&u16::MAX.to_le_bytes());
    let eocd = zip.len() - END_LEN;
    zip.splice(eocd..eocd, std::iter::repeat_n(b' ', 0xFFFF));
    let eocd = zip.len() - END_LEN;
    let size = le_u32(&zip, eocd + 12).unwrap() + 0xFFFF;
    zip[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
    zip
}

/// [`prefixed_zero_count`] as a Zip64 archive: the classic record says
/// 0 entries and an unknown size; the Zip64 record has the real values,
/// with `entries` as its count.
fn zip64_zero_count(entries: u64) -> Vec<u8> {
    let zip = build(
        &[Spec::deflated("run.sh", DECOYED)],
        &Layout {
            prefix: b"#!/bin/sh\nexit 0\n".to_vec(),
            zip64: true,
            ..Layout::default()
        },
    );
    let mut zip = with_count(zip, 0);
    let record = zip.windows(4).rposition(|w| w == END64_SIG).unwrap();
    for at in [record + 24, record + 32] {
        zip[at..at + 8].copy_from_slice(&entries.to_le_bytes());
    }
    zip
}

/// `run.sh` holding [`DECOYED`] after a prefix that its offsets count
/// (an adjusted self-extracting zip), with no count or size in its end
/// record, only the directory's start.
fn stated_zero() -> Vec<u8> {
    let mut first = Spec::deflated("run.sh", DECOYED);
    first.gap_before = b"#!/bin/sh\nexit 0\n".to_vec();
    let mut zip = with_count(plain(&[first]), 0);
    let end = zip.len() - END_LEN;
    zip[end + 12..end + 16].fill(0);
    zip
}

/// A zero-count directory that starts before the last 64 KiB is found
/// by reading where the end record puts it.
#[test]
fn padded_directory_detected() {
    let zip = padded_zero_count();
    assert!(is_zip(&zip));
    let (seen, r) = read_all(&zip);
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// With a locator, detection takes the count and the directory's place
/// from the Zip64 record, as the reader does.
#[test]
fn zip64_zero_count_detected() {
    for entries in [1, 0] {
        let zip = zip64_zero_count(entries);
        assert!(is_zip(&zip), "Zip64 entries {entries}");
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }
}

/// An end record with no count or size is a zip when a directory
/// starts where it says, as the reader reads it.
#[test]
fn stated_directory_detected() {
    let zip = stated_zero();
    assert!(is_zip(&zip));
    let (seen, r) = read_all(&zip);
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
    let missing = GapKind::Damaged(Damage::LocalHeaderMissing);
    assert!(!kinds(&r).contains(&missing), "{r:?}");
}

/// Fewer records than the count is still a short directory.
#[test]
fn overcount_is_short() {
    let (seen, r) = read_all(&with_count(plain(&[Spec::stored("a", b"alpha")]), 3));
    assert!(has_bytes(&seen, b"alpha"));
    let short = GapKind::Damaged(Damage::CentralDirectoryShort);
    assert!(kinds(&r).contains(&short), "{r:?}");
}

/// [`walk_blocked`] with a Zip64 end record (1 entry) in `a.txt` that
/// the locator names, so `run.sh`'s record runs past the end position.
fn zip64_decoy_end() -> Vec<u8> {
    let layout = |text: &[u8]| {
        let mut hidden = Spec::deflated("run.sh", DECOYED);
        hidden.gap_before = CENTRAL_SIG.to_vec();
        plain(&[Spec::stored("a.txt", text), hidden])
    };
    let probe = layout(&[0; 5 + END64_LEN]);
    let end = probe.len() - END_LEN;
    let size = u64::from(le_u32(&probe, end + 12).unwrap());
    let start = u64::from(le_u32(&probe, end + 16).unwrap());
    let mut text = b"note\n".to_vec();
    text.extend(zip64_record(1, size, start));
    let mut zip = layout(&text);
    let decoy = (LOCAL_LEN + "a.txt".len() + 5) as u64;
    zip.splice(end..end, locator(decoy));
    zip
}

/// [`zip64_decoy_end`] with every classic field set to the all-ones
/// marker, so each reading takes the decoy's count of 1.
fn marked_decoy_end() -> Vec<u8> {
    let mut zip = zip64_decoy_end();
    let end = zip.len() - END_LEN;
    zip[end + 8..end + 20].copy_from_slice(&[0xFF; 12]);
    zip
}

/// `run.sh` ([`DECOYED`]) after a prefix holding an empty Zip64 record
/// the locator names; the real one (1 entry) sits before the locator,
/// and the commented classic record says `count`.
fn zip64_prefix_decoy(count: u16) -> Vec<u8> {
    let head = b"#!/bin/sh\n";
    let mut prefix = head.to_vec();
    prefix.extend(zip64_record(0, 0, 0));
    prefix.extend(b"\nexit 0\n");
    let layout = Layout {
        prefix,
        ..Layout::default()
    };
    let zip = with_count(build(&[Spec::deflated("run.sh", DECOYED)], &layout), count);
    let mut zip = with_zip64_end(zip, 1, Some(head.len() as u64));
    let end = zip.len() - END_LEN;
    zip[end + 20..].copy_from_slice(&1u16.to_le_bytes());
    zip.push(b'c');
    zip
}

/// [`prefixed_zero_count`] with a locator naming no Zip64 record before
/// its end record, as the comment of its one directory record.
fn dangling_locator() -> Vec<u8> {
    let mut zip = prefixed_zero_count();
    let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
    zip[cd + 32..cd + 34].copy_from_slice(&(LOCATOR_LEN as u16).to_le_bytes());
    let eocd = zip.len() - END_LEN;
    zip.splice(eocd..eocd, locator(0));
    let eocd = zip.len() - END_LEN;
    let size = le_u32(&zip, eocd + 12).unwrap() + LOCATOR_LEN as u32;
    zip[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
    zip
}

/// A decoy Zip64 record the locator names hides neither the classic
/// count nor the Zip64 record before the locator (Python 3.9's reading).
#[test]
fn zip64_decoy_detected() {
    for count in [1, 0] {
        let zip = zip64_prefix_decoy(count);
        assert!(is_zip(&zip), "classic count {count}");
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }
}

/// [`prefixed_zero_count`] with its stated start and header offset 64
/// bytes past where they are.
fn negative_shift() -> Vec<u8> {
    let mut zip = prefixed_zero_count();
    let bias = 64 + b"#!/bin/sh\nexit 0\n".len() as u32;
    let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
    let eocd = zip.len() - END_LEN;
    for at in [cd + 42, eocd + 16] {
        let value = le_u32(&zip, at).unwrap() + bias;
        zip[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    zip
}

/// A zero-count directory before its stated start is detected and read
/// there, shifted back, as unzip, Python and libarchive read it.
#[test]
fn negative_shift_detected() {
    let zip = negative_shift();
    assert!(is_zip(&zip));
    let (seen, r) = read_all(&zip);
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
    assert!(r.gaps.is_empty(), "{r:?}");
}

/// `run.sh` ([`DECOYED`]) in a shell-prefixed zip whose end record says
/// no entries and a size one byte too big, so only libarchive's forward
/// search from where the size puts the directory finds it.
fn oversized_directory() -> Vec<u8> {
    let mut zip = prefixed_zero_count();
    let end = zip.len() - END_LEN;
    let size = le_u32(&zip, end + 12).unwrap() + 1;
    zip[end + 12..end + 16].copy_from_slice(&size.to_le_bytes());
    zip
}

/// [`prefixed_zero_count`] with a zeroed end record, and a Zip64 record
/// saying no entries and no size, with the unshifted start: libarchive
/// searches forward from the stated start.
fn zip64_no_size() -> Vec<u8> {
    let zip = prefixed_zero_count();
    let end = zip.len() - END_LEN;
    let start = u64::from(le_u32(&zip, end + 16).unwrap());
    let mut records = zip64_record(0, 0, start);
    records.extend(locator(end as u64));
    let mut zip = zip[..end].to_vec();
    zip.extend(records);
    zip.extend(END_SIG);
    zip.extend([0; 18]);
    zip
}

/// `a.txt` behind padding, then `run.sh` ([`DECOYED`]) behind a stray
/// directory signature. The end record states a directory of `a.txt`,
/// but its size puts the start in junk after it, from which
/// libarchive's search reaches a second directory of `run.sh`, shifted
/// by its distance from the stated start.
fn second_directory() -> Vec<u8> {
    let mut hidden = Spec::deflated("run.sh", DECOYED);
    hidden.gap_before = CENTRAL_SIG.to_vec();
    hidden.hidden = true;
    let note = [b'a'; 200];
    let mut zip = plain(&[Spec::stored("a.txt", &note), hidden.clone()]);
    let run_at = LOCAL_LEN + "a.txt".len() + note.len() + CENTRAL_SIG.len();
    let end = zip.len() - END_LEN;
    let mut eocd = zip.split_off(end);
    let cd1 = le_u32(&eocd, 16).unwrap() as usize;
    zip.extend([b'j'; 16]);
    let cd2 = zip.len();
    hidden.hidden = false;
    let listed = plain(&[hidden]);
    let listed_end = listed.len() - END_LEN;
    let record = le_u32(&listed, listed_end + 16).unwrap() as usize;
    let mut record = listed[record..listed_end].to_vec();
    let header = (run_at - (cd2 - cd1)) as u32;
    record[42..46].copy_from_slice(&header.to_le_bytes());
    zip.extend(&record);
    let into_junk = end + 1;
    eocd[12..16].copy_from_slice(&((zip.len() - into_junk) as u32).to_le_bytes());
    zip.extend(eocd);
    zip
}

/// libarchive's forward search for the directory.
fn forward_search_cases() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "directory size one too big, no count",
            oversized_directory(),
        ),
        ("zip64 with no size, no count", zip64_no_size()),
        (
            "forward search reaches a second directory",
            second_directory(),
        ),
    ]
}

/// A directory only libarchive's forward search finds is detected and
/// read.
#[test]
fn forward_search_read() {
    for (case, zip) in forward_search_cases() {
        assert!(is_zip(&zip), "{case}");
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{case}: {r:?}");
    }
}

/// The forward search stops at an end record: a stray directory
/// signature past it is not a directory.
#[test]
fn forward_search_stops() {
    let records = first_records(b"xxPK\x05\x06xxPK\x01\x02", &[0, 3, 7]);
    assert_eq!(records[&0], Some(2));
    assert_eq!(records[&3], Some(8));
    assert_eq!(records[&7], Some(8));
    assert_eq!(first_records(b"xxxx", &[0, 2])[&2], None);
}

/// A locator naming no Zip64 record leaves the classic values (Python
/// 3.9's and bsdtar's reading).
#[test]
fn dangling_locator_detected() {
    let zip = dangling_locator();
    assert!(is_zip(&zip));
    let (seen, r) = read_all(&zip);
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// `a.txt` and its directory, then `run.sh` ([`DECOYED`]) and its own
/// directory, then 56 bytes with no Zip64 signature that pass
/// libarchive's checks and state `run.sh`'s directory, a locator naming
/// them, and an end record for `a.txt`'s directory that fails
/// libarchive's checks (2 entries on its disk, 1 in total).
fn unsigned_zip64() -> Vec<u8> {
    let first = plain(&[Spec::stored("a.txt", b"a")]);
    let end = first.len() - END_LEN;
    let cd1 = le_u32(&first, end + 16).unwrap() as usize;
    let mut zip = first[..end].to_vec();
    let second = plain(&[Spec::deflated("run.sh", DECOYED)]);
    let second_end = second.len() - END_LEN;
    let base = zip.len();
    let cd2 = base + le_u32(&second, second_end + 16).unwrap() as usize;
    zip.extend(&second[..second_end]);
    zip[cd2 + 42..cd2 + 46].copy_from_slice(&(base as u32).to_le_bytes());
    let fake = zip.len() as u64;
    let mut record = zip64_record(1, 0, cd2 as u64);
    record[..4].copy_from_slice(END_SIG);
    zip.extend(record);
    zip.extend(locator(fake));
    let size = (zip.len() - cd1) as u32;
    zip.extend(END_SIG);
    zip.extend([0, 0, 0, 0, 2, 0, 1, 0]);
    zip.extend(size.to_le_bytes());
    zip.extend((cd1 as u32).to_le_bytes());
    zip.extend([0, 0]);
    zip
}

/// [`prefixed_zero_count`] with a count of 1, its directory record
/// giving `run.sh`'s absolute offset (not shifted for the prefix), then
/// `tail`: unzip finds no header at the shifted offset and retries
/// unshifted.
fn unshifted_header(tail: &[u8]) -> Vec<u8> {
    let mut zip = with_count(prefixed_zero_count(), 1);
    let cd = zip.windows(4).rposition(|w| w == CENTRAL_SIG).unwrap();
    let prefix = b"#!/bin/sh\nexit 0\n".len() as u32;
    zip[cd + 42..cd + 46].copy_from_slice(&prefix.to_le_bytes());
    zip.extend(tail);
    zip
}

/// A directory record whose local header is unshifted is detected and
/// read there, as unzip retries it.
#[test]
fn unshifted_header_read() {
    for tail in [&b""[..], b"\n"] {
        let zip = unshifted_header(tail);
        assert!(is_zip(&zip), "tail {tail:?}");
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
        assert!(r.gaps.is_empty(), "{r:?}");
    }
}

/// A locator naming unsigned bytes that libarchive takes as a Zip64
/// record still has the directory they state read, as bsdtar does.
#[test]
fn unsigned_zip64_read() {
    let zip = unsigned_zip64();
    assert!(is_zip(&zip));
    let (seen, r) = read_all(&zip);
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
    assert!(has_bytes(&seen, b"a"), "{r:?}");
}

/// libarchive's checks on unsigned Zip64 bytes: the locator's disks, the
/// record's size, disks and counts.
#[test]
fn libarchive_zip64_checks() {
    let record = zip64_record(1, 0, 0);
    let locator = locator(0);
    assert!(libarchive_zip64(&locator, &record, 56));
    assert!(!libarchive_zip64(&locator, &record, 55));
    let mut bad = record.clone();
    bad[20] = 1;
    assert!(!libarchive_zip64(&locator, &bad, 56));
    let mut bad = record.clone();
    bad[24] = 2;
    assert!(!libarchive_zip64(&locator, &bad, 56));
    let mut bad = locator.clone();
    bad[16] = 2;
    assert!(!libarchive_zip64(&bad, &record, 56));
    let mut bad = locator.clone();
    bad[4] = 1;
    assert!(!libarchive_zip64(&bad, &record, 56));
    // The size field plus 12 must lie in 56..=16384 and not overflow.
    for (size, ok) in [(43, false), (44, true), (16372, true), (16373, false)] {
        let mut r = record.clone();
        r[4..12].copy_from_slice(&(size as u64).to_le_bytes());
        assert_eq!(libarchive_zip64(&locator, &r, 1 << 20), ok, "{size}");
    }
    let mut r = record.clone();
    r[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(!libarchive_zip64(&locator, &r, u64::MAX));
}

/// `data` with its `fail`th read failing, as an I/O error or a refused
/// allowance does.
struct FailingRead<'d> {
    data: &'d [u8],
    fail: usize,
    reads: std::cell::Cell<usize>,
}

impl ByteSource for FailingRead<'_> {
    fn source_len(&self) -> u64 {
        self.data.source_len()
    }

    fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let n = self.reads.replace(self.reads.get() + 1);
        (n != self.fail).then(|| self.data.read_range(off, len))?
    }
}

/// A failed read leaves the format unknown, never "not a zip" (§11.8).
#[test]
fn failed_read_unknown() {
    let zips = [
        prefixed_zero_count(),
        zip64_zero_count(0),
        zip64_prefix_decoy(0),
        dangling_locator(),
        negative_shift(),
    ];
    for (i, zip) in zips.iter().enumerate() {
        for fail in 0..12 {
            let reads = std::cell::Cell::new(0);
            let src = FailingRead {
                data: zip,
                fail,
                reads,
            };
            assert_ne!(is_zip_format(&src), Some(false), "zip {i}, read {fail}");
        }
    }
}

/// `data`, summing the bytes asked of it.
struct CountingRead<'d> {
    data: &'d [u8],
    read: Cell<u64>,
}

impl ByteSource for CountingRead<'_> {
    fn source_len(&self) -> u64 {
        self.data.source_len()
    }

    fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        self.read.set(self.read.get() + len as u64);
        self.data.read_range(off, len)
    }
}

/// Detection's searches share one budget: three ~7 MiB searches (the
/// classic, named Zip64 and before-locator readings) exhaust it, and
/// running out counts as a zip (§11.12).
#[test]
fn probe_budget_shared() {
    let mut data = vec![0; 7 << 20];
    data.extend(CENTRAL_SIG);
    data.extend([0; CENTRAL_LEN - 4]);
    let zip64_at = data.len() as u64;
    data.extend(zip64_record(0, 0, 1));
    data.extend(locator(zip64_at));
    let end_at = data.len() as u32;
    data.extend(END_SIG);
    data.extend([0; 8]);
    data.extend(end_at.to_le_bytes());
    data.extend(0u32.to_le_bytes());
    data.extend(0u16.to_le_bytes());
    let src = CountingRead {
        data: &data,
        read: Cell::new(0),
    };
    assert_eq!(is_zip_format(&src), Some(true));
    let most = MAX_PROBE_BYTES + 2 * END_SEARCH_LEN as u64;
    assert!(src.read.get() <= most, "{} read", src.read.get());
}

/// `a.txt`, then a directory record past the count of 1 named `ghost`,
/// pointing at no local header, whose comment is the end record.
fn straddling_record() -> Vec<u8> {
    let mut zip = plain(&[Spec::stored("a.txt", b"a")]);
    let mut ghost = CENTRAL_SIG.to_vec();
    ghost.extend([0; 24]); // versions, flags, method, time, CRC, sizes
    ghost.extend(5u16.to_le_bytes());
    ghost.extend(0u16.to_le_bytes());
    ghost.extend((END_LEN as u16).to_le_bytes());
    ghost.extend([0; 8]); // disk, attributes
    ghost.extend(0x7FFFu32.to_le_bytes());
    ghost.extend(b"ghost");
    let at = zip.len() - END_LEN;
    zip.splice(at..at, ghost.iter().copied());
    let eocd = at + ghost.len();
    let size = le_u32(&zip, eocd + 12).unwrap() + ghost.len() as u32;
    zip[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
    zip
}

/// A record past the count that runs past the end position makes the
/// directory short rather than being dropped without a word.
#[test]
fn past_end_record_gap() {
    let (_, r) = read_all(&marked_decoy_end());
    let short = GapKind::Damaged(Damage::CentralDirectoryShort);
    assert!(kinds(&r).contains(&short), "{r:?}");
}

/// A record straddling the end record is not read, so it leaves no gap
/// under its name, but the directory is short.
#[test]
fn straddling_record_rejected() {
    let (seen, r) = read_all(&straddling_record());
    assert!(has_bytes(&seen, b"a"));
    assert!(!r.gaps.iter().any(|g| g.member.contains("ghost")), "{r:?}");
    let short = GapKind::Damaged(Damage::CentralDirectoryShort);
    assert!(kinds(&r).contains(&short), "{r:?}");
}

/// [`walk_blocked`] with a count of 1 and the 16-bit length at `field`
/// of `run.sh`'s directory record (28 name, 30 extra, 32 comment) set to
/// run past the end of the file.
fn cut_record(field: usize) -> Vec<u8> {
    let mut zip = with_count(walk_blocked(), 1);
    let record = zip.windows(4).rposition(|w| w == CENTRAL_SIG).unwrap();
    zip[record + field..record + field + 2].copy_from_slice(&1000u16.to_le_bytes());
    zip
}

/// A record past the count that does not parse makes the directory
/// short rather than ending it without a word.
#[test]
fn cut_record_gap() {
    for field in [28, 30, 32] {
        let (seen, r) = read_all(&cut_record(field));
        assert!(has_bytes(&seen, b"a"), "field {field}: {r:?}");
        let short = GapKind::Damaged(Damage::CentralDirectoryShort);
        assert!(kinds(&r).contains(&short), "field {field}: {r:?}");
    }
}

/// A Zip64 archive whose count is right reads no record past it.
#[test]
fn zip64_count_exact() {
    let specs = [Spec::stored("a", b"one"), Spec::deflated("b", b"two")];
    let layout = Layout {
        zip64: true,
        ..Layout::default()
    };
    let (seen, r) = read_all(&build(&specs, &layout));
    assert_eq!(seen.len(), 2, "{seen:?}");
    let missing = GapKind::Damaged(Damage::LocalHeaderMissing);
    assert!(!kinds(&r).contains(&missing), "{r:?}");
}

/// Whether `r` has a gap for a damaged or disagreeing directory.
fn damaged(r: &ZipRead) -> bool {
    r.gaps
        .iter()
        .any(|g| matches!(g.kind, GapKind::Damaged(_) | GapKind::Disagree(_)))
}

/// Beside a signed Zip64 record whose count disagrees with the classic
/// record's, Info-ZIP reads the classic record, so both are read (#363).
#[test]
fn disagreeing_reads_both() {
    let zip = zip64_decoy_end();
    let end = zip.len() - END_LEN;
    let readings = end_readings(&zip, end);
    assert!(
        readings.iter().any(|e| e.zip64 && e.entries == 1),
        "{readings:?}"
    );
    assert!(readings
        .iter()
        .any(|e| !e.zip64 && e.entries == 2 && e.ends_at == end as u64));
    let (seen, r) = read_all(&zip);
    let names: Vec<&str> = seen.iter().map(|s| s.0.as_str()).collect();
    assert!(
        names.contains(&"a.txt") && names.contains(&"run.sh"),
        "{r:?}"
    );
    assert!(has_bytes(&seen, DECOYED), "{r:?}");
}

/// A Zip64 archive whose classic fields all hold markers reads as the
/// Zip64 record alone, in full.
#[test]
fn zip64_markers_only() {
    let specs = [Spec::stored("a", b"one"), Spec::deflated("b", b"two")];
    let layout = Layout {
        zip64: true,
        ..Layout::default()
    };
    let zip = build(&specs, &layout);
    let readings = end_readings(&zip, zip.len() - END_LEN);
    assert_eq!(readings.len(), 1, "{readings:?}");
    assert!(readings[0].zip64);
    let (seen, r) = read_all(&zip);
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(!damaged(&r), "{r:?}");
}

/// [`plain`] `a` with a Zip64 end record saying `entries` and the
/// classic start set to the all-ones marker.
fn start_marked(entries: u64) -> Vec<u8> {
    let mut zip = with_zip64_end(plain(&[Spec::stored("a", b"alpha")]), entries, None);
    let end = zip.len() - END_LEN;
    zip[end + 16..end + 20].copy_from_slice(&[0xFF; 4]);
    zip
}

/// With only the start marked, Info-ZIP takes the Zip64 record when the
/// count and size agree with it, and the classic record when they do not.
#[test]
fn partial_marker_agreement() {
    let agree = start_marked(1);
    let readings = end_readings(&agree, agree.len() - END_LEN);
    assert!(readings.iter().all(|e| e.zip64), "{readings:?}");
    let (seen, r) = read_all(&agree);
    assert!(has_bytes(&seen, b"alpha"), "{r:?}");
    assert!(!damaged(&r), "{r:?}");
    let disagree = start_marked(2);
    let readings = end_readings(&disagree, disagree.len() - END_LEN);
    assert!(
        readings.iter().any(|e| e.stated_start == U32_MAX),
        "{readings:?}"
    );
}

/// A compressed member's consumed input is masked even when it delivers
/// no output: an empty deflated member, and one whose first block fails
/// (§6.2, #507).
#[test]
fn compressed_input_masked_without_output() {
    let (seen, r) = read_all(&plain(&[Spec::deflated("e", b"")]));
    assert!(seen.is_empty() && r.gaps.is_empty(), "{:?}", r.gaps);
    // Data at 30 + 1: a 5-byte empty stored block.
    assert_eq!(r.data_spans, vec![31..36]);

    // A stored block whose NLEN is not LEN's complement.
    let mut bad = Spec::deflated("b", b"hello");
    bad.payload = vec![0x01, 0x05, 0x00, 0x00, 0x00, b'h', b'e', b'l', b'l', b'o'];
    bad.csize = bad.payload.len() as u64;
    bad.local_csize = bad.csize;
    let (seen, r) = read_all(&plain(&[bad]));
    assert!(seen.is_empty());
    assert!(
        kinds(&r).contains(&GapKind::Damaged(Damage::Undecodable)),
        "{:?}",
        r.gaps
    );
    assert_eq!(r.data_spans.len(), 1);
    assert_eq!(r.data_spans[0].start, 31);
    assert!(!r.data_spans[0].is_empty(), "{:?}", r.data_spans);
}
