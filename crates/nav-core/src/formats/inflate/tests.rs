use super::checksum::{adler32, crc32, CRC32_TABLE};
use super::huffman::{LoneCode, CLEN_ORDER, FIXED_BUILDS};
use super::output::{FLUSH_CHUNK, WINDOW};
use super::tests_support::{
    empty_dynamic_blocks, empty_fixed_blocks, EMPTY_DYNAMIC_BITS, EMPTY_FIXED_BITS,
};
use super::*;

/// Generous ceiling for the ordinary vectors; the budget is tested separately.
const BIG: usize = 1 << 20;

/// Small budget for the corruption sweeps: they only check for panics and
/// run thousands of decodes, so a low ceiling keeps `cargo test` quick
/// while still exercising every header/Huffman/back-reference path.
const FLIP_BUDGET: usize = 4096;

/// Vectors generated from CPython's zlib — checked against a reference
/// implementation, not this decoder. See `fixtures/formats/inflate/` and its generator.
macro_rules! raw_vectors {
        ($($name:literal),* $(,)?) => {
            [$((
                $name,
                include_bytes!(concat!("../../../fixtures/formats/inflate/", $name, ".in")).as_slice(),
                include_bytes!(concat!("../../../fixtures/formats/inflate/", $name, ".out")).as_slice(),
            )),*]
        };
    }

fn raw_cases() -> [(&'static str, &'static [u8], &'static [u8]); 8] {
    raw_vectors![
        "empty",
        "hello",
        "fixed",
        "stored",
        "dynamic_text",
        "zeros_64k",
        "window",
        "random_4k",
    ]
}

fn zlib_cases() -> [(&'static str, &'static [u8], &'static [u8]); 3] {
    raw_vectors!["zlib_hello", "zlib_toc", "zlib_scripts_gzip_stored"]
}

#[test]
fn gzip_over_gzip_vector_decodes_to_the_inner_gzip() {
    let [(_, input, expected)] = raw_vectors!["gzip_scripts_gzip_stored"];
    assert_eq!(gzip_decompress(input, 1 << 20).as_deref(), Ok(expected));
}

const BOMB: &[u8] = include_bytes!("../../../fixtures/formats/inflate/bomb.in");

#[test]
fn decodes_reference_vectors() {
    for (name, input, expected) in raw_cases() {
        match inflate(input, BIG) {
            Ok(got) => assert_eq!(got, expected, "{name}: output mismatch"),
            Err(e) => panic!("{name}: expected success, got {e:?}"),
        }
    }
}

#[test]
fn decodes_zlib_wrapped_vectors() {
    for (name, input, expected) in zlib_cases() {
        match zlib_decompress(input, BIG) {
            Ok(got) => assert_eq!(got, expected, "{name}: output mismatch"),
            Err(e) => panic!("{name}: expected success, got {e:?}"),
        }
    }
}

/// Confirms the corpus actually reaches all three block types.
#[test]
fn corpus_covers_every_block_type() {
    // `stored` is level 0 (BTYPE=00), `fixed` is level 1 on a tiny input
    // (BTYPE=01), `dynamic_text` is level 9 on varied text (BTYPE=10).
    for (name, input, _) in raw_cases() {
        if !matches!(name, "stored" | "fixed" | "dynamic_text") {
            continue;
        }
        let mut r = BitReader::new(input);
        let _final = r.bits(1).expect("block header");
        let btype = r.bits(2).expect("block type");
        let want = match name {
            "stored" => 0,
            "fixed" => 1,
            _ => 2,
        };
        assert_eq!(btype, want, "{name}: unexpected first block type");
    }
}

/// The budget is a hard ceiling, reported as `BudgetExceeded`, not corruption.
#[test]
fn budget_stops_a_bomb() {
    const FULL: usize = 8 * 1024 * 1024;
    assert_eq!(inflate(BOMB, FULL - 1), Err(InflateError::BudgetExceeded));
    assert_eq!(inflate(BOMB, 0), Err(InflateError::BudgetExceeded));
    assert_eq!(inflate(BOMB, 1024), Err(InflateError::BudgetExceeded));

    let out = inflate(BOMB, FULL).expect("exact budget should succeed");
    assert_eq!(out.len(), FULL);
    assert!(out.iter().all(|&b| b == 0));
}

/// An exactly-sufficient budget succeeds and one byte less does not.
#[test]
fn budget_boundary_is_exact() {
    let (_, input, expected) = raw_cases()[5]; // zeros_64k
    assert_eq!(expected.len(), 65536);
    assert!(inflate(input, expected.len()).is_ok());
    assert_eq!(
        inflate(input, expected.len() - 1),
        Err(InflateError::BudgetExceeded)
    );
}

/// Byte offsets to probe within an input of `len` bytes: exhaustive for
/// small inputs, and for large ones the whole header region + an even
/// stride across the body + the tail (a full sweep costs seconds in debug
/// for no extra coverage).
fn probe_offsets(len: usize) -> Vec<usize> {
    const EXHAUSTIVE_UP_TO: usize = 1024;
    const HEAD: usize = 128;
    const SAMPLES: usize = 256;

    if len <= EXHAUSTIVE_UP_TO {
        return (0..len).collect();
    }
    let mut v: Vec<usize> = (0..HEAD.min(len)).collect();
    let stride = (len / SAMPLES).max(1);
    v.extend((HEAD..len).step_by(stride));
    v.extend(len.saturating_sub(8)..len);
    v.sort_unstable();
    v.dedup();
    v
}

/// Every prefix of a stream must either error or produce the exact full
/// output — never a partial result presented as complete, never a panic.
#[test]
fn prefixes_fail_cleanly() {
    for (name, input, expected) in raw_cases() {
        for n in probe_offsets(input.len()) {
            match inflate(&input[..n], BIG) {
                Err(_) => {}
                Ok(got) => assert_eq!(
                    got, expected,
                    "{name}: prefix of {n} bytes decoded to something other than the full output"
                ),
            }
        }
    }
    for (name, input, expected) in zlib_cases() {
        for n in probe_offsets(input.len()) {
            match zlib_decompress(&input[..n], BIG) {
                Err(_) => {}
                Ok(got) => assert_eq!(got, expected, "{name}: short prefix decoded"),
            }
        }
    }
}

/// Corrupting a stream must never panic, hang, or read out of bounds.
#[test]
fn bit_flips_do_not_panic() {
    for (_, input, _) in raw_cases() {
        for byte in probe_offsets(input.len()) {
            for bit in 0..8 {
                let mut v = input.to_vec();
                if let Some(b) = v.get_mut(byte) {
                    *b ^= 1 << bit;
                }
                let _ = inflate(&v, FLIP_BUDGET);
            }
        }
    }
}

/// Truncating in the middle of a dynamic block's code-length table is a
/// distinct path from truncating the compressed data itself.
#[test]
fn truncated_dynamic_header_is_an_error() {
    let (_, input, _) = raw_cases()[4]; // dynamic_text
    for n in 1..40.min(input.len()) {
        assert!(
            inflate(&input[..n], BIG).is_err(),
            "dynamic header truncated to {n} bytes should not decode"
        );
    }
}

#[test]
fn fixed_tables_build_from_the_rfc_lengths() {
    assert!(fixed_tables().is_ok());
}

#[test]
fn empty_fixed_blocks_reuse_one_table_build() {
    const N: usize = 100_000;
    let mut stream = vec![0u8; (N * 10).div_ceil(8)];
    for blk in 0..N {
        // Per block: BFINAL, BTYPE=1 (bits 1,0), then 7 zero bits for EOB.
        let base = blk * 10;
        let bits = [(blk == N - 1) as u8, 1, 0];
        for (k, b) in bits.iter().enumerate() {
            let i = base + k;
            stream[i / 8] |= b << (i % 8);
        }
    }
    let budget = 1 << 24; // keeps 100k blocks under the work cap
    assert_eq!(inflate(&stream, budget), Ok(vec![]));
    // Dropping the last byte loses the final block's bits.
    assert_eq!(
        inflate(&stream[..stream.len() - 1], budget),
        Err(InflateError::Truncated)
    );
    // One build total, however many fixed blocks were decoded.
    assert_eq!(FIXED_BUILDS.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[test]
fn reserved_block_type_is_malformed() {
    // BFINAL=1, BTYPE=11.
    assert_eq!(inflate(&[0x07], BIG), Err(InflateError::Malformed));
}

#[test]
fn distance_before_start_of_output_is_malformed() {
    // Hand-built fixed-Huffman block: literal 'A', then a distance-7
    // back-reference — further back than anything written.
    assert_eq!(
        inflate(&[0x73, 0x04, 0x52], BIG),
        Err(InflateError::Malformed)
    );
    // Distance 1 is valid — confirms the rejection is about the distance.
    assert_eq!(
        inflate(&[0x73, 0x04, 0x02, 0x00], BIG).as_deref(),
        Ok(b"AAAA".as_slice())
    );
}

#[test]
fn zlib_header_is_validated() {
    assert_eq!(zlib_decompress(&[], BIG), Err(InflateError::Truncated));
    assert_eq!(zlib_decompress(&[0x78], BIG), Err(InflateError::Truncated));
    // CM=7 is not deflate.
    assert_eq!(
        zlib_decompress(&[0x77, 0x9c, 0x00], BIG),
        Err(InflateError::BadHeader)
    );
    // Correct CM but the header checksum fails.
    assert_eq!(
        zlib_decompress(&[0x78, 0x9d, 0x00], BIG),
        Err(InflateError::BadHeader)
    );
    // FDICT set: preset dictionaries are not supported.
    assert_eq!(
        zlib_decompress(&[0x78, 0xbb, 0x00], BIG),
        Err(InflateError::BadHeader)
    );
}

#[test]
fn adler_mismatch_is_reported_separately() {
    let (_, input, _) = zlib_cases()[0];
    let mut v = input.to_vec();
    let last = v.len() - 1;
    v[last] ^= 0xff;
    assert_eq!(
        zlib_decompress(&v, BIG),
        Err(InflateError::ChecksumMismatch)
    );
}

#[test]
fn adler32_matches_known_values() {
    assert_eq!(adler32(b""), 1);
    assert_eq!(adler32(b"a"), 0x0062_0062);
    assert_eq!(adler32(b"abc"), 0x024d_0127);
    assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
}

/// A raw stream handed to the zlib entry point (and vice versa) must fail
/// rather than half-decode.
#[test]
fn wrappers_are_not_interchangeable() {
    let (_, raw_input, _) = raw_cases()[1]; // hello, raw deflate
    assert!(zlib_decompress(raw_input, BIG).is_err());
    let (_, zlib_input, _) = zlib_cases()[0];
    assert!(inflate(zlib_input, BIG).is_err());
}

#[test]
fn huffman_table_completeness_follows_zlib() {
    // Three one-bit codes cannot coexist: the tree has room for two.
    assert_eq!(
        Huffman::new(&[1, 1, 1], LoneCode::Allowed).err(),
        Some(InflateError::Malformed)
    );
    // A length beyond the 15-bit maximum.
    assert_eq!(
        Huffman::new(&[16], LoneCode::Allowed).err(),
        Some(InflateError::Malformed)
    );
    // A complete two-code table is fine.
    assert!(Huffman::new(&[1, 1], LoneCode::Allowed).is_ok());
    // Incomplete sets are rejected, except a lone 1-bit code where zlib allows one.
    assert_eq!(
        Huffman::new(&[2, 2], LoneCode::Allowed).err(),
        Some(InflateError::Malformed)
    );
    assert_eq!(
        Huffman::new(&[1], LoneCode::Rejected).err(),
        Some(InflateError::Malformed)
    );
    assert!(Huffman::new(&[1], LoneCode::Allowed).is_ok());
    // An empty set is accepted; decoding from it fails without reading input.
    assert!(Huffman::new(&[0, 0], LoneCode::Allowed).is_ok());
    let empty = Huffman::new(&[0, 0], LoneCode::Rejected).unwrap();
    assert_eq!(
        empty.decode(&mut BitReader::new(&[])),
        Err(InflateError::Malformed)
    );
}

#[test]
fn empty_input_is_truncated_not_empty_output() {
    assert_eq!(inflate(&[], BIG), Err(InflateError::Truncated));
}

// --- gzip (RFC 1952) ---------------------------------------------------

macro_rules! gzip_vectors {
        ($($name:literal),* $(,)?) => {
            [$((
                $name,
                include_bytes!(concat!("../../../fixtures/formats/gzip/", $name, ".in")).as_slice(),
                include_bytes!(concat!("../../../fixtures/formats/gzip/", $name, ".out")).as_slice(),
            )),*]
        };
    }

fn gzip_cases() -> [(&'static str, &'static [u8], &'static [u8]); 9] {
    gzip_vectors![
        "plain",
        "empty",
        "fname",
        "extra",
        "comment",
        "hcrc",
        "all_fields",
        "multiblock",
        // Not synthetic: the actual gzip'd cpio `Scripts` entry from a
        // pkgbuild-produced package.
        "real_scripts",
    ]
}

const GZIP_BOMB: &[u8] = include_bytes!("../../../fixtures/formats/gzip/bomb.in");

#[test]
fn decodes_gzip_vectors() {
    for (name, input, expected) in gzip_cases() {
        match gzip_decompress(input, BIG) {
            Ok(got) => assert_eq!(got, expected, "{name}: output mismatch"),
            Err(e) => panic!("{name}: expected success, got {e:?}"),
        }
    }
}

/// Each optional header field shifts where the deflate data starts.
#[test]
fn gzip_optional_fields_are_skipped_correctly() {
    for (name, input, expected) in gzip_cases() {
        if !matches!(name, "fname" | "extra" | "comment" | "hcrc" | "all_fields") {
            continue;
        }
        let got = gzip_decompress(input, BIG).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(got, expected, "{name}");
    }
}

#[test]
fn gzip_budget_stops_a_bomb() {
    const FULL: usize = 8 * 1024 * 1024;
    assert_eq!(
        gzip_decompress(GZIP_BOMB, FULL - 1),
        Err(InflateError::BudgetExceeded)
    );
    let out = gzip_decompress(GZIP_BOMB, FULL).expect("exact budget should succeed");
    assert_eq!(out.len(), FULL);
}

#[test]
fn gzip_header_is_validated() {
    assert_eq!(gzip_decompress(&[], BIG), Err(InflateError::Truncated));
    assert_eq!(gzip_decompress(&[0x1f], BIG), Err(InflateError::Truncated));
    // Wrong magic.
    assert_eq!(
        gzip_decompress(&[0x1f, 0x8c, 8, 0], BIG),
        Err(InflateError::BadHeader)
    );
    // Compression method other than deflate.
    assert_eq!(
        gzip_decompress(&[0x1f, 0x8b, 7, 0], BIG),
        Err(InflateError::BadHeader)
    );
    // Reserved flag bits set.
    assert_eq!(
        gzip_decompress(&[0x1f, 0x8b, 8, 0x20], BIG),
        Err(InflateError::BadHeader)
    );
    // FNAME set but never terminated: must not scan past the buffer.
    let mut v = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 3];
    v.extend_from_slice(b"unterminated-name");
    assert_eq!(gzip_decompress(&v, BIG), Err(InflateError::Truncated));
}

/// A gzip header plus one stored block of `body`, then `trailer`.
fn gzip_stored_one(body: &[u8], trailer: &[u8]) -> Vec<u8> {
    let n = u16::try_from(body.len()).expect("small");
    let mut v = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 1];
    v.extend_from_slice(&n.to_le_bytes());
    v.extend_from_slice(&(!n).to_le_bytes());
    v.extend_from_slice(body);
    v.extend_from_slice(trailer);
    v
}

#[test]
fn gzip_reports_the_input_it_consumed() {
    let body = b"#!/bin/sh\necho hi\n";
    let mut trailer = crc32(body).to_le_bytes().to_vec();
    trailer.extend_from_slice(&(body.len() as u32).to_le_bytes());
    let whole = gzip_stored_one(body, &trailer);
    let body_end = whole.len() - 8;

    // Complete: everything up to the trailer.
    let (out, used, r) = gzip_decompress_consumed(&whole, BIG);
    assert_eq!((out.as_slice(), used, r), (&body[..], body_end, Ok(())));
    // A bad header consumes nothing; a damaged trailer stops before it.
    assert_eq!(gzip_decompress_consumed(&[0x1f, 0x8b, 7], BIG).1, 0);
    let mut bad = whole.clone();
    bad[body_end] ^= 0xff;
    let (_, used, r) = gzip_decompress_consumed(&bad, BIG);
    assert_eq!((used, r), (body_end, Err(InflateError::ChecksumMismatch)));
    // Cut inside the stored block: all of the input was read.
    let cut = &whole[..20];
    let (out, used, r) = gzip_decompress_consumed(cut, BIG);
    assert_eq!((out.len(), used, r), (5, 20, Err(InflateError::Truncated)));
    // Out of output budget: the rest of the block is still unread.
    let (out, used, r) = gzip_decompress_consumed(&whole, 4);
    assert_eq!(
        (out.len(), used, r),
        (4, 19, Err(InflateError::BudgetExceeded))
    );
}

#[test]
fn gzip_trailer_is_verified() {
    let (_, input, _) = gzip_cases()[0]; // plain
                                         // Corrupt the CRC-32.
    let mut v = input.to_vec();
    let n = v.len();
    v[n - 8] ^= 0xff;
    assert_eq!(
        gzip_decompress(&v, BIG),
        Err(InflateError::ChecksumMismatch)
    );
    // Corrupt ISIZE, leaving the CRC intact.
    let mut v = input.to_vec();
    v[n - 4] ^= 0xff;
    assert_eq!(
        gzip_decompress(&v, BIG),
        Err(InflateError::ChecksumMismatch)
    );
    // A truncated trailer is truncation, not corruption.
    assert_eq!(
        gzip_decompress(&input[..n - 3], BIG),
        Err(InflateError::Truncated)
    );
}

#[test]
fn gzip_prefixes_fail_cleanly() {
    for (name, input, expected) in gzip_cases() {
        for n in probe_offsets(input.len()) {
            match gzip_decompress(&input[..n], BIG) {
                Err(_) => {}
                Ok(got) => assert_eq!(got, expected, "{name}: short prefix decoded"),
            }
        }
    }
}

#[test]
fn gzip_bit_flips_do_not_panic() {
    for (_, input, _) in gzip_cases() {
        for byte in probe_offsets(input.len()) {
            for bit in 0..8 {
                let mut v = input.to_vec();
                if let Some(b) = v.get_mut(byte) {
                    *b ^= 1 << bit;
                }
                let _ = gzip_decompress(&v, FLIP_BUDGET);
            }
        }
    }
}

/// The three wrappers must not accept each other's streams.
#[test]
fn gzip_is_not_confused_with_zlib_or_raw() {
    let (_, gz, _) = gzip_cases()[0];
    assert!(zlib_decompress(gz, BIG).is_err());
    assert!(inflate(gz, BIG).is_err());
    let (_, zl, _) = zlib_cases()[0];
    assert_eq!(gzip_decompress(zl, BIG), Err(InflateError::BadHeader));
}

#[test]
fn crc32_table_matches_the_bitwise_register() {
    for (i, &entry) in CRC32_TABLE.iter().enumerate() {
        let mut crc = i as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
        assert_eq!(entry, crc, "{i}");
    }
}

#[test]
fn crc32_matches_known_values() {
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(b"a"), 0xE8B7_BE43);
    assert_eq!(crc32(b"abc"), 0x3524_41C2);
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
}

// --- partial decoding (#75) ---------------------------------------------

type Partial = (Vec<u8>, Result<(), InflateError>);

fn zlib_wrap(raw: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut v = vec![0x78, 0x9c];
    v.extend_from_slice(raw);
    v.extend_from_slice(&adler32(plain).to_be_bytes());
    v
}

/// Strict and partial must agree: same error, and `Ok` iff `Ok`.
fn assert_agree(strict: Result<Vec<u8>, InflateError>, partial: &Partial, what: &str) {
    match (&strict, &partial.1) {
        (Ok(s), Ok(())) => assert_eq!(s, &partial.0, "{what}"),
        (Err(a), Err(b)) => assert_eq!(a, b, "{what}"),
        _ => panic!("{what}: strict {strict:?} vs partial {:?}", partial.1),
    }
}

type WrappedCase = (
    &'static str,
    &'static [u8],
    &'static [u8],
    fn(&[u8], usize) -> Partial,
    fn(&[u8], usize) -> Result<Vec<u8>, InflateError>,
);

fn all_wrapped_cases() -> Vec<WrappedCase> {
    let mut v: Vec<WrappedCase> = Vec::new();
    for (n, i, o) in zlib_cases() {
        v.push((n, i, o, zlib_decompress_partial, zlib_decompress));
    }
    for (n, i, o) in gzip_cases() {
        v.push((n, i, o, gzip_decompress_partial, gzip_decompress));
    }
    v
}

#[test]
fn partial_on_an_intact_stream_is_the_full_output() {
    for (name, input, expected, partial, _) in all_wrapped_cases() {
        assert_eq!(partial(input, BIG), (expected.to_vec(), Ok(())), "{name}");
    }
}

#[test]
fn partial_with_a_missing_trailer_keeps_everything() {
    let (_, zl, zl_out) = zlib_cases()[1];
    for cut in [4, 2] {
        let got = zlib_decompress_partial(&zl[..zl.len() - cut], BIG);
        assert_eq!(got, (zl_out.to_vec(), Err(InflateError::Truncated)));
    }
    let (_, gz, gz_out) = gzip_cases()[0];
    for cut in [8, 4] {
        let got = gzip_decompress_partial(&gz[..gz.len() - cut], BIG);
        assert_eq!(got, (gz_out.to_vec(), Err(InflateError::Truncated)));
    }
}

#[test]
fn partial_with_a_bad_trailer_keeps_everything() {
    let (_, zl, zl_out) = zlib_cases()[1];
    let mut v = zl.to_vec();
    *v.last_mut().unwrap() ^= 0xff;
    assert_eq!(
        zlib_decompress_partial(&v, BIG),
        (zl_out.to_vec(), Err(InflateError::ChecksumMismatch))
    );
    let (_, gz, gz_out) = gzip_cases()[0];
    for from_end in [8, 4] {
        let mut v = gz.to_vec();
        let n = v.len();
        v[n - from_end] ^= 0xff;
        assert_eq!(
            gzip_decompress_partial(&v, BIG),
            (gz_out.to_vec(), Err(InflateError::ChecksumMismatch)),
            "flip at -{from_end}"
        );
    }
}

#[test]
fn partial_prefixes_are_monotonic_prefixes_and_agree_with_strict() {
    for (name, input, expected, partial, strict) in all_wrapped_cases() {
        let mut last = 0;
        for n in probe_offsets(input.len()) {
            let cut = &input[..n];
            let got = partial(cut, BIG);
            assert!(expected.starts_with(&got.0), "{name}@{n}: not a prefix");
            assert!(got.0.len() >= last, "{name}@{n}: output shrank");
            last = got.0.len();
            assert!(got.1.is_err(), "{name}@{n}: a strict prefix decoded");
            assert_agree(strict(cut, BIG), &got, &format!("{name}@{n}"));
        }
    }
}

#[test]
fn partial_bit_flips_respect_budget_and_agree_with_strict() {
    for (name, input, _, partial, strict) in all_wrapped_cases() {
        for byte in probe_offsets(input.len()) {
            for bit in 0..8 {
                let mut v = input.to_vec();
                if let Some(b) = v.get_mut(byte) {
                    *b ^= 1 << bit;
                }
                let got = partial(&v, FLIP_BUDGET);
                assert!(got.0.len() <= FLIP_BUDGET, "{name}@{byte}.{bit}");
                assert_agree(
                    strict(&v, FLIP_BUDGET),
                    &got,
                    &format!("{name}@{byte}.{bit}"),
                );
            }
        }
    }
}

#[test]
fn partial_budget_clamps_a_bomb_to_exactly_the_budget() {
    let mut zl = vec![0x78, 0x01];
    zl.extend_from_slice(BOMB);
    for budget in [4096, 5000] {
        let want = (vec![0u8; budget], Err(InflateError::BudgetExceeded));
        assert_eq!(zlib_decompress_partial(&zl, budget), want);
        assert_eq!(gzip_decompress_partial(GZIP_BOMB, budget), want);
    }
    assert_eq!(
        zlib_decompress_partial(&zl, 0),
        (Vec::new(), Err(InflateError::BudgetExceeded))
    );
    assert_eq!(
        gzip_decompress_partial(GZIP_BOMB, 0),
        (Vec::new(), Err(InflateError::BudgetExceeded))
    );
}

/// Literals, long back-references, and stored blocks each cross the budget.
#[test]
fn partial_budget_clamps_every_block_kind() {
    for (name, raw, plain) in raw_cases() {
        if plain.len() < 2 {
            continue;
        }
        let zl = zlib_wrap(raw, plain);
        for budget in [1, plain.len() / 2, plain.len() - 1] {
            let (out, r) = zlib_decompress_partial(&zl, budget);
            assert_eq!(r, Err(InflateError::BudgetExceeded), "{name}@{budget}");
            assert_eq!(out, &plain[..budget], "{name}@{budget}");
        }
    }
}

#[test]
fn partial_stored_block_cut_short_yields_the_present_bytes() {
    let mut zl = vec![0x78, 0x01, 0x01, 10, 0, !10u8, 0xff];
    zl.extend_from_slice(b"abcdef");
    assert_eq!(
        zlib_decompress_partial(&zl, BIG),
        (b"abcdef".to_vec(), Err(InflateError::Truncated))
    );
    // Over budget and cut short: the policy stop wins, as in the strict path.
    assert_eq!(
        zlib_decompress_partial(&zl, 4),
        (b"abcd".to_vec(), Err(InflateError::BudgetExceeded))
    );
}

#[test]
fn partial_header_failures_return_nothing() {
    let bad_zlib: [&[u8]; 5] = [
        &[],
        &[0x78],
        &[0x77, 0x9c, 0x00],
        &[0x78, 0x9d, 0x00],
        &[0x78, 0xbb, 0x00],
    ];
    for input in bad_zlib {
        let (out, r) = zlib_decompress_partial(input, BIG);
        assert!(out.is_empty() && r.is_err(), "{input:?}");
    }
    let bad_gzip: [&[u8]; 5] = [
        &[],
        &[0x1f],
        &[0x1f, 0x8c, 8, 0],
        &[0x1f, 0x8b, 8, 0x20],
        &[0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 3, b'x'],
    ];
    for input in bad_gzip {
        let (out, r) = gzip_decompress_partial(input, BIG);
        assert!(out.is_empty() && r.is_err(), "{input:?}");
    }
    assert_eq!(
        zlib_decompress_partial(&[0x77, 0x9c, 0], BIG).1,
        Err(InflateError::BadHeader)
    );
}

// --- Huffman completeness (#78) -----------------------------------------

/// DEFLATE bit packer: `lsb` for header fields, `code` for Huffman codes.
#[derive(Default)]
struct BitW(Vec<bool>);

impl BitW {
    fn lsb(&mut self, v: u32, n: u32) {
        self.0.extend((0..n).map(|i| (v >> i) & 1 == 1));
    }
    fn code(&mut self, v: u32, n: u32) {
        self.0.extend((0..n).rev().map(|i| (v >> i) & 1 == 1));
    }
    fn align(&mut self) {
        while !self.0.len().is_multiple_of(8) {
            self.0.push(false);
        }
    }
    fn finish(mut self) -> Vec<u8> {
        self.align();
        self.0
            .chunks(8)
            .map(|c| {
                c.iter()
                    .enumerate()
                    .fold(0u8, |a, (i, &b)| a | (u8::from(b) << i))
            })
            .collect()
    }
}

/// 258 literal/length code lengths, all zero but the given `(symbol, length)`s.
fn lit_lens(set: &[(usize, u8)]) -> Vec<u8> {
    let mut l = vec![0u8; 258];
    for &(s, n) in set {
        l[s] = n;
    }
    l
}

/// Dynamic block header whose code-length code gives symbols 0-3 two bits each.
fn dynamic_header(w: &mut BitW, bfinal: u32, lit: &[u8], dist: &[u8]) {
    w.lsb(bfinal, 1);
    w.lsb(2, 2);
    w.lsb(lit.len() as u32 - 257, 5);
    w.lsb(dist.len() as u32 - 1, 5);
    w.lsb(14, 4); // HCLEN = 18 entries, enough to reach symbol 1
    for sym in CLEN_ORDER.iter().take(18) {
        w.lsb(if *sym <= 3 { 2 } else { 0 }, 3);
    }
    for &l in lit.iter().chain(dist) {
        w.code(u32::from(l), 2);
    }
}

/// Complete literal/length set: `a`, `b`, 256, 257 at two bits each (00, 01, 10, 11).
fn complete_lit() -> Vec<u8> {
    lit_lens(&[(97, 2), (98, 2), (256, 2), (257, 2)])
}

/// `a`, then a length-3 match at distance 1, then end-of-block.
fn match_body(w: &mut BitW, dist_code: (u32, u32)) {
    w.code(0, 2);
    w.code(3, 2);
    w.code(dist_code.0, dist_code.1);
    w.code(2, 2);
}

fn one_block(lit: &[u8], dist: &[u8], body: impl FnOnce(&mut BitW)) -> Vec<u8> {
    let mut w = BitW::default();
    dynamic_header(&mut w, 1, lit, dist);
    body(&mut w);
    w.finish()
}

/// Each comment gives what libz 1.2.12 (the system `/usr/lib/libz.1.dylib`)
/// returns for the same raw bytes via `decompressobj(-15)`.
#[test]
fn incomplete_code_sets_follow_zlib() {
    let bad = Err(InflateError::Malformed);
    let aaaa = Ok(b"aaaa".to_vec());

    // 1. complete lit/len + complete dist: ok, "aaaa".
    let s = one_block(&complete_lit(), &[1, 1], |w| match_body(w, (0, 1)));
    assert_eq!(inflate(&s, BIG), aaaa);

    // 2. two-code incomplete lit/len: "invalid literal/lengths set".
    let s = one_block(&lit_lens(&[(97, 2), (256, 2)]), &[1, 1], |w| {
        w.code(0, 2);
        w.code(1, 2);
    });
    assert_eq!(inflate(&s, BIG), bad);

    // 3. two-code incomplete dist: "invalid distances set".
    let s = one_block(&complete_lit(), &[2, 2], |w| match_body(w, (0, 2)));
    assert_eq!(inflate(&s, BIG), bad);

    // 4. a lone 1-bit distance code, used: ok, "aaaa".
    let s = one_block(&complete_lit(), &[1], |w| match_body(w, (0, 1)));
    assert_eq!(inflate(&s, BIG), aaaa);

    // 5. empty distance set, literals only: ok, "a".
    let s = one_block(&lit_lens(&[(97, 1), (256, 1)]), &[0], |w| {
        w.code(0, 1);
        w.code(1, 1);
    });
    assert_eq!(inflate(&s, BIG), Ok(b"a".to_vec()));

    // 6a. lone 1-bit lit/len code that is 256: ok, empty output.
    let lone_eob = lit_lens(&[(256, 1)]);
    let s = one_block(&lone_eob, &[0], |w| w.code(0, 1));
    assert_eq!(inflate(&s, BIG), Ok(Vec::new()));
    // 6a'. the same table, reading its unused half: "invalid literal/length code".
    let s = one_block(&lone_eob, &[0], |w| {
        w.code(1, 1);
    });
    assert_eq!(inflate(&s, BIG), bad);

    // 6b. lone 1-bit lit/len code that is not 256: "invalid code -- missing end-of-block".
    let s = one_block(&lit_lens(&[(97, 1)]), &[0], |w| {
        w.code(0, 1);
        w.code(1, 1);
    });
    assert_eq!(inflate(&s, BIG), bad);

    // 8. complete lit/len set (`a`, `b`) with 256 at length 0: "invalid code -- missing end-of-block".
    let s = one_block(&lit_lens(&[(97, 1), (98, 1)]), &[0], |w| {
        w.code(0, 1);
        w.code(1, 1);
    });
    assert_eq!(inflate(&s, BIG), bad);

    // 10. empty distance set, a length symbol used: "invalid distance code".
    let lit = lit_lens(&[(97, 2), (256, 2), (257, 1)]);
    let s = one_block(&lit, &[0], |w| w.code(0, 1));
    assert_eq!(inflate(&s, BIG), bad);
}

/// Case 7: a code-length code that is a single 1-bit code: "invalid code lengths set".
#[test]
fn incomplete_code_length_code_is_rejected() {
    let mut w = BitW::default();
    w.lsb(1, 1);
    w.lsb(2, 2);
    w.lsb(0, 5);
    w.lsb(0, 5);
    w.lsb(0, 4); // HCLEN = 4: entries for 16, 17, 18, 0
    for v in [0, 0, 0, 1] {
        w.lsb(v, 3);
    }
    w.lsb(0, 32);
    assert_eq!(inflate(&w.finish(), BIG), Err(InflateError::Malformed));
}

/// Case 9: a stored block then a dynamic block with an incomplete lit/len
/// set; libz yields "invalid literal/lengths set" after the stored bytes.
#[test]
fn rejected_table_keeps_earlier_blocks_in_partial_output() {
    let mut w = BitW::default();
    w.lsb(0, 1); // BFINAL = 0
    w.lsb(0, 2); // stored
    w.align();
    w.lsb(3, 16);
    w.lsb(0xfffc, 16);
    for b in *b"abc" {
        w.lsb(u32::from(b), 8);
    }
    dynamic_header(&mut w, 1, &lit_lens(&[(97, 2), (256, 2)]), &[1, 1]);
    w.code(0, 2);
    w.code(1, 2);
    let wrapped = zlib_wrap(&w.finish(), b"abc");
    assert_eq!(
        zlib_decompress_partial(&wrapped, BIG),
        (b"abc".to_vec(), Err(InflateError::Malformed))
    );
    assert_eq!(zlib_decompress(&wrapped, BIG), Err(InflateError::Malformed));
}

// --- decode-work cap (#96) ----------------------------------------------

#[test]
fn empty_dynamic_block_decodes_to_nothing() {
    assert_eq!(inflate(&empty_dynamic_blocks(1), BIG), Ok(Vec::new()));
    assert_eq!(inflate(&empty_dynamic_blocks(5), BIG), Ok(Vec::new()));
}

/// Largest `n` for which `n` empty blocks of `block_bits` bits, each
/// charged `charge`, stay within the cap: the check after block `n`'s
/// BTYPE sees `ceil((block_bits * (n - 1) + 3) / 8)` bytes read.
fn max_blocks_under_cap(budget: usize, block_bits: usize, charge: usize) -> usize {
    let cap = work_cap(budget);
    (1..)
        .take_while(|&n| (block_bits * (n - 1) + 3).div_ceil(8) + n * charge <= cap)
        .last()
        .unwrap()
}

#[test]
fn empty_dynamic_blocks_hit_the_work_cap_exactly() {
    let budget = 1024;
    let n = max_blocks_under_cap(budget, EMPTY_DYNAMIC_BITS, DYNAMIC_BLOCK_WORK);
    assert_eq!(inflate(&empty_dynamic_blocks(n), budget), Ok(Vec::new()));
    assert_eq!(
        inflate(&empty_dynamic_blocks(n + 1), budget),
        Err(InflateError::BudgetExceeded)
    );
}

#[test]
fn empty_fixed_blocks_hit_the_work_cap_exactly() {
    let budget = 1024;
    let n = max_blocks_under_cap(budget, EMPTY_FIXED_BITS, BLOCK_WORK);
    assert_eq!(inflate(&empty_fixed_blocks(n), budget), Ok(Vec::new()));
    assert_eq!(
        inflate(&empty_fixed_blocks(n + 1), budget),
        Err(InflateError::BudgetExceeded)
    );
}

#[test]
fn work_cap_keeps_earlier_output_in_partial() {
    let mut w = BitW::default();
    w.lsb(0, 1);
    w.lsb(0, 2);
    w.align();
    w.lsb(3, 16);
    w.lsb(0xfffc, 16);
    for b in *b"abc" {
        w.lsb(u32::from(b), 8);
    }
    let mut raw = w.finish();
    let budget = 1024;
    let fit = work_cap(budget) / DYNAMIC_BLOCK_WORK;
    raw.extend(empty_dynamic_blocks(fit * 3));
    let wrapped = zlib_wrap(&raw, b"abc");
    assert_eq!(
        zlib_decompress_partial(&wrapped, budget),
        (b"abc".to_vec(), Err(InflateError::BudgetExceeded))
    );
}

/// Small dynamic blocks that each write 517 bytes (a literal, then two
/// length-258 matches) must decode with `budget` equal to the output.
#[test]
fn productive_dynamic_blocks_stay_under_the_work_cap() {
    let mut lit = vec![0u8; 286];
    for s in [97, 98, 256, 285] {
        lit[s] = 2;
    }
    let blocks = 3000;
    let mut w = BitW::default();
    for i in 0..blocks {
        dynamic_header(&mut w, u32::from(i + 1 == blocks), &lit, &[1]);
        w.code(0, 2); // 'a'
        for _ in 0..2 {
            w.code(3, 2); // length 258
            w.code(0, 1); // distance 1
        }
        w.code(2, 2); // end of block
    }
    let expected = vec![b'a'; blocks * 517];
    assert_eq!(inflate(&w.finish(), expected.len()), Ok(expected));
}

/// Metered work is output plus block charges, and never passes its cap:
/// output is clamped at what the cap leaves after the block charge.
#[test]
fn metered_work_stops_at_its_cap() {
    let body = [b'a'; 100];
    let mut trailer = crc32(&body).to_le_bytes().to_vec();
    trailer.extend_from_slice(&(body.len() as u32).to_le_bytes());
    let gz = gzip_stored_one(&body, &trailer);
    let full = BLOCK_WORK + body.len();
    let paid = Paid {
        work: full,
        output: body.len(),
        capped: false,
        refused: false,
    };
    assert_eq!(
        gzip_decompress_metered(&gz, BIG, full),
        (body.to_vec(), gz.len() - 8, paid, Ok(()))
    );
    for cap in [0, BLOCK_WORK - 1, BLOCK_WORK, full - 1] {
        let (out, _, paid, result) = gzip_decompress_metered(&gz, BIG, cap);
        assert_eq!(result, Err(InflateError::BudgetExceeded), "{cap}");
        assert_eq!(out.len(), cap.saturating_sub(BLOCK_WORK), "{cap}");
        assert!(paid.work <= cap, "{cap}: {paid:?}");
        assert_eq!(paid.output, out.len(), "{cap}");
        assert!(paid.capped, "{cap}");
    }
}

/// `capped` is set only when `max_paid` was the binding limit: a stop at
/// the output budget or on a cut-short stream leaves it clear.
#[test]
fn metered_work_reports_only_a_paid_cap_stop() {
    let body = [b'a'; 100];
    let mut trailer = crc32(&body).to_le_bytes().to_vec();
    trailer.extend_from_slice(&(body.len() as u32).to_le_bytes());
    let gz = gzip_stored_one(&body, &trailer);
    let full = BLOCK_WORK + body.len();
    // The output budget binds: the same as with no paid cap.
    let (_, _, paid, result) = gzip_decompress_metered(&gz, 50, full);
    assert_eq!(result, Err(InflateError::BudgetExceeded));
    assert!(!paid.capped && !paid.refused);
    // Output budget and paid cap tie: the budget alone would stop it.
    let (_, _, paid, _) = gzip_decompress_metered(&gz, 50, BLOCK_WORK + 50);
    assert!(!paid.capped);
    // One byte under the tie: the paid cap binds.
    let (_, _, paid, _) = gzip_decompress_metered(&gz, 50, BLOCK_WORK + 49);
    assert!(paid.capped && paid.refused);
    // A block charge over the paid cap once output has reached the budget:
    // the budget alone stops the next block.
    let two = [
        &gz[..10],
        &[0, 50, 0, !50, 0xff],
        &body[..50],
        &[1, 50, 0, !50, 0xff],
        &body[50..],
        &trailer,
    ]
    .concat();
    let (out, _, paid, result) = gzip_decompress_metered(&two, 50, 2 * BLOCK_WORK + 49);
    assert_eq!((out.len(), result), (50, Err(InflateError::BudgetExceeded)));
    assert!(!paid.capped);
    // ...but the paid cap did refuse the charge.
    assert!(paid.refused);
    let (out, _, paid, _) = gzip_decompress_metered(&two, 51, 2 * BLOCK_WORK + 50);
    assert_eq!(out.len(), 50);
    assert!(paid.capped);
    // A cut-short stream is not a budget stop.
    let (_, _, paid, result) = gzip_decompress_metered(&gz[..gz.len() - 20], BIG, full);
    assert_eq!(result, Err(InflateError::Truncated));
    assert!(!paid.capped && !paid.refused);
    let mut raw = vec![1, 100, 0, !100, 0xff];
    raw.extend_from_slice(&body);
    let zlib = zlib_wrap(&raw, &body);
    let (_, paid, _) = zlib_decompress_metered(&zlib, 50, full - 1);
    assert!(!paid.capped);
    let (_, paid, _) = zlib_decompress_metered(&zlib, BIG, full - 1);
    assert!(paid.capped);
}

/// Output several flushes long, with back-references across each flush,
/// decodes to zlib's output in every wrapper and streams in bounded runs.
#[test]
fn long_output_streams_through_the_window() {
    let plain = include_bytes!("../../../fixtures/formats/inflate/window_long.out");
    assert!(plain.len() > 2 * (WINDOW + FLUSH_CHUNK));
    let raw = include_bytes!("../../../fixtures/formats/inflate/window_long.in");
    let zlib = include_bytes!("../../../fixtures/formats/inflate/zlib_window_long.in");
    let gzip = include_bytes!("../../../fixtures/formats/inflate/gzip_window_long.in");
    type Decode<'a> = Box<dyn Fn(&mut Sink) -> Result<(), InflateError> + 'a>;
    let cases: [(&str, Decode); 3] = [
        ("raw", Box::new(|s: &mut Sink| inflate_to(raw, BIG, s))),
        (
            "zlib",
            Box::new(|s: &mut Sink| zlib_decompress_to(zlib, BIG, s)),
        ),
        (
            "gzip",
            Box::new(|s: &mut Sink| gzip_decompress_to(gzip, BIG, s).1),
        ),
    ];
    for (name, decode) in cases {
        let mut runs: Vec<Vec<u8>> = Vec::new();
        let result = decode(&mut |b: &[u8]| runs.push(b.to_vec()));
        assert_eq!(result, Ok(()), "{name}");
        assert!(runs.iter().all(|r| !r.is_empty()), "{name}: an empty run");
        assert!(runs.len() > 2, "{name}");
        let longest = WINDOW + FLUSH_CHUNK + u16::MAX as usize;
        assert!(runs.iter().all(|r| r.len() <= longest), "{name}");
        assert_eq!(runs.concat(), plain, "{name}");
    }
    assert_eq!(inflate(raw, BIG).as_deref(), Ok(&plain[..]));
    assert_eq!(zlib_decompress(zlib, BIG).as_deref(), Ok(&plain[..]));
    assert_eq!(gzip_decompress(gzip, BIG).as_deref(), Ok(&plain[..]));
}
