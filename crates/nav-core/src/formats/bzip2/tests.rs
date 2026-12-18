use super::*;
use std::time::{Duration, Instant};

/// Generous ceiling for the ordinary vectors; the budget is tested separately.
const BIG: usize = 4 << 20;
/// Low ceiling for the corruption sweeps, which only look for panics.
const FLIP_BUDGET: usize = 4096;

/// Vectors generated from CPython's bz2 (real libbz2). See
/// `fixtures/formats/bzip2/` and its generator.
macro_rules! vec_in {
    ($name:literal) => {
        include_bytes!(concat!("../../../fixtures/formats/bzip2/", $name, ".in")).as_slice()
    };
}
macro_rules! vec_out {
    ($name:literal) => {
        include_bytes!(concat!("../../../fixtures/formats/bzip2/", $name, ".out")).as_slice()
    };
}
macro_rules! pairs {
        ($($name:literal),* $(,)?) => {
            [$(($name, vec_in!($name), vec_out!($name))),*]
        };
    }

fn cases() -> Vec<(&'static str, &'static [u8], &'static [u8])> {
    pairs![
        "empty",
        "one_byte",
        "hello",
        "text",
        "all_bytes",
        "run_4",
        "run_5",
        "run_259",
        "run_260",
        "run_1000",
        "run_4_then_other",
        "run_255_plus_4",
        "zeros_64k",
        "multi_block",
        "run_cross_block",
        "groups_2",
        "groups_6",
    ]
    .to_vec()
}

const HELLO: &[u8] = vec_in!("hello");
const BOMB: &[u8] = vec_in!("bomb");
const FNV_WRAP: u64 = 0xf32c80ae10acbaa7;

#[test]
fn decodes_reference_vectors() {
    for (name, input, expected) in cases() {
        match bzip2_decompress(input, BIG) {
            Ok(got) => assert!(got == expected, "{name}: output mismatch"),
            Err(e) => panic!("{name}: expected success, got {e:?}"),
        }
    }
}

#[test]
fn decodes_every_block_size_level() {
    macro_rules! levels {
            ($($n:literal),*) => { [$(include_bytes!(concat!("../../../fixtures/formats/bzip2/level_", $n, ".in")).as_slice()),*] };
        }
    let expected = vec_out!("text");
    for (i, input) in levels!("1", "2", "3", "4", "5", "6", "7", "8", "9")
        .iter()
        .enumerate()
    {
        let got = bzip2_decompress(input, BIG).unwrap();
        assert!(got == expected, "level {}: output mismatch", i + 1);
    }
}

#[test]
fn magic_helper() {
    assert!(has_bzip2_magic(b"BZh1"));
    assert!(has_bzip2_magic(b"BZh9rest"));
    assert!(!has_bzip2_magic(b"BZh0"));
    assert!(!has_bzip2_magic(b"BZh:"));
    assert!(!has_bzip2_magic(b"BZh"));
    assert!(!has_bzip2_magic(b"bZh1"));
    assert_eq!(block_size(b"BZh1"), Some(100_000));
    assert_eq!(block_size(b"BZh9rest"), Some(900_000));
    assert_eq!(block_size(b"BZh0"), None);
    assert_eq!(block_size(b"BZh"), None);
}

#[test]
fn crc_matches_known_value() {
    // bzip2's CRC of "123456789" (CRC-32/BZIP2 check value).
    assert_eq!(crc32_msb(b"123456789"), 0xFC89_1918);
    assert_eq!(crc32_msb(b""), 0);
}

// ----- budget -----

#[test]
fn budget_exactly_the_output_is_ok_and_one_less_is_not() {
    for (name, input, expected) in cases() {
        let got = bzip2_decompress(input, expected.len())
            .unwrap_or_else(|e| panic!("{name}: exact budget failed: {e:?}"));
        assert!(got == expected, "{name}: output mismatch");
        // The output buffer never grows past the budget.
        assert!(got.capacity() <= expected.len().max(INITIAL_OUTPUT_CAPACITY));
        if !expected.is_empty() {
            assert_eq!(
                bzip2_decompress(input, expected.len() - 1),
                Err(DecodeError::BudgetExceeded),
                "{name}: budget-1"
            );
        }
    }
}

#[test]
fn zero_budget_only_admits_the_empty_stream() {
    assert_eq!(bzip2_decompress(vec_in!("empty"), 0), Ok(Vec::new()));
    assert_eq!(bzip2_decompress(HELLO, 0), Err(DecodeError::BudgetExceeded));
}

#[test]
fn budget_is_enforced_inside_an_rle1_repeat() {
    // 1000 identical bytes are a handful of RLE1 groups; stop mid-group.
    let input = vec_in!("run_1000");
    for budget in [1, 4, 5, 100, 259, 260, 999] {
        assert_eq!(
            bzip2_decompress(input, budget),
            Err(DecodeError::BudgetExceeded),
            "budget {budget}"
        );
    }
}

#[test]
fn bomb_is_refused_without_materializing() {
    // 512 MiB of zeros from a few hundred bytes. Output is only ever
    // grown to `len + n <= budget`, and every write is budget-checked
    // first, so at most 1 MiB is held when the error is returned.
    let t = Instant::now();
    assert_eq!(
        bzip2_decompress(BOMB, 1 << 20),
        Err(DecodeError::BudgetExceeded)
    );
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[test]
fn huge_budget_does_not_preallocate() {
    // `with_capacity(usize::MAX)` would abort; this must just decode.
    assert_eq!(bzip2_decompress(HELLO, usize::MAX), Ok(b"hello".to_vec()));
}

// ----- trailing data -----

#[test]
fn bytes_after_the_stream_are_ignored() {
    let mut junk = HELLO.to_vec();
    junk.extend_from_slice(b"\xde\xad\xbe\xef junk");
    assert_eq!(bzip2_decompress(&junk, BIG), Ok(b"hello".to_vec()));
}

#[test]
fn second_concatenated_stream_is_ignored() {
    let mut two = HELLO.to_vec();
    two.extend_from_slice(vec_in!("one_byte"));
    assert_eq!(bzip2_decompress(&two, BIG), Ok(b"hello".to_vec()));
}

// ----- truncation and corruption sweeps -----

#[test]
fn every_prefix_is_truncated() {
    for end in 0..HELLO.len() {
        assert_eq!(
            bzip2_decompress(&HELLO[..end], BIG),
            Err(DecodeError::Truncated),
            "prefix of {end} bytes"
        );
    }
    let big = vec_in!("groups_6");
    for end in (0..big.len()).step_by(37) {
        assert_eq!(
            bzip2_decompress(&big[..end], BIG),
            Err(DecodeError::Truncated),
            "groups_6 prefix of {end} bytes"
        );
    }
}

#[test]
fn every_single_bit_flip_never_panics_or_lies() {
    for (name, input) in [("hello", HELLO), ("groups_2", vec_in!("groups_2"))] {
        let expected = if name == "hello" {
            b"hello".to_vec()
        } else {
            vec_out!("groups_2").to_vec()
        };
        for byte in 0..input.len() {
            for bit in 0..8 {
                let mut m = input.to_vec();
                m[byte] ^= 1 << bit;
                if let Ok(out) = bzip2_decompress(&m, FLIP_BUDGET) {
                    assert_eq!(out, expected, "{name}: flip {byte}:{bit} gave wrong Ok");
                }
            }
        }
    }
}

#[test]
fn flips_in_a_large_block_never_panic() {
    let input = vec_in!("groups_6");
    for byte in (0..input.len()).step_by(11) {
        let mut m = input.to_vec();
        m[byte] ^= 0x10;
        let _ = bzip2_decompress(&m, FLIP_BUDGET);
    }
}

// ----- header and checksums -----

#[test]
fn bad_header_is_rejected() {
    assert_eq!(bzip2_decompress(b"", BIG), Err(DecodeError::Truncated));
    assert_eq!(bzip2_decompress(b"BZ", BIG), Err(DecodeError::Truncated));
    assert_eq!(bzip2_decompress(b"BZh", BIG), Err(DecodeError::Truncated));
    assert_eq!(bzip2_decompress(b"XZh9", BIG), Err(DecodeError::BadHeader));
    assert_eq!(bzip2_decompress(b"BZx9", BIG), Err(DecodeError::BadHeader));
    let mut zero = HELLO.to_vec();
    zero[3] = b'0';
    assert_eq!(bzip2_decompress(&zero, BIG), Err(DecodeError::BadHeader));
    zero[3] = b':';
    assert_eq!(bzip2_decompress(&zero, BIG), Err(DecodeError::BadHeader));
}

#[test]
fn bad_block_magic_is_malformed() {
    let mut m = HELLO.to_vec();
    m[4] ^= 0x01;
    assert_eq!(bzip2_decompress(&m, BIG), Err(DecodeError::Malformed));
}

#[test]
fn bad_block_crc_and_stream_crc() {
    // hello.in: header(4) magic(6) block_crc(4) ... end magic(6) crc(4)+pad.
    let mut m = HELLO.to_vec();
    m[10] ^= 0x80;
    assert_eq!(
        bzip2_decompress(&m, BIG),
        Err(DecodeError::ChecksumMismatch)
    );

    // The second-to-last byte lies wholly inside the stream CRC.
    let mut m = HELLO.to_vec();
    m[HELLO.len() - 2] ^= 0x01;
    assert_eq!(
        bzip2_decompress(&m, BIG),
        Err(DecodeError::ChecksumMismatch)
    );
}

// ----- hand-built streams -----

/// MSB-first bit writer for building hostile streams.
#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    nbits: usize,
}
impl BitWriter {
    fn put(&mut self, value: u64, n: u32) {
        for i in (0..n).rev() {
            if self.nbits.is_multiple_of(8) {
                self.bytes.push(0);
            }
            let bit = ((value >> i) & 1) as u8;
            let last = self.bytes.len() - 1;
            self.bytes[last] |= bit << (7 - self.nbits % 8);
            self.nbits += 1;
        }
    }
}

/// Everything a block header and body can say, so each field can be
/// broken independently. The default is a valid block decoding to "aaa".
#[derive(Clone)]
struct Spec {
    crc: u32,
    randomised: bool,
    orig_ptr: u32,
    used: Vec<u8>,
    n_groups: u32,
    n_selectors: u32,
    /// Written as raw unary values (not MTF-encoded).
    selectors: Vec<u32>,
    /// Target code length per symbol, per group.
    lens: Vec<Vec<u32>>,
    /// First group's 5-bit start length; defaults to its first target.
    start_len: Option<u32>,
    /// Pre-encoded symbols as (code, bit count).
    body: Vec<(u64, u32)>,
    /// Stop writing once the selectors are out.
    stop_after_selectors: bool,
}

impl Spec {
    fn aaa() -> Spec {
        Spec {
            crc: crc32_msb(b"aaa"),
            randomised: false,
            orig_ptr: 0,
            used: vec![b'a'],
            n_groups: 2,
            n_selectors: 1,
            selectors: vec![0],
            lens: vec![vec![1, 2, 2]; 2],
            start_len: None,
            // RUNA RUNA EOB: run of 1 + 2 = 3.
            body: vec![(0b0, 1), (0b0, 1), (0b11, 2)],
            stop_after_selectors: false,
        }
    }

    /// Two used bytes, uniform 2-bit codes (symbol i has code i).
    fn ab() -> Spec {
        Spec {
            used: vec![b'a', b'b'],
            lens: vec![vec![2, 2, 2, 2]; 2],
            body: vec![(0b11, 2)],
            ..Spec::aaa()
        }
    }

    fn write(&self, w: &mut BitWriter) {
        w.put(BLOCK_MAGIC, 48);
        w.put(u64::from(self.crc), 32);
        w.put(u64::from(self.randomised), 1);
        w.put(u64::from(self.orig_ptr), 24);

        let mut ranges = 0u64;
        for &b in &self.used {
            ranges |= 1 << (15 - b / 16);
        }
        w.put(ranges, 16);
        for r in 0..16u8 {
            if ranges >> (15 - r) & 1 == 1 {
                let mut m = 0u64;
                for &b in self.used.iter().filter(|&&b| b / 16 == r) {
                    m |= 1 << (15 - b % 16);
                }
                w.put(m, 16);
            }
        }

        w.put(u64::from(self.n_groups), 3);
        w.put(u64::from(self.n_selectors), 15);
        for &s in &self.selectors {
            for _ in 0..s {
                w.put(1, 1);
            }
            w.put(0, 1);
        }
        if self.stop_after_selectors {
            return;
        }
        for (g, lens) in self.lens.iter().enumerate() {
            let mut curr = match (g, self.start_len) {
                (0, Some(s)) => s,
                _ => lens[0],
            };
            w.put(u64::from(curr), 5);
            for &target in lens {
                while curr < target {
                    w.put(0b10, 2);
                    curr += 1;
                }
                while curr > target {
                    w.put(0b11, 2);
                    curr -= 1;
                }
                w.put(0, 1);
            }
        }
        for &(code, n) in &self.body {
            w.put(code, n);
        }
    }
}

/// `BZh<level>` + blocks + end-of-stream with the given stream CRC.
fn stream(level: u8, blocks: &[Spec], stream_crc: u32) -> Vec<u8> {
    let mut w = BitWriter::default();
    for b in [b'B', b'Z', b'h', level] {
        w.put(u64::from(b), 8);
    }
    for b in blocks {
        b.write(&mut w);
    }
    w.put(END_MAGIC, 48);
    w.put(u64::from(stream_crc), 32);
    w.bytes
}

fn one(spec: Spec) -> Vec<u8> {
    let crc = spec.crc;
    stream(b'1', &[spec], crc)
}

fn decode(spec: Spec) -> Result<Vec<u8>, DecodeError> {
    bzip2_decompress(&one(spec), BIG)
}

#[test]
fn hand_built_baseline_decodes() {
    assert_eq!(decode(Spec::aaa()), Ok(b"aaa".to_vec()));
}

/// Guards the builder itself: `/usr/bin/bzip2` must accept every valid
/// hand-built baseline and print the same bytes. Skipped only when the
/// tool is absent. The stream goes in on stdin, so nothing touches disk.
#[test]
fn hand_built_streams_are_accepted_by_the_real_tool() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let a = Spec::aaa();
    let two_crc = a.crc.rotate_left(1) ^ a.crc;
    let cases = [
        ("aaa", one(Spec::aaa()), b"aaa".to_vec()),
        (
            "two blocks",
            stream(b'1', &[a.clone(), a.clone()], two_crc),
            b"aaaaaa".to_vec(),
        ),
        ("no blocks", stream(b'9', &[], 0), Vec::new()),
    ];
    for (name, input, expected) in cases {
        let child = Command::new("/usr/bin/bzip2")
            .arg("-dc")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        // Any spawn failure means no usable reference tool here: skip.
        let Ok(mut child) = child else { return };
        let mut stdin = child.stdin.take().expect("piped stdin");
        let writer = std::thread::spawn({
            let input = input.clone();
            move || stdin.write_all(&input)
        });
        let out = child.wait_with_output().expect("bzip2 runs");
        // A write error (EPIPE if bzip2 exited early) shows up in the
        // status and output checks below.
        let _ = writer.join().expect("writer");
        assert!(
            out.status.success(),
            "{name}: bzip2 rejected it: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Ours must agree with the reference on what these decode to.
        let ours = bzip2_decompress(&input, BIG).expect("our decode");
        assert_eq!(out.stdout, ours, "{name}: differs from bzip2");
        if !expected.is_empty() {
            assert_eq!(ours, expected, "{name}");
        }
    }
}

#[test]
fn randomised_blocks_decode_as_libbz2_does() {
    for (name, input, expected) in pairs!["randomised_small", "randomised_3k", "randomised_runs"] {
        assert!(
            bzip2_decompress(input, BIG).unwrap() == expected,
            "{name}: output mismatch"
        );
    }
}

/// 600 000 bytes, wraps the 512-entry schedule twice. The block CRC is
/// verified by the decoder; the FNV-1a hash was computed from Python's
/// `bz2` output (SHA-256 f1327e51...70e2 matched the reference).
#[test]
fn randomised_block_wrapping_the_schedule_decodes() {
    let out = bzip2_decompress(vec_in!("randomised_wrap"), BIG).unwrap();
    assert_eq!(out.len(), 600_000);
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in &out {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    assert_eq!(h, FNV_WRAP);
}

#[test]
fn randomisation_table_is_transcribed_correctly() {
    assert_eq!(RNUMS.len(), 512);
    assert_eq!((RNUMS[0], RNUMS[1], RNUMS[4]), (619, 720, 931));
    assert_eq!(RNUMS[511], 638);
    assert_eq!(RNUMS[509..].to_vec(), vec![364, 936, 638]);
    assert_eq!(RNUMS.iter().map(|&v| u32::from(v)).sum::<u32>(), 278_212);
}

#[test]
fn orig_ptr_at_or_past_the_block_length_is_malformed() {
    for p in [3, 4, 0x00FF_FFFF] {
        let s = Spec {
            orig_ptr: p,
            ..Spec::aaa()
        };
        assert_eq!(decode(s), Err(DecodeError::Malformed), "origPtr {p}");
    }
}

#[test]
fn empty_block_is_malformed() {
    // EOB straight away: nblock == 0, which libbz2 rejects too.
    let s = Spec {
        body: vec![(0b11, 2)],
        ..Spec::aaa()
    };
    assert_eq!(decode(s), Err(DecodeError::Malformed));
}

#[test]
fn group_count_out_of_range_is_malformed() {
    for g in [0, 1, 7] {
        let s = Spec {
            n_groups: g,
            ..Spec::aaa()
        };
        assert_eq!(decode(s), Err(DecodeError::Malformed), "nGroups {g}");
    }
}

#[test]
fn zero_selectors_is_malformed() {
    let s = Spec {
        n_selectors: 0,
        selectors: vec![],
        ..Spec::aaa()
    };
    assert_eq!(decode(s), Err(DecodeError::Malformed));
}

#[test]
fn selector_value_at_or_past_group_count_is_malformed() {
    let s = Spec {
        selectors: vec![2],
        ..Spec::aaa()
    };
    assert_eq!(decode(s), Err(DecodeError::Malformed));
}

#[test]
fn selectors_beyond_the_maximum_are_read_and_discarded() {
    let s = Spec {
        n_selectors: 18_010,
        selectors: vec![0; 18_010],
        ..Spec::aaa()
    };
    assert_eq!(decode(s), Ok(b"aaa".to_vec()));
}

#[test]
fn selector_bits_missing_from_the_input_are_truncated() {
    let s = Spec {
        n_selectors: 32_767,
        selectors: vec![0; 10],
        stop_after_selectors: true,
        n_groups: 6,
        ..Spec::aaa()
    };
    // `stream` appends the end-of-stream magic and CRC; those bits are
    // read as more selectors, but 32 767 can never be satisfied. The CRC
    // is zero so it holds no run of ones long enough to fail first.
    assert_eq!(
        bzip2_decompress(&stream(b'1', &[s], 0), BIG),
        Err(DecodeError::Truncated)
    );
}

#[test]
fn running_out_of_selectors_is_malformed() {
    // 51 symbols but one selector covers only 50.
    let mut body = vec![(0b10, 2); 51];
    body.push((0b11, 2));
    let s = Spec { body, ..Spec::ab() };
    assert_eq!(decode(s), Err(DecodeError::Malformed));
}

#[test]
fn code_length_driven_out_of_range_is_malformed() {
    // To 0 (start at 1, step down) and to 21 (start at 20, step up).
    let to_zero = Spec {
        lens: vec![vec![1, 0, 2], vec![1, 2, 2]],
        ..Spec::aaa()
    };
    assert_eq!(decode(to_zero), Err(DecodeError::Malformed));
    let to_21 = Spec {
        lens: vec![vec![20, 21, 2], vec![1, 2, 2]],
        ..Spec::aaa()
    };
    assert_eq!(decode(to_21), Err(DecodeError::Malformed));
    let start_zero = Spec {
        start_len: Some(0),
        ..Spec::aaa()
    };
    assert_eq!(decode(start_zero), Err(DecodeError::Malformed));
    let start_21 = Spec {
        start_len: Some(21),
        ..Spec::aaa()
    };
    assert_eq!(decode(start_21), Err(DecodeError::Malformed));
}

#[test]
fn incomplete_table_is_accepted_but_an_undecodable_code_is_malformed() {
    // Lengths 2,2,2 leave code 11 unassigned. As libbz2 does, accept the
    // table; only decoding the unassigned code fails.
    let ok = Spec {
        lens: vec![vec![2, 2, 2]; 2],
        body: vec![(0b00, 2), (0b00, 2), (0b10, 2)],
        ..Spec::aaa()
    };
    assert_eq!(decode(ok), Ok(b"aaa".to_vec()));

    let mut body = vec![(0b00, 2), (0b11, 2)];
    body.extend(std::iter::repeat_n((1, 1), 40));
    let bad = Spec {
        lens: vec![vec![2, 2, 2]; 2],
        body,
        ..Spec::aaa()
    };
    assert_eq!(decode(bad), Err(DecodeError::Malformed));
}

#[test]
fn oversubscribed_table_is_accepted_but_never_misdecodes() {
    // Lengths 1,1,2 are over-subscribed; libbz2 accepts them and the
    // third symbol is simply unreachable. Here that means EOB cannot be
    // coded, so the trailing end-of-stream bits are read as run symbols
    // until the run overflows the block.
    let s = Spec {
        lens: vec![vec![1, 1, 2]; 2],
        body: vec![(0b0, 1), (0b0, 1)],
        ..Spec::aaa()
    };
    assert_eq!(decode(s), Err(DecodeError::Malformed));
}

#[test]
fn run_longer_than_the_block_is_malformed() {
    // Only RUNB: the run doubles each symbol. 31 and 63 symbols would be
    // runs near 2^31 and 2^63; the decoder must refuse as soon as the
    // run passes the block size, long before any allocation.
    for n in [20usize, 31, 63, 200] {
        let s = Spec {
            lens: vec![vec![1, 2, 2]; 2],
            body: vec![(0b10, 2); n],
            ..Spec::aaa()
        };
        assert_eq!(decode(s), Err(DecodeError::Malformed), "{n} RUNBs");
    }
}

#[test]
fn more_symbols_than_the_block_size_is_malformed() {
    // Level 1: 100 000 bytes per block. 100 001 MTF symbols overflow it.
    let n = 100_001usize;
    let selectors = n.div_ceil(50) + 1;
    let mut body = vec![(0b10, 2); n];
    body.push((0b11, 2));
    let s = Spec {
        n_selectors: selectors as u32,
        selectors: vec![0; selectors],
        body,
        ..Spec::ab()
    };
    assert_eq!(decode(s), Err(DecodeError::Malformed));
}

#[test]
fn exactly_the_block_size_is_not_an_overflow() {
    // 100 000 symbols fit a level-1 block; only the CRC is wrong here.
    let n = 100_000usize;
    let selectors = n.div_ceil(50) + 1;
    let mut body = vec![(0b10, 2); n];
    body.push((0b11, 2));
    let s = Spec {
        n_selectors: selectors as u32,
        selectors: vec![0; selectors],
        body,
        ..Spec::ab()
    };
    assert_eq!(decode(s), Err(DecodeError::ChecksumMismatch));
}

#[test]
fn symbol_map_with_no_used_bytes_is_malformed() {
    let s = Spec {
        used: vec![],
        ..Spec::aaa()
    };
    assert_eq!(decode(s), Err(DecodeError::Malformed));
}

#[test]
fn block_ending_between_four_equal_bytes_and_their_count_is_malformed() {
    // Run of 4 'a' with no count byte.
    let s = Spec {
        crc: crc32_msb(b"aaaa"),
        // RUNB RUNA... = 2 + 2 = 4 ('a' x4)
        body: vec![(0b10, 2), (0b0, 1), (0b11, 2)],
        ..Spec::aaa()
    };
    assert_eq!(decode(s), Err(DecodeError::Malformed));
}

#[test]
fn block_and_stream_crc_checks_are_independent() {
    let spec = Spec::aaa();
    assert_eq!(
        bzip2_decompress(
            &stream(b'1', std::slice::from_ref(&spec), spec.crc ^ 1),
            BIG
        ),
        Err(DecodeError::ChecksumMismatch)
    );
    let bad_block = Spec {
        crc: spec.crc ^ 1,
        ..spec.clone()
    };
    assert_eq!(
        bzip2_decompress(
            &stream(b'1', std::slice::from_ref(&bad_block), bad_block.crc),
            BIG
        ),
        Err(DecodeError::ChecksumMismatch)
    );
}

#[test]
fn multiple_hand_built_blocks_combine_their_crcs() {
    let a = Spec::aaa();
    let combined = a.crc.rotate_left(1) ^ a.crc;
    assert_eq!(
        bzip2_decompress(&stream(b'1', &[a.clone(), a.clone()], combined), BIG),
        Ok(b"aaaaaa".to_vec())
    );
    assert_eq!(
        bzip2_decompress(&stream(b'1', &[a.clone(), a.clone()], a.crc), BIG),
        Err(DecodeError::ChecksumMismatch)
    );
}

#[test]
fn stream_with_no_blocks_is_empty() {
    assert_eq!(bzip2_decompress(&stream(b'9', &[], 0), BIG), Ok(Vec::new()));
    assert_eq!(
        bzip2_decompress(&stream(b'9', &[], 1), BIG),
        Err(DecodeError::ChecksumMismatch)
    );
}

// ----- partial decode -----

/// Bit offsets at which the 48-bit `magic` occurs.
fn find_magic(data: &[u8], magic: u64) -> Vec<usize> {
    let mut found = Vec::new();
    let mut window = 0u64;
    for bit in 0..data.len() * 8 {
        window =
            ((window << 1) | u64::from((data[bit / 8] >> (7 - bit % 8)) & 1)) & 0xFFFF_FFFF_FFFF;
        if bit >= 47 && window == magic {
            found.push(bit - 47);
        }
    }
    found
}

#[test]
fn partial_decode_keeps_everything_written_before_the_failure() {
    let input = vec_in!("multi_block");
    let expected = vec_out!("multi_block");
    let starts = find_magic(input, BLOCK_MAGIC);
    assert_eq!(starts.len(), 3, "three blocks");

    // Intact: everything, Ok.
    let (all, r) = bzip2_decompress_partial(input, BIG);
    assert_eq!(r, Ok(()));
    assert!(all == expected);

    // Trailer cut: all blocks, Truncated.
    let cut = cut_trailer(input);
    let (got, r) = bzip2_decompress_partial(cut, BIG);
    assert_eq!(r, Err(DecodeError::Truncated));
    assert!(got == expected);
    assert_eq!(bzip2_decompress(cut, BIG), Err(DecodeError::Truncated));

    // Cut inside a block's bitstream: it never reaches the output stage,
    // so only the verified blocks before it are returned.
    let (b1, r) = bzip2_decompress_partial(&input[..starts[1] / 8 + 100], BIG);
    assert_eq!(r, Err(DecodeError::Truncated));
    assert!(!b1.is_empty() && b1.len() < 100_000);
    assert!(b1[..] == expected[..b1.len()]);
    let (b12, r) = bzip2_decompress_partial(&input[..starts[2] / 8 + 100], BIG);
    assert_eq!(r, Err(DecodeError::Truncated));
    assert!(b12.len() > b1.len() && b12[..] == expected[..b12.len()]);
    assert_eq!(
        bzip2_decompress(&input[..starts[1] / 8 + 100], BIG),
        Err(DecodeError::Truncated)
    );

    // Bad CRC in block 2 (first bit of its stored CRC): the whole of
    // block 2 is returned, unverified.
    let mut bad = input.to_vec();
    let crc_bit = starts[1] + 48;
    bad[crc_bit / 8] ^= 0x80 >> (crc_bit % 8);
    let (got, r) = bzip2_decompress_partial(&bad, BIG);
    assert_eq!(r, Err(DecodeError::ChecksumMismatch));
    assert!(got == b12);
    assert_eq!(
        bzip2_decompress(&bad, BIG),
        Err(DecodeError::ChecksumMismatch)
    );

    // Budget hit inside block 2: exactly `budget` bytes.
    let budget = b1.len() + 10;
    let (got, r) = bzip2_decompress_partial(input, budget);
    assert_eq!(r, Err(DecodeError::BudgetExceeded));
    assert_eq!(got.len(), budget);
    assert!(got[..] == expected[..budget]);
    assert_eq!(
        bzip2_decompress(input, budget),
        Err(DecodeError::BudgetExceeded)
    );
}

/// A block whose CRC is wrong and whose trailer is missing: libxar never
/// reaches the CRC check, so the block's bytes are the evidence.
#[test]
fn partial_decode_returns_a_block_with_a_wrong_crc() {
    let full = vec_in!("distribution_dropper");
    let mut bad = cut_trailer(full).to_vec();
    bad[10] ^= 0x01;
    let (got, r) = bzip2_decompress_partial(&bad, BIG);
    assert_eq!(r, Err(DecodeError::ChecksumMismatch));
    assert!(got == vec_out!("distribution_dropper"));
    assert_eq!(
        bzip2_decompress(&bad, BIG),
        Err(DecodeError::ChecksumMismatch)
    );
}

/// A tiny stream that exceeds the budget inside its only block: the
/// in-budget prefix (which holds the dropper) is returned.
#[test]
fn partial_decode_returns_the_in_budget_prefix_of_a_big_block() {
    let input = vec_in!("distribution_big");
    let budget = 4 << 20;
    let (got, r) = bzip2_decompress_partial(input, budget);
    assert_eq!(r, Err(DecodeError::BudgetExceeded));
    assert_eq!(got.len(), budget);
    assert!(got.starts_with(vec_out!("distribution_dropper")));
    assert!(got.capacity() <= budget);
    assert_eq!(
        bzip2_decompress(input, budget),
        Err(DecodeError::BudgetExceeded)
    );
}

/// Valid CRCs, no trailer: every decoded byte comes back, junk tail included.
#[test]
fn partial_decode_returns_a_trailerless_stream_whole() {
    let full = vec_in!("distribution_junk_tail");
    let (got, r) = bzip2_decompress_partial(cut_trailer(full), BIG);
    assert_eq!(r, Err(DecodeError::Truncated));
    assert!(got == vec_out!("distribution_junk_tail"));
}

#[test]
fn partial_decode_of_a_bad_header_is_empty() {
    let (got, r) = bzip2_decompress_partial(b"XZh9 rest", BIG);
    assert!(got.is_empty());
    assert_eq!(r, Err(DecodeError::BadHeader));
}
