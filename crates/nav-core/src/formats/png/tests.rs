use super::*;

/// `rest` behind a valid zlib header.
fn z(rest: &[u8]) -> Vec<u8> {
    [&[0x78, 0x9c], rest].concat()
}

/// Two-byte headers that each break one RFC 1950 rule, plus a short one.
const BAD_ZLIB: [&[u8]; 5] = [
    &[0x78, 0x9d], // FCHECK
    &[0x79, 0x18], // CM 9
    &[0x88, 0x1c], // CINFO 8
    &[0x78, 0xbb], // FDICT
    &[0x78],
];

fn ihdr() -> Vec<u8> {
    chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0])
}

/// Signature, `IHDR`, `middle`, `IEND`.
fn png(middle: &[Vec<u8>]) -> Vec<u8> {
    let mut c = SIGNATURE.to_vec();
    c.extend(ihdr());
    for m in middle {
        c.extend_from_slice(m);
    }
    c.extend(chunk(b"IEND", b""));
    c
}

/// Offset of the body of the `n`th chunk after `IHDR` in [`png`].
fn body_at(middle: &[Vec<u8>], n: usize) -> usize {
    8 + 25 + middle[..n].iter().map(Vec::len).sum::<usize>() + 8
}

#[test]
fn minimal_png_parses() {
    let middle = [chunk(b"IDAT", &z(b"compressed"))];
    let start = body_at(&middle, 0);
    let ranges = compressed_ranges(&png(&middle)).unwrap();
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0], start..start + 12);
    assert_eq!(compressed_ranges(&png(&[])), Some(vec![]));
}

#[test]
fn compressed_payload_offsets() {
    let middle = [
        chunk(b"tEXt", b"Comment\0plain"),
        chunk(b"zTXt", b"Comment\0\0\x78\x9czz"),
        chunk(b"iCCP", b"sRGB\0\0\x78\x9ccc"),
        chunk(b"iTXt", b"XML:com.adobe.xmp\0\0\0en\0\0<x/>"),
        chunk(b"iTXt", b"Title\0\x01\0en\0Titel\0\x78\x9cii"),
        chunk(b"fdAT", b"\0\0\0\x01\x78\x9cff"),
        chunk(b"stEg", b"private"),
    ];
    let c = png(&middle);
    let ranges = compressed_ranges(&c).unwrap();
    let picked: Vec<&[u8]> = ranges.iter().map(|r| &c[r.clone()]).collect();
    assert_eq!(picked, [&z(b"zz")[..], &z(b"cc"), &z(b"ii"), &z(b"ff")]);
    assert_eq!(ranges[0].start, body_at(&middle, 1) + 9);
}

#[test]
fn bad_crc_rejected() {
    let mut c = png(&[chunk(b"IDAT", &z(b"data"))]);
    let crc_at = body_at(&[], 0) + 4;
    c[crc_at] ^= 1;
    assert_eq!(compressed_ranges(&c), None);
}

#[test]
fn trailing_data_rejected() {
    let mut c = png(&[chunk(b"IDAT", &z(b"data"))]);
    c.push(0);
    assert_eq!(compressed_ranges(&c), None);
}

#[test]
fn every_truncation_rejected() {
    let c = png(&[chunk(b"tEXt", b"k\0v"), chunk(b"IDAT", &z(b"data"))]);
    for len in 0..c.len() {
        assert_eq!(compressed_ranges(&c[..len]), None, "len {len}");
    }
}

#[test]
fn missing_iend_rejected() {
    let mut c = SIGNATURE.to_vec();
    c.extend(ihdr());
    c.extend(chunk(b"IDAT", &z(b"data")));
    assert_eq!(compressed_ranges(&c), None);
}

#[test]
fn ihdr_placement_enforced() {
    // duplicate IHDR
    assert_eq!(compressed_ranges(&png(&[ihdr()])), None);
    // IHDR not first
    let mut c = SIGNATURE.to_vec();
    c.extend(chunk(b"tEXt", b"k\0v"));
    c.extend(ihdr());
    c.extend(chunk(b"IEND", b""));
    assert_eq!(compressed_ranges(&c), None);
    // IHDR of the wrong length
    let mut c = SIGNATURE.to_vec();
    c.extend(chunk(b"IHDR", &[0; 12]));
    c.extend(chunk(b"IEND", b""));
    assert_eq!(compressed_ranges(&c), None);
}

#[test]
fn bad_headers_rejected() {
    let mut nonempty_iend = SIGNATURE.to_vec();
    nonempty_iend.extend(ihdr());
    nonempty_iend.extend(chunk(b"IEND", b"x"));
    let mut huge = png(&[]);
    let at = 8 + 25;
    huge[at..at + 4].copy_from_slice(&0x8000_0000u32.to_be_bytes());
    for c in [
        nonempty_iend,
        huge,
        png(&[chunk(b"ID1T", b"data")]),
        png(&[chunk(b"zTXt", b"\0\0\x78\x9c")]),
        png(&[chunk(b"zTXt", &[b'k'; 80])]),
        png(&[chunk(b"zTXt", b"Comment\0")]),
        png(&[chunk(b"iTXt", b"k\0\x02\0en\0t\0x")]),
        png(&[chunk(b"iTXt", b"k\0\x01\0en\0t")]),
        png(&[chunk(b"fdAT", b"\0\0\0")]),
    ] {
        assert_eq!(compressed_ranges(&c), None);
    }
}

#[test]
fn keyword_length_bound() {
    let mut body = vec![b'k'; 79];
    body.extend_from_slice(b"\0\0\x78\x9c");
    let ranges = compressed_ranges(&png(&[chunk(b"zTXt", &body)]));
    assert_eq!(ranges.map(|r| r.len()), Some(1));
}

#[test]
fn wrong_method_rejected() {
    for c in [
        chunk(b"zTXt", b"Comment\0\x01\x78\x9czz"),
        chunk(b"iCCP", b"sRGB\0\x01\x78\x9ccc"),
        chunk(b"iTXt", b"Title\0\x01\x01en\0Titel\0\x78\x9cii"),
        chunk(b"iTXt", b"Title\0\0\x01en\0Titel\0plain"),
    ] {
        assert_eq!(compressed_ranges(&png(&[c])), None);
    }
}

#[test]
fn idat_zlib_checked() {
    for bad in BAD_ZLIB {
        let c = png(&[chunk(b"IDAT", &[bad, b"data"].concat())]);
        assert_eq!(compressed_ranges(&c), None, "{bad:x?}");
    }
    // only a run's first IDAT carries the header
    let run = [chunk(b"IDAT", &z(b"da")), chunk(b"IDAT", b"ta")];
    assert_eq!(compressed_ranges(&png(&run)).map(|r| r.len()), Some(2));
    let split = [run[0].clone(), chunk(b"tEXt", b"k\0v"), run[1].clone()];
    assert_eq!(compressed_ranges(&png(&split)), None);
}

#[test]
fn fdat_zlib_checked() {
    for bad in BAD_ZLIB {
        let c = png(&[chunk(b"fdAT", &[b"\0\0\0\x01", bad, b"ff"].concat())]);
        assert_eq!(compressed_ranges(&c), None, "{bad:x?}");
    }
    // a frame split over two fdATs
    let frame = [
        chunk(b"fdAT", &[&b"\0\0\0\x01"[..], &z(b"ff")].concat()),
        chunk(b"fdAT", b"\0\0\0\x02ff"),
    ];
    assert_eq!(compressed_ranges(&png(&frame)).map(|r| r.len()), Some(2));
}

#[test]
fn ztxt_zlib_checked() {
    for bad in BAD_ZLIB {
        let c = png(&[chunk(b"zTXt", &[b"Comment\0\0", bad, b"zz"].concat())]);
        assert_eq!(compressed_ranges(&c), None, "{bad:x?}");
    }
}

#[test]
fn chunk_count_capped() {
    let filler = chunk(b"tEXt", b"k\0v");
    let at_cap = png(&vec![filler.clone(); MAX_CHUNKS - 2]);
    assert_eq!(compressed_ranges(&at_cap), Some(vec![]));
    let over = png(&vec![filler; MAX_CHUNKS - 1]);
    assert_eq!(compressed_ranges(&over), None);
}

/// Every file in `fixtures/formats/png/` against `expected.txt`, written by the
/// independent Python walker in its `generate.py`.
#[test]
fn differential_corpus() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/formats/png");
    let expected = std::fs::read_to_string(dir.join("expected.txt")).unwrap();
    let mut checked = Vec::new();
    for line in expected.lines() {
        let mut words = line.split(' ');
        let name = words.next().unwrap();
        let want = match words.next() {
            Some("malformed") => None,
            Some("ok") => Some(
                words
                    .map(|w| {
                        let (start, end) = w.split_once("..").unwrap();
                        start.parse().unwrap()..end.parse().unwrap()
                    })
                    .collect::<Vec<_>>(),
            ),
            other => panic!("{name}: bad verdict {other:?}"),
        };
        let data = std::fs::read(dir.join(name)).unwrap();
        assert_eq!(compressed_ranges(&data), want, "{name}");
        checked.push(name.to_owned());
    }
    let mut pngs: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".png"))
        .collect();
    pngs.sort();
    checked.sort();
    assert_eq!(pngs, checked, "rerun generate.py");
}
