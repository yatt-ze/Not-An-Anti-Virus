//! Differential oracle: whatever `/usr/bin/xar` extracts from a crafted
//! archive must be an entry our reader resolves to the same bytes (§6.2,
//! §11.1). Skipped where `/usr/bin/xar` is missing. Extract-only, into a
//! temp dir; nothing in an archive is ever run.

use super::*;
use std::process::{Command, Stdio};

const XAR: &str = "/usr/bin/xar";

/// Two marker payloads, 24 bytes each, at fixed heap offsets (the sha1 of
/// the compressed TOC sits at 0..20).
const GOOD: &[u8; 24] = b"GOOD-marker-payload-....";
const EVIL: &[u8; 24] = b"EVIL-marker-payload-....";
const GOFF: usize = 20;
const EOFF: usize = GOFF + 24;

/// In-test SHA-1: nav-core has no sha1 dependency.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&(data.len() as u64 * 8).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, c) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            (e, d, c, b, a) = (d, c, b.rotate_left(30), a, t);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (o, x) in out.chunks_mut(4).zip(h) {
        o.copy_from_slice(&x.to_be_bytes());
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `<data>` trailer (everything after offset/length) for the blob `b`.
fn data_tail(b: &[u8]) -> String {
    let s = hex(&sha1(b));
    format!(
        "<size>{}</size><encoding style=\"application/octet-stream\"/>\
         <archived-checksum style=\"sha1\">{s}</archived-checksum>\
         <extracted-checksum style=\"sha1\">{s}</extracted-checksum>",
        b.len()
    )
}

/// Expands a case template: `@P@` prolog, `@CK@` TOC checksum, `@SC@` the
/// head of a `Scripts` file, `@G@`/`@E@` a full GOOD/EVIL `<data>`,
/// `@GX@`/`@EX@` just its trailer, `@HI@` the raw byte 0xE9.
fn expand(template: &str) -> Vec<u8> {
    let full = |off: usize, tail: String| {
        format!("<data><offset>{off}</offset><length>24</length>{tail}</data>")
    };
    let s = template
        .replace("@P@", "<?xml version=\"1.0\"?>")
        .replace(
            "@CK@",
            "<checksum style=\"sha1\"><offset>0</offset><size>20</size></checksum>",
        )
        .replace(
            "@SC@",
            "<file id=\"1\"><name>Scripts</name><type>file</type>",
        )
        .replace("@G@", &full(GOFF, data_tail(GOOD)))
        .replace("@E@", &full(EOFF, data_tail(EVIL)))
        .replace("@GX@", &data_tail(GOOD))
        .replace("@EX@", &data_tail(EVIL));
    // `@U7[..]U7@` shifts every `<` inside to UTF-7 after expansion.
    let mut shifted = String::new();
    let mut rest = s.as_str();
    while let Some((head, tail)) = rest.split_once("@U7[") {
        let (inner, after) = tail.split_once("]U7@").expect("unclosed @U7[");
        shifted.push_str(head);
        shifted.push_str(&inner.replace('<', "+ADw-"));
        rest = after;
    }
    shifted.push_str(rest);
    let s = shifted;
    let mut out = Vec::new();
    for (i, part) in s.split("@HI@").enumerate() {
        if i > 0 {
            out.push(0xE9);
        }
        out.extend_from_slice(part.as_bytes());
    }
    out
}

fn utf16le(s: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    out.extend(s.encode_utf16().flat_map(|u| u.to_le_bytes()));
    out
}

/// A sha1-checksummed xar: zlib TOC, then the heap (TOC checksum, GOOD, EVIL).
fn build_xar(toc: &[u8]) -> Vec<u8> {
    let z = stored_zlib(toc);
    let mut v = xar_from_zlib_toc(&z, toc.len() as u64);
    v.extend_from_slice(&sha1(&z));
    v.extend_from_slice(GOOD);
    v.extend_from_slice(EVIL);
    v
}

/// One oracle case: `gap` marks a known divergence (note says what).
struct Case {
    name: &'static str,
    toc: Vec<u8>,
    gap: Option<&'static str>,
}

fn case(name: &'static str, template: &str) -> Case {
    Case {
        name,
        toc: expand(template),
        gap: None,
    }
}

/// The 2026-11-30 xar audit evasions plus the #367 parser-differential cases.
fn cases() -> Vec<Case> {
    let d = "@P@<xar><toc>@CK@";
    let tail = "</toc></xar>";
    let scripts = |body: &str| format!("{d}@SC@{body}</file>{tail}");
    let decoy = "<xar><toc><file id=\"9\"><name>Scripts</name>@E@</file></toc></xar>";
    let mut v = vec![
        case("base", &scripts("@G@")),
        // Comment openers that are not comments.
        case(
            "comment gt",
            &format!("{d}<!--><file id=\"9\"><name>Decoy</name>@E@</file>--><file id=\"1\"><name>Real</name>@G@</file>{tail}"),
        ),
        case(
            "comment dash gt",
            &format!("{d}<!---><file id=\"9\"><name>Decoy</name>@E@</file>--><file id=\"1\"><name>Real</name>@G@</file>{tail}"),
        ),
        case(
            "comment data decoy",
            &scripts("@E@<!--><data><offset>20</offset><length>24</length></data>-->"),
        ),
        // DOCTYPE literals and internal subsets.
        case(
            "doctype system literal",
            &format!("@P@<!DOCTYPE xar SYSTEM 'x>{decoy}<!--'><xar><toc>@CK@@SC@@G@</file>{tail}<!--x-->"),
        ),
        case(
            "doctype system dquote",
            &format!("@P@<!DOCTYPE xar SYSTEM \"x><xar><toc><file><name>Scripts</name></file></toc></xar><!--\"><xar><toc>@CK@@SC@@G@</file>{tail}<!--x-->"),
        ),
        case(
            "doctype entity decoy",
            &format!("@P@<!DOCTYPE xar [<!ENTITY e 'x>{decoy}<!--'>]><xar><toc>@CK@@SC@@G@</file>{tail}<!--x-->"),
        ),
        case(
            "dtd comment decoy",
            &format!("@P@<!DOCTYPE xar [<!-- x>{decoy}<!- -->]><xar><toc>@CK@@SC@@G@</file>{tail}"),
        ),
        case(
            "dtd entity hide",
            &format!("@P@<!DOCTYPE xar [<!ENTITY e 'x><!--'>]><xar><toc>@CK@@SC@@G@</file>{tail}<!--x-->"),
        ),
        case(
            "dtd entity name",
            "@P@<!DOCTYPE xar [<!ENTITY s \"Scripts\">]><xar><toc>@CK@<file id=\"1\"><name>&s;</name>@G@</file></toc></xar>",
        ),
        case(
            "dtd entity name prefix",
            "@P@<!DOCTYPE xar [<!ENTITY q \"zz\">]><xar><toc>@CK@<file id=\"1\"><name>&q;Scripts</name>@G@</file></toc></xar>",
        ),
        case(
            "dtd entity name suffix",
            "@P@<!DOCTYPE xar [<!ENTITY q \"zz\">]><xar><toc>@CK@<file id=\"1\"><name>Scripts&q;</name>@G@</file></toc></xar>",
        ),
        case(
            "dtd entity file",
            "@P@<!DOCTYPE xar [<!ENTITY f \"<file id='1'><name>Scripts</name>@G@</file>\">]><xar><toc>@CK@&f;</toc></xar>",
        ),
        case(
            "dtd entity enctype",
            "@P@<!DOCTYPE xar [<!ENTITY b \"base64\">]><xar><toc>@CK@<file id=\"1\"><name enctype=\"&b;\">U2NyaXB0cw==</name>@G@</file></toc></xar>",
        ),
        case(
            "dtd default enctype",
            "@P@<!DOCTYPE xar [<!ATTLIST name enctype CDATA \"base64\">]><xar><toc>@CK@<file id=\"1\"><name>U2NyaXB0cw==</name>@G@</file></toc></xar>",
        ),
        case(
            "dtd fixed enctype",
            "@P@<!DOCTYPE xar [<!ATTLIST name enctype CDATA #FIXED \"base64\">]><xar><toc>@CK@<file id=\"1\"><name>U2NyaXB0cw==</name>@G@</file></toc></xar>",
        ),
        case(
            "dtd fixed xmlns",
            "@P@<!DOCTYPE xar [<!ATTLIST toc xmlns:p CDATA #FIXED \"urn:x\">]><xar><toc>@CK@<p:file id=\"1\"><p:name>Scripts</p:name><p:type>file</p:type><p:data><p:offset>20</p:offset><p:length>24</p:length>@GX@</p:data></p:file></toc></xar>",
        ),
        case(
            "undeclared prefix",
            "@P@<xar><toc>@CK@<p:file id=\"1\"><p:name>Scripts</p:name><p:type>file</p:type><p:data><p:offset>20</p:offset><p:length>24</p:length>@GX@</p:data></p:file></toc></xar>",
        ),
        case(
            "xmlns entity",
            "@P@<xar><toc>@CK@<p:z xmlns:p='&#117;'><p:file id=\"1\"><p:name>Scripts</p:name><p:type>file</p:type><p:data><p:offset>20</p:offset><p:length>24</p:length>@GX@</p:data></p:file></p:z></toc></xar>",
        ),
        // `encoding=` declarations.
        case(
            "encoding latin1",
            &format!("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><xar><toc>@CK@@SC@@G@</file>{tail}"),
        ),
        case(
            "encoding utf7 plain",
            &format!("<?xml version=\"1.0\" encoding=\"UTF-7\"?><xar><toc>@CK@@SC@@E@</file>{tail}"),
        ),
        case(
            "encoding utf7 shifted",
            &format!(
                "<?xml version=\"1.0\" encoding=\"UTF-7\"?>{}",
                "@U7[<xar><toc>@CK@@SC@@G@</file></toc></xar>]U7@"
            ),
        ),
        case(
            "encoding utf7 decoy",
            &format!(
                "<?xml version=\"1.0\" encoding=\"UTF-7\"?>+ADwAIQAtAC0-{decoy}+AC0ALQA+-{}",
                "@U7[<xar><toc>@CK@@SC@@G@</file></toc></xar>]U7@"
            ),
        ),
        // #367: encoding versus actual bytes, mismatches, stray PIs.
        case(
            "ascii high byte",
            &format!("<?xml version=\"1.0\" encoding=\"US-ASCII\"?><xar><toc>@CK@<file id=\"2\"><name>c@HI@</name>@E@</file>@SC@@G@</file>{tail}"),
        ),
        case(
            "utf8 high byte",
            &format!("{d}<file id=\"2\"><name>c@HI@</name>@E@</file>@SC@@G@</file>{tail}"),
        ),
        case(
            "mismatched end tag",
            &format!("{d}@SC@@G@</file><file id=\"2\"><name>B</name></x></file>{tail}"),
        ),
        case(
            "mismatched end first",
            &format!("{d}<file id=\"2\"><name>B</name></x></file>@SC@@G@</file>{tail}"),
        ),
        case(
            "xml pi mid toc",
            &format!("{d}<?xml version=\"1.0\" encoding=\"UTF-7\"?>@SC@@G@</file>{tail}"),
        ),
        case(
            "xml pi before data",
            &scripts("<?xml version=\"1.0\"?>@G@"),
        ),
        case(
            "xml pi after decoy",
            &format!("{d}@SC@@E@</file><?xml version=\"1.0\"?><file id=\"2\"><name>Scripts</name>@G@</file>{tail}"),
        ),
        // Repeated and odd `enctype` attributes.
        case(
            "enctype repeated",
            &format!("{d}<file id=\"1\"><name enctype=\"x\" enctype=\"base64\">U2NyaXB0cw==</name>@G@</file>{tail}"),
        ),
        case(
            "enctype prefixed first",
            &format!("{d}<file id=\"1\" xmlns:p=\"urn:p\"><name p:enctype=\"x\" enctype=\"base64\">U2NyaXB0cw==</name>@G@</file>{tail}"),
        ),
        case(
            "enctype prefixed second",
            &format!("{d}<file id=\"1\" xmlns:p=\"urn:p\"><name enctype=\"x\" p:enctype=\"base64\">U2NyaXB0cw==</name>@G@</file>{tail}"),
        ),
        case(
            "enctype base64 first",
            &format!("{d}<file id=\"1\" xmlns:p=\"urn:p\"><name enctype=\"base64\" p:enctype=\"x\">U2NyaXB0cw==</name>@G@</file>{tail}"),
        ),
        case(
            "enctype undeclared prefix",
            &format!("{d}<file id=\"1\"><name x:enctype=\"base64\">U2NyaXB0cw==</name>@G@</file>{tail}"),
        ),
        case(
            "enctype xmlns decl",
            &format!("{d}<file id=\"1\"><name xmlns:enctype=\"base64\">U2NyaXB0cw==</name>@G@</file>{tail}"),
        ),
        case(
            "enctype charref",
            &format!("{d}<file id=\"1\"><name enctype=\"base&#54;4\">U2NyaXB0cw==</name>@G@</file>{tail}"),
        ),
        case(
            "enctype upper case",
            &format!("{d}<file id=\"1\"><name enctype=\"Base64\">U2NyaXB0cw==</name>@G@</file>{tail}"),
        ),
        // Char refs in numeric fields.
        case(
            "offset charref",
            &format!("{d}@SC@<data><offset>2&#48;</offset><length>24</length>@GX@</data></file>{tail}"),
        ),
        case(
            "offset charref evil",
            &format!("{d}@SC@<data><offset>4&#52;</offset><length>24</length>@EX@</data></file>{tail}"),
        ),
        case(
            "length charref",
            &format!("{d}@SC@<data><offset>20</offset><length>2&#52;</length>@GX@</data></file>{tail}"),
        ),
        case(
            "size charref",
            &format!("{d}@SC@<data><offset>20</offset><length>24</length><size>2&#52;</size></data></file>{tail}"),
        ),
        case(
            "offset ws charref",
            &format!("{d}@SC@<data><offset>&#32;20</offset><length>24</length>@GX@</data></file>{tail}"),
        ),
        case(
            "name charref",
            &format!("{d}<file id=\"1\"><name>Scr&#105;pts</name>@G@</file>{tail}"),
        ),
        // Repeated and nested `<data>`.
        case("two data", &scripts("@E@@G@")),
        case("two data rev", &scripts("@G@@E@")),
        case(
            "two data no offset",
            &scripts("@E@<data><length>24</length></data>"),
        ),
        case("data bare then real", &scripts("<data></data>@G@")),
        case("data real then bare", &scripts("@G@<data></data>")),
        case("data real then empty", &scripts("@G@<data/>")),
        case(
            "data in data",
            &scripts("<data><offset>44</offset><data><offset>20</offset><length>24</length>@GX@</data><length>24</length>@EX@</data>"),
        ),
        case(
            "data under foo",
            &scripts("@E@<foo><data><offset>20</offset><length>24</length>@GX@</data></foo>"),
        ),
        case("dup scripts", &format!("{d}@SC@@G@</file>@SC@@E@</file>{tail}")),
        // `<file>` outside the first `<toc>`.
        case(
            "file after toc",
            "@P@<xar><toc>@CK@</toc>@SC@@G@</file></xar>",
        ),
        case(
            "file before toc",
            "@P@<xar>@SC@@E@</file><toc>@CK@@SC@@G@</file></toc></xar>",
        ),
        case(
            "file in signature",
            &format!("{d}<signature style=\"RSA\">@SC@@E@</file></signature>@SC@@G@</file>{tail}"),
        ),
        case(
            "file in foo after toc",
            "@P@<xar><toc>@CK@@SC@@G@</file></toc><foo>@SC@@E@</file></foo></xar>",
        ),
        case(
            "second toc",
            &format!("{d}@SC@@G@</file></toc><toc>@SC@@E@</file>{tail}"),
        ),
        case(
            "toc under foo",
            "@P@<xar><foo><toc>@CK@@SC@@G@</file></toc></foo></xar>",
        ),
        case(
            "xar nested",
            "@P@<r><xar><toc>@CK@@SC@@G@</file></toc></xar></r>",
        ),
        case(
            "file in x-meta",
            &format!("{d}<x-meta>@SC@@E@</file></x-meta>@SC@@G@</file>{tail}"),
        ),
        case(
            "selfclosing file",
            &format!("{d}<file id=\"5\"/>@SC@@G@</file>{tail}"),
        ),
        case(
            "decoy dist",
            &format!("{d}<foo><file><name>Distribution</name>@E@</file></foo><file><name>Distribution</name>@G@</file>{tail}"),
        ),
        case(
            "slash name",
            &format!("{d}<file id=\"1\"><name>comp.pkg/Scripts</name>@G@</file>{tail}"),
        ),
        // Hardlinks: data may sit on the link or its original.
        case(
            "hardlink nodata",
            &format!("{d}<file id=\"5\"><name>x</name><type link=\"original\">hardlink</type>@G@</file><file id=\"6\"><name>Scripts</name><type link=\"5\">hardlink</type></file>{tail}"),
        ),
        case(
            "hardlink own data",
            &format!("{d}<file id=\"5\"><name>x</name><type link=\"original\">hardlink</type>@E@</file><file id=\"6\"><name>Scripts</name><type link=\"5\">hardlink</type>@G@</file>{tail}"),
        ),
    ];
    let mut u16c = case("encoding utf16", &scripts("@G@"));
    let decl = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>";
    u16c.toc = utf16le(&String::from_utf8(u16c.toc).expect("ascii").replacen(
        "<?xml version=\"1.0\"?>",
        decl,
        1,
    ));
    v.push(u16c);
    v
}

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

/// Files `xar -xf` writes from `xar`, or `None` where the tool is missing.
/// Exit status is ignored: what it wrote is what counts.
fn extract(xar: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    if !std::path::Path::new(XAR).exists() {
        eprintln!("skipped: {XAR} unavailable");
        return None;
    }
    let file = crate::test_support::write_temp_file("xar-oracle", xar);
    let out = file.with_extension("out");
    std::fs::create_dir_all(&out).unwrap();
    let ran = Command::new(XAR)
        .arg("-xf")
        .arg(&file)
        .arg("-C")
        .arg(&out)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let files = ran.is_ok().then(|| files_under(&out));
    if files.is_none() {
        eprintln!("skipped: {XAR} unavailable");
    }
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir_all(&out);
    files
}

/// Every file `/usr/bin/xar` extracts from a crafted archive is an entry our
/// reader resolves to the same bytes, unless the parse halted, or we report
/// the entry at that same path unreadable (a gap on that very entry).
#[test]
fn xar_extracts_are_resolved() {
    let limits = XarLimits::default();
    let (mut ran, mut base_ok, mut gaps) = (0, false, Vec::new());
    for c in cases() {
        let xar = build_xar(&c.toc);
        let Some(files) = extract(&xar) else {
            return;
        };
        ran += 1;
        let archive = parse(&xar, &limits).expect("xar magic");
        let reads: Vec<_> = archive
            .files
            .iter()
            .map(|f| read_entry(&xar, &archive, f, &limits))
            .collect();
        let ours: Vec<Vec<u8>> = reads.iter().filter_map(|r| r.clone().ok()).collect();
        let halted = !archive.is_complete();
        let tag = |b: &[u8]| match b {
            _ if b == GOOD => "GOOD",
            _ if b == EVIL => "EVIL",
            _ => "other",
        };
        let theirs: Vec<(&str, &str)> = files.iter().map(|(p, b)| (p.as_str(), tag(b))).collect();
        let mine: Vec<(&str, &str)> = archive
            .files
            .iter()
            .zip(&reads)
            .map(|(f, r)| (f.path.as_str(), r.as_ref().map_or("err", |b| tag(b))))
            .collect();
        println!(
            "{:<26} xar {theirs:?} nav {mine:?} halt {:?}",
            c.name, archive.halted
        );
        if c.name == "base" {
            base_ok = files.iter().any(|(_, b)| b == GOOD);
        }
        let missed: Vec<&str> = files
            .iter()
            .filter(|(p, b)| {
                let gap_here = archive
                    .files
                    .iter()
                    .zip(&reads)
                    .any(|(f, r)| f.path == **p && r.is_err());
                !halted && !ours.contains(b) && !gap_here
            })
            .map(|(p, _)| p.as_str())
            .collect();
        match (missed.is_empty(), c.gap) {
            (true, _) => {}
            (false, Some(_)) => gaps.push(c.name),
            (false, None) => panic!("{}: xar extracted {missed:?}, we do not resolve it", c.name),
        }
    }
    assert!(ran > 0);
    assert!(base_ok, "xar did not extract the base archive: bad builder");
    println!("known gaps hit: {gaps:?}");
}
