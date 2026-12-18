use super::*;
use crate::test_support::utf16;

/// Build a `bplist00` blob from top-level dict entries (string/bool/int/
/// string-array values) — enough for the tests without `plutil`.
fn synth_bplist(entries: &[(&str, TestVal)]) -> Vec<u8> {
    enum Obj {
        Str(String),
        Bool(bool),
        Int(i64),
        Arr(Vec<usize>),
        Dict(Vec<(usize, usize)>),
    }

    let mut objs: Vec<Obj> = Vec::new();
    // obj 0 is the root dict; fill its entry refs as we intern children.
    objs.push(Obj::Dict(Vec::new()));

    fn intern_str(objs: &mut Vec<Obj>, s: &str) -> usize {
        objs.push(Obj::Str(s.to_string()));
        objs.len() - 1
    }

    let mut dict_entries: Vec<(usize, usize)> = Vec::new();
    for (k, v) in entries {
        let kr = intern_str(&mut objs, k);
        let vr = match v {
            TestVal::Str(s) => intern_str(&mut objs, s),
            TestVal::Bool(b) => {
                objs.push(Obj::Bool(*b));
                objs.len() - 1
            }
            TestVal::Int(n) => {
                objs.push(Obj::Int(*n));
                objs.len() - 1
            }
            TestVal::Arr(items) => {
                let refs: Vec<usize> = items.iter().map(|s| intern_str(&mut objs, s)).collect();
                objs.push(Obj::Arr(refs));
                objs.len() - 1
            }
        };
        dict_entries.push((kr, vr));
    }
    objs[0] = Obj::Dict(dict_entries);

    // Encode objects with 1-byte refs (few objects) but a real
    // extended-length header for any collection/string of 15+ elements.
    fn push_marker(body: &mut Vec<u8>, high: u8, len: usize) {
        if len < 15 {
            body.push((high << 4) | len as u8);
        } else {
            body.push((high << 4) | 0x0f);
            body.push(0x13); // inline 8-byte int length
            body.extend_from_slice(&(len as u64).to_be_bytes());
        }
    }

    let mut body = Vec::new();
    let mut offsets = Vec::with_capacity(objs.len());
    for obj in &objs {
        offsets.push(8 + body.len());
        match obj {
            Obj::Str(s) => {
                assert!(s.is_ascii());
                push_marker(&mut body, 0x5, s.len());
                body.extend_from_slice(s.as_bytes());
            }
            Obj::Bool(b) => body.push(if *b { 0x09 } else { 0x08 }),
            Obj::Int(n) => {
                body.push(0x13); // 8-byte int
                body.extend_from_slice(&n.to_be_bytes());
            }
            Obj::Arr(refs) => {
                push_marker(&mut body, 0xa, refs.len());
                body.extend(refs.iter().map(|&r| r as u8));
            }
            Obj::Dict(pairs) => {
                push_marker(&mut body, 0xd, pairs.len());
                body.extend(pairs.iter().map(|&(k, _)| k as u8));
                body.extend(pairs.iter().map(|&(_, v)| v as u8));
            }
        }
    }

    let mut out = Vec::new();
    out.extend_from_slice(b"bplist00");
    out.extend_from_slice(&body);
    let table_off = out.len();
    out.extend(offsets.iter().map(|&o| o as u8));

    let mut trailer = [0u8; 32];
    trailer[6] = 1; // offset int size
    trailer[7] = 1; // object ref size
    trailer[8..16].copy_from_slice(&(objs.len() as u64).to_be_bytes());
    // top object 0 -> trailer[16..24] stays zero
    trailer[24..32].copy_from_slice(&(table_off as u64).to_be_bytes());
    out.extend_from_slice(&trailer);
    out
}

enum TestVal {
    Str(&'static str),
    Bool(bool),
    Int(i64),
    Arr(Vec<&'static str>),
}

const INFO_PLIST_XML: &[u8] = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>realmain</string>
    <key>CFBundleIdentifier</key>
    <string>com.example.tool &amp; co</string>
    <key>LSMinimumSystemVersion</key>
    <string>12.0</string>
</dict>
</plist>"#;

#[test]
fn xml_info_plist_reads_bundle_executable() {
    let v = parse(INFO_PLIST_XML).expect("parses");
    assert_eq!(
        v.get("CFBundleExecutable").and_then(|x| x.as_str()),
        Some("realmain")
    );
    assert_eq!(
        v.get("CFBundleIdentifier").and_then(|x| x.as_str()),
        Some("com.example.tool & co")
    );
}

#[test]
fn xml_launch_agent_shapes_parse() {
    let xml = br#"<plist version="1.0"><dict>
            <key>Label</key><string>com.example.helper</string>
            <key>ProgramArguments</key>
            <array><string>/usr/local/bin/helper</string><string>--daemon</string></array>
            <key>RunAtLoad</key><true/>
            <key>KeepAlive</key><false/>
            <key>StartInterval</key><integer>3600</integer>
        </dict></plist>"#;
    let v = parse(xml).expect("parses");
    assert_eq!(
        v.get("Label").and_then(|x| x.as_str()),
        Some("com.example.helper")
    );
    assert_eq!(v.get("RunAtLoad").and_then(|x| x.as_bool()), Some(true));
    assert_eq!(v.get("KeepAlive").and_then(|x| x.as_bool()), Some(false));
    assert_eq!(v.get("StartInterval").and_then(|x| x.as_i64()), Some(3600));
    let args = v
        .get("ProgramArguments")
        .and_then(|x| x.as_array())
        .unwrap();
    assert_eq!(args[0].as_str(), Some("/usr/local/bin/helper"));
}

#[test]
fn a_repeated_key_resolves_to_its_last_occurrence() {
    let xml = b"<plist><dict><key>RunAtLoad</key><false/>\
            <key>RunAtLoad</key><true/></dict></plist>";
    let binary = synth_bplist(&[
        ("RunAtLoad", TestVal::Bool(false)),
        ("RunAtLoad", TestVal::Bool(true)),
    ]);
    for blob in [&xml[..], &binary[..]] {
        let v = parse(blob).expect("parses");
        assert_eq!(v.get("RunAtLoad").and_then(|x| x.as_bool()), Some(true));
        let all: Vec<_> = v.get_all("RunAtLoad").filter_map(|x| x.as_bool()).collect();
        assert_eq!(all, [false, true]);
    }
}

/// `<!-->` and `<!--->` open a comment that runs to the next `-->`, as
/// CoreFoundation reads it (§5.2).
#[test]
fn short_comment_openers() {
    for opener in ["<!-->", "<!--->"] {
        let xml = format!(
            "<plist><dict>{opener}<key>Decoy</key><string>x</string>-->\
                 <key>Real</key><string>y</string></dict></plist>"
        );
        let v = parse(xml.as_bytes()).expect("parses");
        assert_eq!(
            v.get("Real").and_then(|x| x.as_str()),
            Some("y"),
            "{opener}"
        );
        assert!(v.get("Decoy").is_none(), "{opener}");
    }
}

/// A declared encoding CoreFoundation would decode differently, here
/// UTF-7 hiding a `Program` key, refuses the parse; UTF-8 and US-ASCII
/// in any case or quote style still parse (#373).
#[test]
fn declared_encoding() {
    let body = "<plist><dict><key>Label</key><string>x+ADw-</string></dict></plist>";
    for enc in [
        "encoding=\"UTF-7\"",
        "encoding='utf-7'",
        "encoding=\"UNICODE-1-1-UTF-7\"",
        "encoding=\"ISO-2022-JP\"",
    ] {
        let doc = format!("<?xml version=\"1.0\" {enc}?>{body}");
        assert!(parse(doc.as_bytes()).is_none(), "{enc}");
        assert!(parse_launchd(doc.as_bytes()).is_none(), "{enc}");
    }
    for enc in ["encoding=\"UTF-8\"", "encoding='us-ascii'", ""] {
        let doc = format!("\u{FEFF}\n<?xml version=\"1.0\" {enc}?>{body}");
        assert!(parse(doc.as_bytes()).is_some(), "{enc}");
    }
}

/// Before the root element a `<?>` runs to the next `?>`, as
/// CoreFoundation reads it (§5.2).
#[test]
fn prolog_short_pi() {
    let xml = "<?xml version=\"1.0\"?><?><plist><dict><key>Decoy</key><string>d</string>\
                   </dict></plist> ?><plist><dict><key>Real</key><string>r</string></dict></plist>";
    let v = parse(xml.as_bytes()).expect("parses");
    assert_eq!(v.get("Real").and_then(|x| x.as_str()), Some("r"));
    assert!(v.get("Decoy").is_none());
}

/// Inside the root element a `<?>` ends at its own `>`, in a dict or an
/// array, as CoreFoundation reads it (§5.2).
#[test]
fn content_short_pi() {
    let xml = "<plist version=\"1.0\"><?><dict><key>Label</key><string>x</string>\
                   <key>ProgramArguments</key><array><?><string>/Users/Shared/.x/payload</string>\
                   <?x?><string>/usr/bin/true</string></array><?><key>RunAtLoad</key><true/>\
                   <?x?></dict></plist>";
    let v = parse(xml.as_bytes()).expect("parses");
    let args = v
        .get("ProgramArguments")
        .and_then(|a| a.as_array())
        .expect("array");
    let args: Vec<_> = args.iter().filter_map(|a| a.as_str()).collect();
    assert_eq!(args, ["/Users/Shared/.x/payload", "/usr/bin/true"]);
    assert!(v.get("RunAtLoad").is_some());
}

#[test]
fn binary_plist_round_trips() {
    let blob = synth_bplist(&[
        ("Label", TestVal::Str("com.apple.softwareupdate")),
        ("RunAtLoad", TestVal::Bool(true)),
        ("KeepAlive", TestVal::Bool(true)),
        ("StartInterval", TestVal::Int(30)),
        (
            "ProgramArguments",
            TestVal::Arr(vec!["/bin/sh", "-c", "payload"]),
        ),
    ]);
    let v = parse(&blob).expect("parses binary plist");
    assert_eq!(
        v.get("Label").and_then(|x| x.as_str()),
        Some("com.apple.softwareupdate")
    );
    assert_eq!(v.get("RunAtLoad").and_then(|x| x.as_bool()), Some(true));
    assert_eq!(v.get("StartInterval").and_then(|x| x.as_i64()), Some(30));
    let args = v
        .get("ProgramArguments")
        .and_then(|x| x.as_array())
        .unwrap();
    assert_eq!(args.len(), 3);
    assert_eq!(args[2].as_str(), Some("payload"));
}

/// Mirrors `parse`'s own dispatch: binary magic, XML after a BOM/whitespace
/// prefix, and everything else.
#[test]
fn could_be_plist_matches_parses_dispatch() {
    assert!(could_be_plist(b"bplist00"));
    assert!(could_be_plist(b"  \n<plist>"));
    assert!(could_be_plist(&[0xEF, 0xBB, 0xBF, b'<']));
    assert!(!could_be_plist(b""));
    assert!(!could_be_plist(b"#!/bin/sh\necho hi\n"));
    assert!(!could_be_plist(b"\x7fELF\x02\x01\x01\x00"));
    for be in [false, true] {
        assert!(could_be_plist(&utf16(" \n<plist>", be, true)));
        assert!(could_be_plist(&utf16("\u{FEFF}<plist>", be, true)));
        assert!(!could_be_plist(&utf16("{ a = b; }", be, true)));
        assert!(!could_be_plist(&utf16("\"k\" = \"v\";", be, true)));
        assert!(!could_be_plist(&utf16("", be, true)));
    }
    assert!(!could_be_plist(b"\xFF\xFE\0\0<\0\0\0")); // UTF-32LE
}

#[test]
fn utf16_xml_with_a_bom_parses_whatever_it_declares() {
    let xml = std::str::from_utf8(INFO_PLIST_XML).unwrap();
    let declared_16 = xml.replace("UTF-8", "UTF-16");
    let doubled_bom = format!("\u{FEFF}{xml}");
    let leading_ws = format!("\n  {xml}");
    for text in [xml, &declared_16, &doubled_bom, &leading_ws] {
        for be in [false, true] {
            let v = parse_launchd(&utf16(text, be, true)).expect("parses");
            assert_eq!(
                v.get("CFBundleExecutable").and_then(|x| x.as_str()),
                Some("realmain")
            );
        }
    }
}

#[test]
fn utf16_without_a_bom_or_with_bad_units_does_not_parse() {
    let xml = std::str::from_utf8(INFO_PLIST_XML).unwrap();
    assert!(parse_launchd(&utf16(xml, false, false)).is_none());
    assert!(parse_launchd(&utf16(xml, true, false)).is_none());
    assert!(parse(&utf16(xml, false, true)).is_none());
    let mut odd = utf16(xml, false, true);
    odd.push(b'\n');
    assert!(parse_launchd(&odd).is_none());
    let mut lone_surrogate = utf16("<plist><string>", false, true);
    lone_surrogate.extend([0x00, 0xD8]);
    lone_surrogate.extend(utf16("</string></plist>", false, false));
    assert!(parse_launchd(&lone_surrogate).is_none());
}

#[test]
fn non_plist_input_is_none() {
    assert!(parse(b"").is_none());
    assert!(parse(b"#!/bin/sh\necho hi\n").is_none());
    assert!(parse(b"\x7fELF\x02\x01\x01\x00").is_none());
    assert!(parse(b"bplist00").is_none()); // header only, no trailer
    assert!(parse(b"{ \"json\": true }").is_none());
}

#[test]
fn truncated_and_garbage_binary_never_panics() {
    let good = synth_bplist(&[("k", TestVal::Str("v"))]);
    for len in 0..good.len() {
        let _ = parse(&good[..len]);
    }
    // Flip every byte in turn; must never panic, only ever return None/Some.
    for i in 0..good.len() {
        let mut m = good.clone();
        m[i] ^= 0xff;
        let _ = parse(&m);
    }
}

#[test]
fn deeply_nested_xml_is_bounded_not_a_stack_overflow() {
    let mut xml = b"<plist>".to_vec();
    for _ in 0..5000 {
        xml.extend_from_slice(b"<array>");
    }
    // No closing tags: parser must bail on depth/EOF, not recurse forever.
    assert!(parse(&xml).is_none());
}

/// A tiny `bplist00` that decodes to `fanout ^ levels` copies of one
/// `leaf`-byte string — a shared-reference DAG, not a cycle.
fn synth_shared_ref_bplist(levels: usize, fanout: usize, leaf: usize) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();

    for level in 0..levels {
        offsets.push(8 + body.len());
        body.push(0xa0 | fanout as u8); // array, 1-byte refs
        body.extend(std::iter::repeat_n((level + 1) as u8, fanout));
    }
    offsets.push(8 + body.len());
    body.push(0x5f); // ASCII string, extended length
    body.push(0x12); // ... given as a 4-byte int
    body.extend_from_slice(&(leaf as u32).to_be_bytes());
    body.extend(std::iter::repeat_n(b'A', leaf));

    let mut out = b"bplist00".to_vec();
    out.extend_from_slice(&body);
    let table_off = out.len();
    for &o in &offsets {
        out.extend_from_slice(&(o as u32).to_be_bytes());
    }
    let mut trailer = [0u8; 32];
    trailer[6] = 4; // offset int size
    trailer[7] = 1; // object ref size
    trailer[8..16].copy_from_slice(&(offsets.len() as u64).to_be_bytes());
    // top object 0 -> trailer[16..24] stays zero
    trailer[24..32].copy_from_slice(&(table_off as u64).to_be_bytes());
    out.extend_from_slice(&trailer);
    out
}

/// Total payload bytes held by a parsed tree.
fn materialized_bytes(v: &PlistValue) -> usize {
    let mut stack = vec![v];
    let mut total = 0usize;
    while let Some(x) = stack.pop() {
        match x {
            PlistValue::String(s) => total += s.len(),
            PlistValue::Data(d) => total += d.len(),
            PlistValue::Array(items) => stack.extend(items.iter()),
            PlistValue::Dict(entries) => {
                for (k, val) in entries {
                    total += k.len();
                    stack.push(val);
                }
            }
            _ => {}
        }
    }
    total
}

#[test]
fn oversized_extended_length_integer_is_rejected() {
    // String length given as a 16-byte integer of 2^56+2, which `be_uint`
    // would fold to 2.
    let mut body: Vec<u8> = vec![0x5f, 0x14];
    let mut len = [0u8; 16];
    len[7] = 0x01;
    len[15] = 0x02;
    body.extend_from_slice(&len);
    body.extend_from_slice(b"hi");

    let mut out = b"bplist00".to_vec();
    out.extend_from_slice(&body);
    let table_off = out.len();
    out.push(8); // one object, at offset 8
    let mut trailer = [0u8; 32];
    trailer[6] = 1;
    trailer[7] = 1;
    trailer[8..16].copy_from_slice(&1u64.to_be_bytes());
    trailer[24..32].copy_from_slice(&(table_off as u64).to_be_bytes());
    out.extend_from_slice(&trailer);

    assert!(parse(&out).is_none(), "a >8-byte length must be rejected");
}

#[test]
fn shared_references_cannot_amplify_memory() {
    // Regression: nothing capped total materialized bytes, so a shared-ref
    // DAG amplified an 8 KB input to 82 MB. `MAX_TOTAL_BYTES` is the fix.
    let blob = synth_shared_ref_bplist(4, 10, 8 * 1024);
    assert!(blob.len() < 16 * 1024, "input is small: {}", blob.len());
    assert!(
        parse(&blob).is_none(),
        "a tree past the byte budget must be rejected, not materialized"
    );

    // Sharing itself is fine: a DAG under the byte budget still parses.
    let modest = synth_shared_ref_bplist(2, 4, 1024);
    let v = parse(&modest).expect("a small shared-ref tree still parses");
    assert_eq!(materialized_bytes(&v), 4 * 4 * 1024);
}

/// CDATA in `<string>`/`<key>` and a nested `<plist>` read as `plutil`
/// reads them; the forms it rejects still fail (#374).
#[test]
fn cdata_and_nested_plist() {
    let doc = |body: &str| format!("<plist><dict><key>P</key>{body}</dict></plist>");
    let read = |body: &str| {
        let v = parse(doc(body).as_bytes())?;
        v.get("P").and_then(|x| x.as_str()).map(str::to_owned)
    };
    let cases = [
        ("<string><![CDATA[/tmp/m]]></string>", "/tmp/m"),
        (
            "<string>a<![CDATA[b&amp;<x>]]>c&amp;d</string>",
            "ab&amp;<x>c&d",
        ),
        ("<string><![CDATA[a]]b]]></string>", "a]]b"),
        ("<string><![CDATA[]]></string>", ""),
        ("<string>a<![CDATA[b]]>c<![CDATA[d]]></string>", "abcd"),
        ("<plist><string>/tmp/m</string></plist>", "/tmp/m"),
        ("<plist> <!--c--> <string>a</string> </plist>", "a"),
        (
            "<plist><plist><string>deep</string></plist></plist>",
            "deep",
        ),
    ];
    for (body, want) in cases {
        assert_eq!(read(body).as_deref(), Some(want), "{body}");
    }
    let arr = parse(b"<plist><array><plist><string>a</string></plist></array></plist>");
    assert_eq!(arr.unwrap().as_array().map(|a| a.len()), Some(1));
    let key = parse(b"<plist><dict><key><![CDATA[P]]></key><string>x</string></dict></plist>");
    assert_eq!(key.unwrap().get("P").and_then(|x| x.as_str()), Some("x"));
    for body in [
        "<string><![CDATA[abc</string>",
        "<string><![cdata[a]]></string>",
        "<string>a<!-- c -->b</string>",
        "<integer><![CDATA[5]]></integer>",
        "<plist><string>a</string><string>b</string></plist>",
        "<plist></plist>",
        "<plist/>",
    ] {
        assert!(parse(doc(body).as_bytes()).is_none(), "{body}");
    }
}

#[test]
fn xml_entities_decode() {
    let xml = br#"<plist><dict><key>k</key>
            <string>a&amp;b&lt;c&gt;d&quot;e&apos;f&#65;&#x42;&nope;&loose</string>
        </dict></plist>"#;
    let v = parse(xml).expect("parses");
    assert_eq!(
        v.get("k").and_then(|x| x.as_str()),
        // Known entities decode; unrecognized ones and bare '&' round-trip.
        Some(r#"a&b<c>d"e'fAB&nope;&loose"#)
    );
}

#[test]
fn bare_ampersands_stay_linear_in_the_input() {
    // Regression: an unterminated entity left the cursor un-advanced, so
    // each '&' re-scanned and re-appended the rest of the text (quadratic).
    for n in [1_000usize, 4_000, 16_000] {
        let mut xml = b"<plist><dict><key>k</key><string>".to_vec();
        for _ in 0..n {
            xml.extend_from_slice(b"&a");
        }
        xml.extend_from_slice(b"</string></dict></plist>");

        let v = parse(&xml).expect("parses");
        let text = v.get("k").and_then(|x| x.as_str()).expect("string");
        // `&a` round-trips, so output length must track input exactly.
        assert_eq!(text.len(), 2 * n, "output must stay linear in input");
    }
}

#[test]
fn binary_offset_table_out_of_range_is_rejected() {
    let mut blob = synth_bplist(&[("k", TestVal::Str("v"))]);
    let n = blob.len();
    // Point the offset-table offset past the trailer.
    blob[n - 8..n].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(parse(&blob).is_none());
}
