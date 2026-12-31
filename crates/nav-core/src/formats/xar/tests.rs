//! Unit tests for the xar reader.

use crate::formats::source::{ByteSource, MAX_RANGE_READ};
use std::borrow::Cow;

use super::entry::PROBE_LEN;
use super::toc::{parse_u64, strtoll, Prefixes, MAX_NS_DECLARATIONS};
use super::*;

macro_rules! pkg {
    ($name:literal) => {
        include_bytes!(concat!("../../../fixtures/formats/xar/", $name, ".pkg")).as_slice()
    };
}
macro_rules! adversarial {
    ($name:literal) => {
        include_bytes!(concat!("../../../fixtures/formats/xar/", $name, ".xar")).as_slice()
    };
}

fn adversarial_vectors() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("valid_minimal", adversarial!("valid_minimal")),
        ("truncated_header", adversarial!("truncated_header")),
        ("bad_magic", adversarial!("bad_magic")),
        ("hdrsize_absurd", adversarial!("hdrsize_absurd")),
        ("hdrsize_zero", adversarial!("hdrsize_zero")),
        ("toc_c_past_eof", adversarial!("toc_c_past_eof")),
        ("toc_u_absurd", adversarial!("toc_u_absurd")),
        ("toc_not_zlib", adversarial!("toc_not_zlib")),
        ("toc_empty", adversarial!("toc_empty")),
        ("version_absurd", adversarial!("version_absurd")),
        ("toc_not_xml", adversarial!("toc_not_xml")),
        ("toc_unclosed", adversarial!("toc_unclosed")),
        ("toc_doctype_literal", adversarial!("toc_doctype_literal")),
        ("toc_dtd_subset", adversarial!("toc_dtd_subset")),
        ("toc_utf7", adversarial!("toc_utf7")),
        ("toc_utf16_bom", adversarial!("toc_utf16_bom")),
        ("deep_nesting", adversarial!("deep_nesting")),
        ("wide_toc", adversarial!("wide_toc")),
        ("heap_past_eof", adversarial!("heap_past_eof")),
        ("heap_entry_bomb", adversarial!("heap_entry_bomb")),
        ("offset_overflow", adversarial!("offset_overflow")),
    ]
}

#[test]
fn reads_a_real_pkgbuild_package() {
    let a = parse(pkg!("benign"), &XarLimits::default()).expect("should be a xar");
    assert!(a.is_complete(), "halted: {:?}", a.halted);
    assert_eq!(a.header.header_size, 28);
    assert_eq!(a.header.version, 1);
    assert_eq!(a.header.checksum_alg, 1); // sha1
    assert_eq!(a.checksum_style.as_deref(), Some("sha1"));
    assert!(a.signature.is_none(), "pkgbuild output is unsigned");

    let mut names: Vec<&str> = a.files.iter().map(|f| f.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["Bom", "PackageInfo", "Payload", "Scripts"]);

    // Every top-level entry sits at depth 0 with a heap location.
    for f in &a.files {
        assert_eq!(f.depth, 0);
        assert!(f.offset.is_some() && f.length.is_some(), "{}", f.name);
    }
}

/// A productbuild package nests a whole `.pkg`, and repeats names across
/// levels — which is why paths, not names, identify an entry.
#[test]
fn reads_a_nested_productbuild_package() {
    let a = parse(pkg!("product"), &XarLimits::default()).expect("xar");
    assert!(a.is_complete(), "halted: {:?}", a.halted);

    let paths: Vec<&str> = a.files.iter().map(|f| f.path.as_str()).collect();
    assert!(paths.contains(&"Distribution"), "{paths:?}");
    assert!(paths.contains(&"benign.pkg"), "{paths:?}");
    // Nested children carry their parent in the path.
    assert!(paths.contains(&"benign.pkg/Scripts"), "{paths:?}");
    assert!(paths.contains(&"benign.pkg/PackageInfo"), "{paths:?}");

    let nested = a
        .files
        .iter()
        .find(|f| f.path == "benign.pkg")
        .expect("nested package present");
    assert_eq!(nested.kind, XarKind::Directory);
    assert_eq!(nested.depth, 0);

    let child = a
        .files
        .iter()
        .find(|f| f.path == "benign.pkg/Scripts")
        .expect("nested Scripts present");
    assert_eq!(child.depth, 1);
    // The bare name repeats across levels; only the path is unique.
    assert_eq!(
        a.files.iter().filter(|f| f.name == "Scripts").count(),
        1,
        "product.pkg has one Scripts per contained package"
    );
}

/// The point of the module: reach the install-script text for the string
/// and entropy rules to score.
#[test]
fn recovers_install_script_contents() {
    let data = pkg!("suspicious");
    let a = parse(data, &XarLimits::default()).expect("xar");
    assert!(a.is_complete());

    let scripts = a
        .metadata_entries()
        .find(|f| f.name == "Scripts")
        .expect("Scripts is a metadata entry");
    let archive = read_entry(data, &a, scripts, &XarLimits::default()).expect("readable");

    let cpio = crate::formats::cpio::parse(&archive, &crate::formats::cpio::CpioLimits::default())
        .expect("Scripts holds a cpio archive");
    let script = cpio
        .entries
        .iter()
        .find(|e| e.name.ends_with("preinstall"))
        .expect("preinstall present");
    let text = String::from_utf8_lossy(script.data);
    assert!(text.contains("curl -fsSL"));
    assert!(text.contains("base64 -d"));
    assert!(text.contains("osascript -e"));
}

/// `PackageInfo` is labelled `application/x-gzip` but is really zlib.
/// Dispatching on the label rather than the bytes fails here.
#[test]
fn entry_encoding_label_is_not_trusted() {
    let data = pkg!("benign");
    let a = parse(data, &XarLimits::default()).expect("xar");

    let info = a
        .files
        .iter()
        .find(|f| f.name == "PackageInfo")
        .expect("PackageInfo present");
    assert_eq!(info.encoding.as_deref(), Some("application/x-gzip"));
    let bytes = read_entry(data, &a, info, &XarLimits::default()).expect("readable");
    assert!(String::from_utf8_lossy(&bytes).contains("<pkg-info"));

    let scripts = a
        .files
        .iter()
        .find(|f| f.name == "Scripts")
        .expect("Scripts present");
    // Labelled octet-stream, actually gzip — the opposite way round.
    assert_eq!(
        scripts.encoding.as_deref(),
        Some("application/octet-stream")
    );
    let bytes = read_entry(data, &a, scripts, &XarLimits::default()).expect("readable");
    assert_eq!(bytes.get(..6), Some(b"070707".as_slice()));
}

#[test]
fn payload_is_not_a_metadata_entry() {
    let a = parse(pkg!("benign"), &XarLimits::default()).expect("xar");
    let meta: Vec<&str> = a.metadata_entries().map(|f| f.name.as_str()).collect();
    assert!(meta.contains(&"Scripts"));
    assert!(meta.contains(&"PackageInfo"));
    assert!(
        !meta.contains(&"Payload"),
        "payload inspection is Phase 0b (§6.1)"
    );
    assert!(!meta.contains(&"Bom"));
}

#[test]
fn a_package_without_scripts_is_complete_and_scriptless() {
    let a = parse(pkg!("noscripts"), &XarLimits::default()).expect("xar");
    assert!(a.is_complete());
    assert!(a.files.iter().all(|f| f.name != "Scripts"));
    // Absence of scripts must not look like a failure to read them.
    assert!(a.metadata_entries().any(|f| f.name == "PackageInfo"));
}

/// Mirrors `parse`'s own magic check.
#[test]
fn has_xar_magic_matches_parses_gate() {
    assert!(has_xar_magic(b"xar!\x00\x1c\x00\x01"));
    assert!(!has_xar_magic(b""));
    assert!(!has_xar_magic(b"PK\x03\x04"));
}

#[test]
fn non_xar_input_is_not_a_package() {
    assert!(parse(b"", &XarLimits::default()).is_none());
    assert!(parse(b"#!/bin/sh\n", &XarLimits::default()).is_none());
    assert!(parse(adversarial!("bad_magic"), &XarLimits::default()).is_none());
}

/// A hostile *TOC* must be rejected as not-a-xar or come back halted, never
/// as a clean archive. The excluded vectors have valid TOCs and hostile
/// *heap* pointers only — those are `read_entry`'s job, covered by
/// `heap_pointers_outside_the_buffer_are_out_of_range` and
/// `a_heap_entry_bomb_is_stopped_by_the_entry_budget` — or, for
/// `toc_u_absurd`, only a declared size libxar ignores
/// (`declared_toc_size_is_ignored`).
#[test]
fn hostile_tocs_halt_rather_than_look_clean() {
    for (name, bytes) in adversarial_vectors() {
        if matches!(
            name,
            "valid_minimal"
                | "heap_past_eof"
                | "heap_entry_bomb"
                | "offset_overflow"
                | "toc_u_absurd"
        ) {
            continue;
        }
        match parse(bytes, &XarLimits::default()) {
            None => {}
            Some(a) => assert!(
                !a.is_complete(),
                "{name}: hostile container reported complete with {} files",
                a.files.len()
            ),
        }
    }
}

/// A xar whose whole TOC document, prolog included, is `doc`.
fn doc_xar(doc: impl AsRef<[u8]>) -> Vec<u8> {
    let doc = doc.as_ref();
    xar_from_zlib_toc(&stored_zlib(doc), doc.len() as u64)
}

/// A `<file>` named `Scripts` whose data is at heap offset `off`.
fn scripts_at(off: u64) -> String {
    format!(
        r#"<file id="1"><name>Scripts</name><type>file</type><data><offset>{off}</offset><length>300</length></data></file>"#
    )
}

/// A `<!DOCTYPE>` or other declaration halts the walk as `TocMalformed`:
/// libxml2 reads its literals whole and applies its entities and
/// attribute defaults (§6.2).
#[test]
fn declarations_halt_the_walk() {
    let decoy = format!("<xar><toc>{}</toc></xar>", scripts_at(1));
    let real = format!("<xar><toc>{}</toc></xar>", scripts_at(200));
    let p = "<p:file id=\"1\"><p:name>Scripts</p:name><p:data><p:offset>200</p:offset>\
             <p:length>300</p:length></p:data></p:file>";
    let data = "<data><offset>200</offset><length>300</length></data>";
    for doc in [
        format!("<!DOCTYPE xar SYSTEM 'x>{decoy}<!--'>{real}<!--x-->"),
        format!("<!DOCTYPE xar [<!ENTITY e 'x>{decoy}<!--'>]>{real}<!--x-->"),
        format!(
            "<!DOCTYPE xar [<!ATTLIST toc xmlns:p CDATA #FIXED \"urn:x\">]>\
             <xar><toc>{p}</toc></xar>"
        ),
        format!(
            "<!DOCTYPE xar [<!ENTITY b \"base64\">]><xar><toc>\
             <file id=\"1\"><name enctype=\"&b;\">U2NyaXB0cw==</name>{data}</file></toc></xar>"
        ),
        format!("{real}<!DOCTYPE x>"),
    ] {
        let doc = format!("<?xml version=\"1.0\"?>{doc}");
        let a = parse(&doc_xar(&doc), &XarLimits::default()).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{doc}");
    }
    let ok = parse(
        &doc_xar(format!("<?xml version=\"1.0\"?><!-- x -->{real}")),
        &XarLimits::default(),
    );
    assert!(ok.expect("xar").is_complete());
}

/// A mismatched or stray end tag halts the walk: libxml2 stops there,
/// so a later `<data>` can't move the entry (#367).
#[test]
fn mismatched_close_halts() {
    let later = "<data><offset>200</offset><length>300</length></data>";
    for junk in [
        "<foo></bar>",
        "</bar>",
        "<a:foo xmlns:a=\"u\"></foo>",
        "<a:foo xmlns:a=\"u\" xmlns:b=\"u\"></b:foo>",
    ] {
        let a = toc_archive(&format!(
            r#"<file id="1"><name>Scripts</name><data><offset>1</offset><length>300</length></data>{junk}{later}</file>"#
        ));
        assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{junk}");
        let f = a.files.first().expect("file");
        assert_eq!(f.offset, Some(1), "{junk}");
    }
    let prefixed = toc_archive(&format!(
        r#"<a:file xmlns:a="urn:x" id="1"><a:name>Scripts</a:name>{later}</a:file>"#
    ));
    assert!(prefixed.is_complete(), "{:?}", prefixed.halted);
    assert_eq!(prefixed.files.first().and_then(|f| f.offset), Some(200));
}

/// A processing instruction targeting `xml`, other than the declaration
/// at the very start, halts the walk: libxml2 refuses it (#367).
#[test]
fn misplaced_xml_decl_halts() {
    let real = format!("<xar><toc>{}</toc></xar>", scripts_at(200));
    for pre in [
        " <?xml version=\"1.0\" encoding=\"UTF-7\"?>",
        "\n<?xml?>",
        "<?XML x?>",
    ] {
        let a = parse(&doc_xar(format!("{pre}{real}")), &XarLimits::default()).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{pre:?}");
    }
    // libxml2 ends the target at the first byte that can't be in a name.
    for pi in ["<?xml version=\"1.0\"?>", "<?xml\x0C?>", "<?xml;?>"] {
        let mid = real.replace("<toc>", &format!("<toc>{pi}"));
        let a = parse(&doc_xar(mid), &XarLimits::default()).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{pi:?}");
    }
    for ok in [
        "<?xml version=\"1.0\"?>",
        "\u{feff}<?xml version=\"1.0\"?>",
        "<?xml-x a?>",
        "<?xml.x?>",
    ] {
        let a = parse(&doc_xar(format!("{ok}{real}")), &XarLimits::default()).expect("xar");
        assert!(a.is_complete(), "{ok:?}: {:?}", a.halted);
    }
}

/// A TOC libxml2 would decode as anything but UTF-8 halts as
/// `TocMalformed`; UTF-8 under libxml2's names, and US-ASCII without a
/// byte >= 0x80, read (§6.2, #367).
#[test]
fn foreign_encodings_halt() {
    let decoy = format!("<xar><toc>{}</toc></xar>", scripts_at(1));
    let real = format!("<xar><toc>{}</toc></xar>", scripts_at(200));
    // `+ADwAIQAtAC0-` and `+AC0ALQA+-` are UTF-7 for `<!--` and `-->`.
    let utf7 = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-7\"?>+ADwAIQAtAC0-{decoy}+AC0ALQA+-{}",
        real.replace('<', "+ADw-")
    );
    let utf16le: Vec<u8> = real.bytes().flat_map(|c| [c, 0]).collect();
    let mut halts: Vec<Vec<u8>> = vec![utf7.into_bytes(), utf16le.clone()];
    for enc in ["UTF-16", "utf-7", "ISO-8859-1", "UTF-8 ", "EBCDIC-US"] {
        halts.push(format!("<?xml version='1.0' encoding = '{enc}'?>{real}").into_bytes());
    }
    for bom in [
        &b"\xFF\xFE"[..],
        b"\xFE\xFF",
        b"\xEF\xBB\xBF\xFF\xFE",
        b"Lo\xA7\x94",
    ] {
        halts.push([bom, real.as_bytes()].concat());
    }
    halts.push([&b"\xFF\xFE"[..], &utf16le].concat());
    for enc in ["US-ASCII", "ascii"] {
        let decl = format!("<?xml version=\"1.0\" encoding=\"{enc}\"?>");
        halts.push(format!("{decl}<!-- \u{e9} -->{real}").into_bytes());
    }
    for doc in &halts {
        let a = parse(&doc_xar(doc), &XarLimits::default()).expect("xar");
        assert_eq!(
            a.halted,
            Some(XarHalt::TocMalformed),
            "{}",
            doc.escape_ascii()
        );
    }
    for decl in [
        "",
        "<?xml version=\"1.0\"?>",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<?xml version=\"1.0\" encoding='utf-8' standalone=\"yes\"?>",
        "<?xml version=\"1.0\" encoding=\"US-ASCII\"?>",
        "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<?xml version=\"1.0\" encoding=\"utf8\"?><!-- \u{e9} -->",
        "<?xml version=\"1.0\" encoding=\"UTF_8\"?>",
        "<?xml version=\"1.0\" encoding=\"ASCII\"?>",
    ] {
        let a = parse(&doc_xar(format!("{decl}{real}")), &XarLimits::default()).expect("xar");
        assert!(a.is_complete(), "{decl}: {:?}", a.halted);
        assert_eq!(a.files[0].offset, Some(200), "{decl}");
    }
}

/// An entry's location and encoding come from its last direct `<data>`
/// alone: a `<data>` deeper in the file, or inside that `<data>`, is
/// ignored, and a later direct `<data>` replaces it whole (§6.2).
#[test]
fn only_direct_data_counts() {
    let data = |off: u64, len: u64, enc: &str| {
        format!(
            r#"<data><offset>{off}</offset><length>{len}</length><size>{len}</size><encoding style="{enc}"/></data>"#
        )
    };
    let real = data(200, 300, "application/x-gzip");
    let decoy = data(1, 2, "application/x-bzip2");
    let gz = Some("application/x-gzip");
    let bz = Some("application/x-bzip2");
    for (body, want) in [
        (
            format!("{real}<x-meta>{decoy}</x-meta>"),
            (Some(200), Some(300), gz),
        ),
        (
            real.replace("<length>", &format!("{decoy}<length>")),
            (Some(200), Some(300), gz),
        ),
        (format!("{decoy}{real}"), (Some(200), Some(300), gz)),
        (format!("{real}{decoy}"), (Some(1), Some(2), bz)),
        (
            format!("{real}<data><size>5</size></data>"),
            (None, None, None),
        ),
        (format!("{real}<data/>"), (None, None, None)),
    ] {
        let a = toc_archive(&format!(
            r#"<file id="1"><name>Scripts</name><type>file</type>{body}</file>"#
        ));
        let f = &a.files[0];
        assert_eq!((f.offset, f.length, f.encoding.as_deref()), want, "{body}");
    }
}

/// Heap and signature numbers are parsed after entity decoding, as
/// libxml2 hands libxar decoded text (§6.2).
#[test]
fn numbers_decode_entities() {
    let a = toc_archive(
        r#"<signature style="RSA"><offset>&#50;0</offset><size>2&#x30;</size></signature><file id="1"><name>Scripts</name><data><offset>20&#48;</offset><length>3&#x30;6</length><size>&#51;06</size></data></file>"#,
    );
    let f = &a.files[0];
    assert_eq!(
        (f.offset, f.length, f.size),
        (Some(200), Some(306), Some(306))
    );
    let sig = a.signature.expect("signature");
    assert_eq!((sig.offset, sig.size), (Some(20), Some(20)));
}

/// A `<name>` is base64 if any attribute whose local name is `enctype`
/// decodes to exactly `base64`, wherever it sits among the attributes
/// (§6.2).
#[test]
fn any_base64_enctype() {
    let data = "<data><offset>200</offset><length>300</length></data>";
    for (attrs, want) in [
        (r#" p:enctype="x" enctype="base64""#, "Scripts"),
        (r#" enctype="base64" p:enctype="x""#, "Scripts"),
        (r#" enctype="x" p:enctype="base64""#, "Scripts"),
        (r#" xmlns:enctype="base64""#, "Scripts"),
        (r#" enctype="base&#54;4""#, "Scripts"),
        (r#" enctype="Base64""#, "U2NyaXB0cw=="),
        (r#" q:enctype="base64""#, "U2NyaXB0cw=="),
    ] {
        let a = toc_archive(&format!(
            r#"<file id="1" xmlns:p="urn:p"><name{attrs}>U2NyaXB0cw==</name>{data}</file>"#
        ));
        assert_eq!(a.files[0].name, want, "{attrs}");
    }
}

/// Only the `<file>`s libxar lists are entries: those in the `<toc>`
/// child of the first `<xar>` or after it at its level, and their
/// `<file>` children. One before that `<toc>`, inside another element, a
/// `<signature>` or a later `<toc>` is not, and its text changes no entry
/// (§6.2).
#[test]
fn only_listed_files_count() {
    let file = |id: u32, name: &str, inner: &str| {
        format!(r#"<file id="{id}"><name>{name}</name>{inner}</file>"#)
    };
    let doc = [
        "<?xml version=\"1.0\"?><xar>".to_string(),
        file(8, "Before", ""),
        "<toc>".to_string(),
        file(
            1,
            "A",
            &format!(
                "<x-meta>{}</x-meta>{}",
                file(9, "InMeta", "<type>directory</type>"),
                file(2, "Child", "")
            ),
        ),
        format!("<x-meta>{}</x-meta>", file(7, "TocMeta", "")),
        format!(
            "<signature style=\"RSA\">{}</signature>",
            file(6, "InSig", "")
        ),
        "</toc>".to_string(),
        format!("<toc>{}</toc>", file(5, "LaterToc", "")),
        file(3, "After", ""),
        "</xar>".to_string(),
    ]
    .concat();
    let a = parse(&doc_xar(&doc), &XarLimits::default()).expect("xar");
    assert!(a.is_complete(), "{:?}", a.halted);
    let paths: Vec<&str> = a.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["A", "A/Child", "After"]);
    assert_eq!(a.files[0].kind, XarKind::Unspecified);

    // Unlisted files count toward neither the depth nor the entry limit.
    let limits = XarLimits {
        max_entries: 2,
        ..XarLimits::default()
    };
    let deep = "<file><name>x</name>".repeat(6) + &"</file>".repeat(6);
    let a = parse(&toc_xar_bytes(&format!("<x-meta>{deep}</x-meta>")), &limits).expect("xar");
    assert!(a.is_complete() && a.files.is_empty(), "{:?}", a.halted);
}

/// The TOC is the `<toc>` child of the first `<xar>` at any depth: a
/// `<toc>` before that `<xar>` or inside another of its children is not
/// read, and without one the walk halts (§6.2).
#[test]
fn toc_only_under_xar() {
    let decoy = format!("<toc>{}</toc>", scripts_at(1));
    let real = format!("<toc>{}</toc>", scripts_at(200));
    for doc in [
        format!("<r>{decoy}<xar>{real}</xar></r>"),
        format!("<xar><x-meta>{decoy}</x-meta>{real}</xar>"),
        format!("<xar><subdoc subdoc_name=\"s\">{decoy}</subdoc>{real}</xar>"),
        format!("<xar><file id=\"9\"><name>F</name>{decoy}</file>{real}</xar>"),
        format!("<r><a><xar>{real}</xar></a></r>"),
        format!(
            "<xar xmlns:p=\"urn:p\"><p:toc>{}</p:toc></xar>",
            scripts_at(200)
        ),
    ] {
        let doc = format!("<?xml version=\"1.0\"?>{doc}");
        let a = parse(&doc_xar(&doc), &XarLimits::default()).expect("xar");
        assert!(a.is_complete(), "{doc}: {:?}", a.halted);
        let located: Vec<_> = a
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.offset))
            .collect();
        assert_eq!(located, [("Scripts", Some(200))], "{doc}");
    }
    for doc in [
        format!("<r>{real}</r>"),
        format!("<xar><xar>{real}</xar></xar>"),
        format!("<xar><x-meta>{real}</x-meta></xar>"),
    ] {
        let doc = format!("<?xml version=\"1.0\"?>{doc}");
        let a = parse(&doc_xar(&doc), &XarLimits::default()).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{doc}");
    }
}

/// A self-closing `<file/>` stays open, as libxar sees no end tag for
/// it: what follows, up to the next end tag, is its content (§6.2).
#[test]
fn self_closing_file_stays_open() {
    let data = |off: u64| format!("<data><offset>{off}</offset><length>300</length></data>");
    let cases = [
        (
            format!(
                r#"<file id="1"/><name>comp.pkg</name><type>directory</type><file id="2"><name>Scripts</name>{}</file>"#,
                data(200)
            ),
            vec![("comp.pkg", None), ("comp.pkg/Scripts", Some(200))],
        ),
        (
            r#"<file id="1"><name>A</name><file id="2"/><name>B</name></file><file id="3"><name>C</name></file>"#
                .to_string(),
            vec![("A", None), ("A/B", None), ("A/C", None)],
        ),
        (
            format!(
                r#"<file id="1"><name>Scripts</name>{}<file id="2"/>{}</file>"#,
                data(200),
                data(1)
            ),
            vec![("Scripts", Some(200)), ("Scripts/<unnamed>", Some(1))],
        ),
    ];
    for (body, want) in cases {
        let a = toc_archive(&body);
        assert!(a.is_complete(), "{body}: {:?}", a.halted);
        let got: Vec<_> = a
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.offset))
            .collect();
        assert_eq!(got, want, "{body}");
    }
}

/// The header's declared uncompressed TOC size neither caps nor halts
/// the inflate, as libxar ignores it (§6.2).
#[test]
fn declared_toc_size_is_ignored() {
    let toc = b"<?xml version=\"1.0\"?><xar><toc><file><name>x</name></file></toc></xar>";
    let z = stored_zlib(toc);
    let real = toc.len() as u64;
    for declared in [0, 1, real - 1, real, real + 100, 1 << 40, u64::MAX] {
        let a = parse(&xar_from_zlib_toc(&z, declared), &XarLimits::default()).expect("xar");
        assert!(a.is_complete(), "declared {declared}: {:?}", a.halted);
        assert_eq!(a.files.len(), 1);
    }
    let absurd = parse(adversarial!("toc_u_absurd"), &XarLimits::default()).expect("xar");
    assert!(absurd.is_complete(), "{:?}", absurd.halted);
}

/// `max_toc_bytes` alone caps the inflated TOC, whatever is declared
/// (§6.2).
#[test]
fn toc_inflate_stops_at_the_cap() {
    let toc = b"<?xml version=\"1.0\"?><xar><toc></toc></xar>";
    let z = stored_zlib(toc);
    let real = toc.len() as u64;
    let fits = XarLimits {
        max_toc_bytes: toc.len(),
        ..XarLimits::default()
    };
    let short = XarLimits {
        max_toc_bytes: toc.len() - 1,
        ..XarLimits::default()
    };
    for declared in [0, real, u64::MAX] {
        let toc_of = |limits| parse(&xar_from_zlib_toc(&z, declared), limits).expect("xar");
        assert!(toc_of(&fits).is_complete());
        assert_eq!(toc_of(&short).halted, Some(XarHalt::TocTooLarge));
    }
}

/// `toc_bytes` is the inflate's work, output plus block charges, whether
/// it succeeds or fails (§11.12).
#[test]
fn toc_bytes_is_the_work_done() {
    let limits = XarLimits::default();
    let work = |z: &[u8]| {
        inflate::zlib_decompress_metered(z, limits.max_toc_bytes, usize::MAX)
            .1
            .work
    };
    let toc = b"<?xml version=\"1.0\"?><xar><toc></toc></xar>";
    let z = stored_zlib(toc);
    let ok = parse(&xar_from_zlib_toc(&z, 5000), &limits).expect("xar");
    assert!(ok.is_complete());
    assert_eq!(ok.toc_bytes, work(&z));
    assert!(ok.toc_bytes >= toc.len());

    // Blocks that decode to nothing are paid for too.
    let mut padding = vec![0x78, 0x9c];
    padding.extend_from_slice(&inflate::tests_support::empty_dynamic_blocks(100));
    padding.extend_from_slice(&1u32.to_be_bytes());
    let empty = parse(&xar_from_zlib_toc(&padding, 0), &limits).expect("xar");
    assert_eq!(empty.halted, Some(XarHalt::TocMalformed));
    assert_eq!(empty.toc_bytes, work(&padding));
    assert!(empty.toc_bytes >= 100 * inflate::DYNAMIC_BLOCK_WORK);

    let mut cut = z.clone();
    cut.truncate(z.len() - 10); // mid stored block
    let mut bad = z.clone();
    bad[2] = 0x07; // reserved block type
    for broken in [cut, bad] {
        let a = parse(&xar_from_zlib_toc(&broken, 5000), &limits).expect("xar");
        assert_eq!(a.halted, Some(XarHalt::TocUndecodable));
        assert_eq!(a.toc_bytes, work(&broken));
    }
}

#[test]
fn toc_of_empty_dynamic_blocks_halts_as_too_large() {
    let limits = XarLimits {
        max_toc_bytes: 64 * 1024,
        ..XarLimits::default()
    };
    let blocks = inflate::work_cap(limits.max_toc_bytes) / inflate::DYNAMIC_BLOCK_WORK * 2;
    let raw = inflate::tests_support::empty_dynamic_blocks(blocks);
    let mut z = vec![0x78, 0x9c];
    z.extend_from_slice(&raw);
    z.extend_from_slice(&1u32.to_be_bytes());
    let v = xar_from_zlib_toc(&z, 1);
    let a = parse(&v, &limits).expect("xar");
    assert_eq!(a.halted, Some(XarHalt::TocTooLarge));
    assert!(!a.is_complete());
}

#[test]
fn an_unknown_xar_version_is_not_parsed_as_version_one() {
    let a = parse(adversarial!("version_absurd"), &XarLimits::default()).expect("xar");
    assert_eq!(a.halted, Some(XarHalt::UnsupportedVersion));
    assert!(a.files.is_empty());
    // The header is still reported — it tells the caller why.
    assert_eq!(a.header.version, 0xFFFF);
}

#[test]
fn nesting_depth_is_bounded() {
    let a = parse(adversarial!("deep_nesting"), &XarLimits::default()).expect("xar");
    assert_eq!(a.halted, Some(XarHalt::DepthLimit));
    assert!(a.files.len() <= XarLimits::default().max_depth + 1);
}

#[test]
fn entry_count_is_bounded() {
    let limits = XarLimits {
        max_entries: 32,
        ..XarLimits::default()
    };
    let a = parse(adversarial!("wide_toc"), &limits).expect("xar");
    assert_eq!(a.halted, Some(XarHalt::EntryLimit));
    assert_eq!(a.files.len(), 32);
}

/// One-entry xar whose heap is `blob`.
fn single_entry(blob: &[u8]) -> Vec<u8> {
    let toc = format!(
        r#"<file id="1"><name>Distribution</name><type>file</type><data><offset>0</offset><length>{n}</length><size>{n}</size></data></file>"#,
        n = blob.len()
    );
    let mut bytes = toc_xar_bytes(&toc);
    bytes.extend_from_slice(blob);
    bytes
}

fn read_single(blob: &[u8], limits: &XarLimits) -> Result<Vec<u8>, XarEntryError> {
    let bytes = single_entry(blob);
    let a = parse(&bytes, limits).expect("xar");
    let f = a.files.first().expect("entry");
    read_entry(&bytes, &a, f, limits)
}

/// xz is not decoded and must not come back as stored bytes.
#[test]
fn xz_entries_are_unknown_encodings() {
    assert_eq!(
        read_single(b"\xFD7zXZ\x00\x00\x04", &XarLimits::default()),
        Err(XarEntryError::UnknownEncoding)
    );
    // Plain text that merely starts with B is still stored.
    assert_eq!(
        read_single(b"BZx", &XarLimits::default()),
        Ok(b"BZx".to_vec())
    );
}

#[test]
fn bzip2_entries_are_decoded() {
    let hello = include_bytes!("../../../fixtures/formats/bzip2/hello.in");
    assert_eq!(
        read_single(hello, &XarLimits::default()),
        Ok(b"hello".to_vec())
    );
}

#[test]
fn a_corrupt_bzip2_entry_is_undecodable() {
    let mut bad = include_bytes!("../../../fixtures/formats/bzip2/hello.in").to_vec();
    bad[10] ^= 0x80; // block CRC
    assert_eq!(
        read_single(&bad, &XarLimits::default()),
        Err(XarEntryError::Undecodable(DecodeError::ChecksumMismatch))
    );
    // A bare header is a truncated stream, not "unknown".
    assert_eq!(
        read_single(b"BZh1", &XarLimits::default()),
        Err(XarEntryError::Undecodable(DecodeError::Truncated))
    );
}

/// A bzip2 entry missing its trailer: strict read fails, but libxar (so
/// Installer) still yields the plaintext; the partial reader does too.
#[test]
fn a_bzip2_entry_without_its_trailer_reads_partially() {
    let full = include_bytes!("../../../fixtures/formats/bzip2/distribution_dropper.in");
    let cut = crate::formats::bzip2::cut_trailer(full);
    let limits = XarLimits::default();
    let bytes = single_entry(cut);
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    let trunc = XarEntryError::Undecodable(DecodeError::Truncated);
    assert_eq!(read_entry(&bytes, &a, f, &limits), Err(trunc));
    let plain = include_bytes!("../../../fixtures/formats/bzip2/distribution_dropper.out");
    assert_eq!(
        read_entry_partial(&bytes, &a, f, &limits),
        Ok((plain.to_vec(), Some(trunc)))
    );
    // An entry that fails before its first block yields nothing.
    let bytes = single_entry(&cut[..8]);
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    assert_eq!(read_entry_partial(&bytes, &a, f, &limits), Err(trunc));
}

type PartialRead = Result<(Vec<u8>, Option<XarEntryError>), XarEntryError>;

/// `read_entry` and `read_entry_partial` on a one-entry xar holding `blob`.
fn read_both(blob: &[u8], limits: &XarLimits) -> (Result<Vec<u8>, XarEntryError>, PartialRead) {
    let bytes = single_entry(blob);
    let a = parse(&bytes, limits).expect("xar");
    let f = a.files.first().expect("entry");
    (
        read_entry(&bytes, &a, f, limits),
        read_entry_partial(&bytes, &a, f, limits),
    )
}

/// Strict read fails with `err`; the partial read yields `want` plus `err`.
fn assert_reads_partially(blob: &[u8], want: &[u8], err: DecodeError) {
    let e = XarEntryError::Undecodable(err);
    let (strict, partial) = read_both(blob, &XarLimits::default());
    assert_eq!(strict, Err(e));
    assert_eq!(partial, Ok((want.to_vec(), Some(e))));
}

#[test]
fn a_zlib_entry_without_its_adler_reads_partially() {
    let full = include_bytes!("../../../fixtures/formats/inflate/zlib_distribution_dropper.in");
    let plain = include_bytes!("../../../fixtures/formats/inflate/zlib_distribution_dropper.out");
    assert_reads_partially(&full[..full.len() - 4], plain, DecodeError::Truncated);
    assert_reads_partially(&full[..full.len() - 2], plain, DecodeError::Truncated);

    let mut bad = full.to_vec();
    *bad.last_mut().expect("non-empty") ^= 0xff;
    assert_reads_partially(&bad, plain, DecodeError::ChecksumMismatch);
}

#[test]
fn a_zlib_entry_cut_mid_stream_reads_a_prefix() {
    let full = include_bytes!("../../../fixtures/formats/inflate/zlib_distribution_padded.in");
    let plain = include_bytes!("../../../fixtures/formats/inflate/zlib_distribution_padded.out");
    let e = XarEntryError::Undecodable(DecodeError::Truncated);
    let (strict, partial) = read_both(&full[..full.len() - 10], &XarLimits::default());
    assert_eq!(strict, Err(e));
    let (bytes, gap) = partial.expect("partial read");
    assert_eq!(gap, Some(e));
    assert!(!bytes.is_empty() && bytes.len() < plain.len());
    assert!(plain.starts_with(&bytes));
}

#[test]
fn a_gzip_entry_without_its_trailer_reads_partially() {
    let full = include_bytes!("../../../fixtures/formats/gzip/scripts_dropper.in");
    let plain = include_bytes!("../../../fixtures/formats/gzip/scripts_dropper.out");
    assert_reads_partially(&full[..full.len() - 8], plain, DecodeError::Truncated);
}

#[test]
fn a_gzip_entry_cut_mid_stream_reads_a_prefix() {
    let full = include_bytes!("../../../fixtures/formats/gzip/scripts_dropper_long.in");
    let plain = include_bytes!("../../../fixtures/formats/gzip/scripts_dropper_long.out");
    let e = XarEntryError::Undecodable(DecodeError::Truncated);
    let (strict, partial) = read_both(&full[..full.len() - 8 - 100], &XarLimits::default());
    assert_eq!(strict, Err(e));
    let (bytes, gap) = partial.expect("partial read");
    assert_eq!(gap, Some(e));
    assert!(!bytes.is_empty() && bytes.len() < plain.len());
    assert!(plain.starts_with(&bytes));
}

#[test]
fn a_gzip_entry_with_a_bad_crc_or_isize_reads_in_full() {
    let full = include_bytes!("../../../fixtures/formats/gzip/scripts_dropper.in");
    let plain = include_bytes!("../../../fixtures/formats/gzip/scripts_dropper.out");
    for from_end in [8, 4] {
        let mut bad = full.to_vec();
        let i = bad.len() - from_end;
        *bad.get_mut(i).expect("in range") ^= 0xff;
        assert_reads_partially(&bad, plain, DecodeError::ChecksumMismatch);
    }
}

#[test]
fn an_over_budget_gzip_entry_yields_exactly_the_budget() {
    let full = include_bytes!("../../../fixtures/formats/gzip/scripts_dropper_long.in");
    let plain = include_bytes!("../../../fixtures/formats/gzip/scripts_dropper_long.out");
    let limits = XarLimits {
        max_entry_bytes: 100,
        ..XarLimits::default()
    };
    let e = XarEntryError::Undecodable(DecodeError::BudgetExceeded);
    let (strict, partial) = read_both(full, &limits);
    assert_eq!(strict, Err(e));
    assert_eq!(partial, Ok((plain[..100].to_vec(), Some(e))));
}

#[test]
fn a_zlib_entry_failing_before_any_output_is_undecodable() {
    let e = XarEntryError::Undecodable(DecodeError::Truncated);
    let (strict, partial) = read_both(&[0x78, 0x9c], &XarLimits::default());
    assert_eq!(strict, Err(e));
    assert_eq!(partial, Err(e));
}

#[test]
fn an_over_budget_zlib_entry_yields_exactly_the_budget() {
    let full = include_bytes!("../../../fixtures/formats/inflate/zlib_distribution_padded.in");
    let plain = include_bytes!("../../../fixtures/formats/inflate/zlib_distribution_padded.out");
    let limits = XarLimits {
        max_entry_bytes: 100,
        ..XarLimits::default()
    };
    let e = XarEntryError::Undecodable(DecodeError::BudgetExceeded);
    let (strict, partial) = read_both(full, &limits);
    assert_eq!(strict, Err(e));
    assert_eq!(partial, Ok((plain[..100].to_vec(), Some(e))));
}

fn budget_limits() -> XarLimits {
    XarLimits {
        max_entry_bytes: 1000,
        max_read_back_bytes: 2500,
        ..XarLimits::default()
    }
}

const BUDGET_ERR: XarEntryError = XarEntryError::Undecodable(DecodeError::BudgetExceeded);

const ORDINARY: &[u8] =
    include_bytes!("../../../fixtures/formats/inflate/zlib_distribution_ordinary.in");
/// Compressed length and decoded length of `ORDINARY`.
const ORDINARY_IN: usize = 402;
const ORDINARY_OUT: usize = 844;
/// What reading `ORDINARY` in full is charged: input, output and its one
/// dynamic block.
const ORDINARY_COST: usize = ORDINARY_IN + ORDINARY_OUT + inflate::DYNAMIC_BLOCK_WORK;

/// A zlib stream of `n` empty non-final stored blocks: `5n + 11` bytes in,
/// nothing out.
fn empty_blocks_zlib(n: usize) -> Vec<u8> {
    let mut v = vec![0x78, 0x01];
    for _ in 0..n {
        v.extend_from_slice(&[0x00, 0x00, 0x00, 0xff, 0xff]);
    }
    v.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01]);
    v
}

/// Heap entries `(offset, length)` named `Distribution`, over `heap`.
fn entries_over(heap: &[u8], spans: &[(usize, usize)]) -> Vec<u8> {
    let body: String = spans
        .iter()
        .map(|(o, l)| {
            format!(
                r#"<file id="1"><name>Distribution</name><type>file</type><data><offset>{o}</offset><length>{l}</length><size>{l}</size></data></file>"#
            )
        })
        .collect();
    let mut bytes = toc_xar_bytes(&body);
    bytes.extend_from_slice(heap);
    bytes
}

/// `n` entries named `Distribution`, all pointing at one heap blob.
fn shared_blob_entries(blob: &[u8], n: usize) -> Vec<u8> {
    entries_over(blob, &vec![(0, blob.len()); n])
}

#[test]
fn the_read_back_budget_is_charged_for_input_and_output() {
    assert_eq!(ORDINARY.len(), ORDINARY_IN);
    let plain = include_bytes!("../../../fixtures/formats/inflate/zlib_distribution_ordinary.out");
    assert_eq!(plain.len(), ORDINARY_OUT);
    let limits = XarLimits {
        max_entry_bytes: 1000,
        max_read_back_bytes: 14_000,
        ..XarLimits::default()
    };
    let bytes = shared_blob_entries(ORDINARY, 6);
    let a = parse(&bytes, &limits).expect("xar");
    let mut budget = ReadBudget::new(&limits);
    let cost = ORDINARY_COST;

    for (i, f) in a.files.iter().enumerate() {
        budget.start_entry(a.files.len() - i);
        let got = budget.read_entry_partial(&bytes, &a, f);
        assert_eq!(got, Ok((plain.to_vec(), None)));
        assert_eq!(budget.remaining(), 14_000 - (i + 1) * cost);
    }
}

#[test]
fn an_exhausted_budget_reads_nothing() {
    let limits = budget_limits();
    let bytes = single_entry(b"abc");
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    let mut budget = ReadBudget::new(&limits);
    budget.charge(usize::MAX);
    assert_eq!(budget.remaining(), 0);
    assert_eq!(budget.read_entry_partial(&bytes, &a, f), Err(BUDGET_ERR));

    // Not even a zero-length entry is read once nothing is left.
    let empty = single_entry(b"");
    let a = parse(&empty, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    assert_eq!(budget.read_entry_partial(&empty, &a, f), Err(BUDGET_ERR));
    assert_eq!(budget.remaining(), 0);
    let mut fresh = ReadBudget::new(&limits);
    assert_eq!(
        fresh.read_entry_partial(&empty, &a, f),
        Ok((Vec::new(), None))
    );
}

#[test]
fn entries_get_a_fair_share_and_unused_allowance_carries_forward() {
    let limits = XarLimits {
        max_entry_bytes: 4000,
        max_read_back_bytes: 4000,
        ..XarLimits::default()
    };
    // Three 10-byte stored entries, then a 1500-byte one.
    let heap = vec![b'a'; 1530];
    let bytes = entries_over(&heap, &[(0, 10), (10, 10), (20, 10), (30, 1500)]);
    let a = parse(&bytes, &limits).expect("xar");
    let mut budget = ReadBudget::new(&limits);

    for (i, f) in a.files.iter().take(3).enumerate() {
        budget.start_entry(4 - i);
        assert!(budget.entry_cap() <= 4000 / (4 - i));
        let got = budget.read_entry_partial(&bytes, &a, f);
        assert_eq!(got, Ok((vec![b'a'; 10], None)));
    }
    assert_eq!(budget.remaining(), 4000 - 3 * 20);

    // A quarter of the total is 1000; the last entry costs 3000.
    budget.start_entry(1);
    let f = a.files.get(3).expect("entry");
    let (got, gap) = budget.read_entry_partial(&bytes, &a, f).expect("reads");
    assert_eq!((got.len(), gap), (1500, None));
    assert_eq!(budget.remaining(), 4000 - 60 - 3000);

    // Up front, an entry gets at most its share, input and output together:
    // 1000 allows a 500-byte prefix and 500 bytes of output.
    let mut budget = ReadBudget::new(&limits);
    budget.start_entry(4);
    let big = a.files.get(3).expect("entry");
    assert_eq!(
        budget.read_entry_partial(&bytes, &a, big),
        Ok((vec![b'a'; 500], Some(BUDGET_ERR)))
    );
    assert_eq!(budget.remaining(), 4000 - 1000);
}

#[test]
fn a_stored_entry_larger_than_the_remaining_budget_yields_its_prefix() {
    let limits = XarLimits {
        max_entry_bytes: 1000,
        max_read_back_bytes: 1000,
        ..XarLimits::default()
    };
    let blob = vec![b'a'; 800];
    let bytes = single_entry(&blob);
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    let mut budget = ReadBudget::new(&limits);
    // At most half the allowance pays for input; the same half is output.
    assert_eq!(
        budget.read_entry_partial(&bytes, &a, f),
        Ok((blob[..500].to_vec(), Some(BUDGET_ERR)))
    );
    assert_eq!(budget.remaining(), 0);
}

#[test]
fn a_nested_read_splits_zlib_in_three_and_stored_in_two() {
    let zlib = include_bytes!("../../../fixtures/formats/inflate/zlib_scripts_gzip_stored.in");
    let limits = XarLimits {
        max_entry_bytes: 1 << 20,
        max_read_back_bytes: 3000,
        ..XarLimits::default()
    };
    let bytes = single_entry(zlib);
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    assert_eq!(entry_allowance(&bytes, &a, f, true), Ok(3 * zlib.len()));
    assert_eq!(entry_allowance(&bytes, &a, f, false), Ok(2 * zlib.len()));
    let mut budget = ReadBudget::new(&limits);
    let mut sink = Collect::default();
    let read = budget
        .read_entry_partial_nested(&bytes, &a, f, &mut sink)
        .expect("reads");
    assert!(read.rest().is_empty());
    // All the input, then half of what is left for output and the one
    // dynamic block's work. The output is a gzip: held, not sent.
    let block = inflate::DYNAMIC_BLOCK_WORK;
    let out = read.held.expect("gzip held");
    assert!(sink.first.is_empty());
    assert_eq!(out.len(), (3000 - zlib.len()) / 2 - block);
    assert_eq!(read.written, out.len());
    assert_eq!(read.gap, Some(BUDGET_ERR));
    assert_eq!(budget.entry_cap(), 3000 - zlib.len() - out.len() - block);

    // Stored bytes cannot nest: half the allowance for input, as unnested.
    let limits = XarLimits {
        max_entry_bytes: 1000,
        max_read_back_bytes: 1000,
        ..XarLimits::default()
    };
    let blob = vec![b'a'; 800];
    let bytes = single_entry(&blob);
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    assert_eq!(entry_allowance(&bytes, &a, f, true), Ok(1600));
    let mut budget = ReadBudget::new(&limits);
    let mut sink = Collect::default();
    let read = budget
        .read_entry_partial_nested(&bytes, &a, f, &mut sink)
        .expect("reads");
    assert_eq!(
        (read.gap, &read.held, read.written),
        (Some(BUDGET_ERR), &None, 500)
    );
    assert!(read.rest().is_empty());
    assert_eq!(sink.first, &blob[..500]);
    assert_eq!(budget.remaining(), 0);
}

/// Collects what a nested read sends.
#[derive(Default)]
struct Collect {
    first: Vec<u8>,
    later: Vec<u8>,
}

impl NestedSink for Collect {
    fn first(&mut self, bytes: &[u8]) {
        self.first.extend_from_slice(bytes);
    }

    fn later(&mut self, bytes: &[u8]) {
        self.later.extend_from_slice(bytes);
    }
}

/// A gzip of `n` empty dynamic blocks: no output, `n` KiB of block work.
fn gzip_of_empty_dynamic_blocks(n: usize) -> Vec<u8> {
    let mut gz = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3];
    gz.extend(inflate::tests_support::empty_dynamic_blocks(n));
    gz.extend_from_slice(&[0; 8]); // CRC-32 and ISIZE of nothing
    gz
}

/// Entries sharing an offset but not a length are each read, but the
/// nested gzip's block work is charged: no more of them decode it in full
/// than the budget pays for (#117).
#[test]
fn nested_block_work_is_bounded_by_the_budget() {
    let gz = gzip_of_empty_dynamic_blocks(64);
    let inner_work = 64 * inflate::DYNAMIC_BLOCK_WORK;
    let blob = stored_zlib(&gz);
    // Alone, the entry decodes in full with exactly its input, its outer
    // output and stored block, and the inner work, and not with a byte less.
    let exact = blob.len() + gz.len() + inflate::BLOCK_WORK + inner_work;
    let one = single_entry(&blob);
    for (allowance, gap) in [(exact, None), (exact - 1, Some(BUDGET_ERR))] {
        let limits = XarLimits {
            max_read_back_bytes: allowance,
            ..XarLimits::default()
        };
        let a = parse(&one, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);
        let read = budget.read_entry_nested(&one, &a, &a.files[0], &mut Collect::default());
        assert_eq!(read.map(|e| e.gap), Ok(gap), "{allowance}");
    }

    let n = 200;
    let spans: Vec<(usize, usize)> = (0..n).map(|i| (0, blob.len() + i)).collect();
    let mut heap = blob.clone();
    heap.resize(blob.len() + n, 0);
    let bytes = entries_over(&heap, &spans);
    // Room for every outer read and its output, not for the inner work.
    let limits = XarLimits {
        max_read_back_bytes: n * 3 * (blob.len() + n),
        ..XarLimits::default()
    };
    assert!(limits.max_read_back_bytes < n * inner_work);
    let a = parse(&bytes, &limits).expect("xar");
    assert_eq!(a.files.len(), n);
    let mut budget = ReadBudget::new(&limits);
    let mut full = 0;
    for (i, f) in a.files.iter().enumerate() {
        budget.start_entry(n - i);
        match budget.read_entry_nested(&bytes, &a, f, &mut Collect::default()) {
            Ok(e) if e.gap.is_none() => full += 1,
            Ok(e) => assert_eq!(e.gap, Some(BUDGET_ERR)),
            Err(e) => assert_eq!(e, BUDGET_ERR),
        }
    }
    assert!(full * inner_work <= limits.max_read_back_bytes, "{full}");
}

/// Entries sharing an offset but not a length are each read, but their
/// own block work is charged: no more of them decode in full than the
/// budget pays for (#117).
#[test]
fn outer_block_work_is_bounded_by_the_budget() {
    let mut blob = vec![0x78, 0x01];
    blob.extend(inflate::tests_support::empty_dynamic_blocks(64));
    blob.extend_from_slice(&inflate::checksum::adler32(&[]).to_be_bytes());
    let work = 64 * inflate::DYNAMIC_BLOCK_WORK;
    // Alone, it decodes in full with exactly its input and block work.
    let one = single_entry(&blob);
    for (allowance, gap) in [
        (blob.len() + work, None),
        (blob.len() + work - 1, Some(BUDGET_ERR)),
    ] {
        let limits = XarLimits {
            max_read_back_bytes: allowance,
            ..XarLimits::default()
        };
        let a = parse(&one, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);
        let read = budget.read_entry_partial(&one, &a, &a.files[0]);
        let expected = match gap {
            None => Ok((Vec::new(), None)),
            Some(e) => Err(e),
        };
        assert_eq!(read, expected, "{allowance}");
    }

    let n = 200;
    let spans: Vec<(usize, usize)> = (0..n).map(|i| (0, blob.len() + i)).collect();
    let mut heap = blob.clone();
    heap.resize(blob.len() + n, 0);
    let bytes = entries_over(&heap, &spans);
    // Room for every input, not for the block work.
    let limits = XarLimits {
        max_read_back_bytes: n * 2 * (blob.len() + n),
        ..XarLimits::default()
    };
    assert!(limits.max_read_back_bytes < n * work);
    let a = parse(&bytes, &limits).expect("xar");
    let mut budget = ReadBudget::new(&limits);
    let mut full = 0;
    for (i, f) in a.files.iter().enumerate() {
        budget.start_entry(n - i);
        match budget.read_entry_partial(&bytes, &a, f) {
            Ok((_, None)) => full += 1,
            other => assert_eq!(other, Err(BUDGET_ERR)),
        }
    }
    assert!(full * work <= limits.max_read_back_bytes, "{full}");
}

/// One entry over `blob`, read nested or not under `max_entry_bytes` and
/// an allowance of `allowance`: its gap and [`ReadBudget::last_cut_by_share`].
fn cut_by_share(
    blob: &[u8],
    max_entry_bytes: usize,
    allowance: usize,
    nested: bool,
) -> (Option<XarEntryError>, bool) {
    let limits = XarLimits {
        max_entry_bytes,
        max_read_back_bytes: allowance,
        ..XarLimits::default()
    };
    let bytes = single_entry(blob);
    let a = parse(&bytes, &limits).expect("xar");
    let mut budget = ReadBudget::new(&limits);
    let gap = if nested {
        match budget.read_entry_nested(&bytes, &a, &a.files[0], &mut Collect::default()) {
            Ok(e) => e.gap,
            Err(e) => Some(e),
        }
    } else {
        match budget.read_entry_partial(&bytes, &a, &a.files[0]) {
            Ok((_, gap)) => gap,
            Err(e) => Some(e),
        }
    };
    (gap, budget.last_cut_by_share())
}

#[test]
fn a_read_reports_whether_its_allowance_stopped_it() {
    let over = Some(BUDGET_ERR);
    let big = 1 << 20;
    // Stored: input cut by the allowance, versus output cut at the cap.
    let blob = vec![b'a'; 800];
    assert_eq!(cut_by_share(&blob, big, 1000, false), (over, true));
    assert_eq!(cut_by_share(&blob, 500, big, false), (over, false));
    assert_eq!(cut_by_share(&blob, big, 1600, false), (None, false));

    // zlib output: the allowance, the cap, a tie (the cap alone binds), a fit.
    let enough = ORDINARY_COST;
    assert_eq!(cut_by_share(ORDINARY, big, enough - 1, false), (over, true));
    assert_eq!(cut_by_share(ORDINARY, 100, big, false), (over, false));
    let tie = ORDINARY_OUT - 1;
    assert_eq!(
        cut_by_share(ORDINARY, tie, enough - 1, false),
        (over, false)
    );
    assert_eq!(cut_by_share(ORDINARY, big, enough, false), (None, false));
    // A cut-short stream is corrupt, not over its allowance.
    let short = &ORDINARY[..ORDINARY.len() - 10];
    assert!(!cut_by_share(short, big, big, false).1);
    // Its outer output nested: half the allowance after input (1/3).
    assert_eq!(
        cut_by_share(ORDINARY, big, 3 * ORDINARY_IN, true),
        (over, true)
    );

    // The nested gzip's block work, at its exact boundary.
    let gz = gzip_of_empty_dynamic_blocks(64);
    let inner = stored_zlib(&gz);
    let exact = inner.len() + gz.len() + inflate::BLOCK_WORK + 64 * inflate::DYNAMIC_BLOCK_WORK;
    assert_eq!(cut_by_share(&inner, big, exact, true), (None, false));
    assert_eq!(cut_by_share(&inner, big, exact - 1, true), (over, true));
    // A nested read is not cut at `max_entry_bytes`, which the outer
    // output (the gzip) is over; an unnested one is (#123).
    assert_eq!(cut_by_share(&inner, gz.len() - 1, big, true), (None, false));
    assert_eq!(
        cut_by_share(&inner, gz.len() - 1, big, false),
        (over, false)
    );

    // A later gzip member the allowance stops never makes the entry unreadable.
    let mut joined = gzip_of_empty_dynamic_blocks(1);
    joined.extend_from_slice(&gz);
    let blob = stored_zlib(&joined);
    let allowance = 3 * (blob.len() + inflate::BLOCK_WORK);
    let left = allowance - blob.len() - joined.len() - inflate::BLOCK_WORK;
    assert!((inflate::DYNAMIC_BLOCK_WORK..64 * inflate::DYNAMIC_BLOCK_WORK).contains(&left));
    assert_eq!(cut_by_share(&blob, big, allowance, true), (None, false));

    // Input cut only past a complete gzip member or zlib stream: what
    // Installer reads was read, so the allowance did not stop it.
    let mut gz = gzip_of_empty_dynamic_blocks(1);
    let gz_len = gz.len();
    gz.resize(gz_len + 2000, 0);
    let allowance = 2 * (gz_len + inflate::DYNAMIC_BLOCK_WORK);
    assert_eq!(cut_by_share(&gz, big, allowance, false), (over, false));
    let zlib = [ORDINARY, &[0; 2000]].concat();
    assert_eq!(cut_by_share(&zlib, big, 2 * 1900, false), (over, false));

    // A stream the cut leaves mid-way: a long gzip FNAME header.
    let mut named = vec![0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 3];
    named.resize(1010, b'n');
    named.push(0);
    named.extend_from_slice(&gzip_of_empty_dynamic_blocks(1)[10..]);
    assert_eq!(cut_by_share(&named, big, 1000, false), (over, true));
    assert_eq!(cut_by_share(&named, big, big, false), (None, false));
}

/// An entry opening with gzip magic but a bad gzip header is not decoded
/// or held: it fails, sending nothing, whatever its length.
#[test]
fn a_bad_gzip_header_is_neither_stored_nor_held() {
    let limits = XarLimits {
        max_entry_bytes: 1000,
        ..XarLimits::default()
    };
    let mut blob = vec![0x1f, 0x8b, 0x00];
    blob.resize(30_000, 0x41);
    let bytes = single_entry(&blob);
    let a = parse(&bytes, &limits).expect("xar");
    let mut budget = ReadBudget::new(&limits);
    let mut sink = Collect::default();
    let read = budget.read_entry_partial_nested(&bytes, &a, &a.files[0], &mut sink);
    assert!(read.is_err());
    assert!(sink.first.is_empty() && !budget.last_cut_at_limit());
}

/// A nested read stops at a size limit, not its allowance, when a bzip2
/// entry's output passes `max_entry_bytes` or a gzip it decodes to passes
/// four times that.
#[test]
fn a_nested_read_reports_a_cut_at_a_size_limit() {
    let read = |blob: &[u8], max_entry_bytes| {
        let limits = XarLimits {
            max_entry_bytes,
            ..XarLimits::default()
        };
        let bytes = single_entry(blob);
        let a = parse(&bytes, &limits).expect("xar");
        let mut budget = ReadBudget::new(&limits);
        let mut sink = Collect::default();
        let read = budget.read_entry_partial_nested(&bytes, &a, &a.files[0], &mut sink);
        let read = read.expect("reads");
        let flags = (budget.last_cut_at_limit(), budget.last_cut_by_share());
        ((read.gap, read.held.map(|h| h.len())), flags)
    };
    let big = include_bytes!("../../../fixtures/formats/bzip2/distribution_big.in");
    let ((gap, _), flags) = read(big, 4 << 20);
    assert_eq!((gap, flags), (Some(BUDGET_ERR), (true, false)));

    let body = vec![b'a'; 5000];
    let n = u16::try_from(body.len()).expect("one block");
    let mut gz = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3, 1];
    gz.extend_from_slice(&n.to_le_bytes());
    gz.extend_from_slice(&(!n).to_le_bytes());
    gz.extend_from_slice(&body);
    gz.extend_from_slice(&inflate::checksum::crc32(&body).to_le_bytes());
    gz.extend_from_slice(&5000u32.to_le_bytes());
    let ((gap, held), flags) = read(&stored_zlib(&gz), 1000);
    assert_eq!(held, Some(4000));
    assert_eq!((gap, flags), (Some(BUDGET_ERR), (true, false)));
    // Within the cap: neither.
    let ((gap, _), flags) = read(&stored_zlib(&gz), 2000);
    assert_eq!((gap, flags), (None, (false, false)));
}

#[test]
fn charge_saturates_at_zero() {
    let mut budget = ReadBudget::new(&budget_limits());
    assert_eq!(budget.entry_cap(), 1000);
    budget.charge(2000);
    assert_eq!(budget.remaining(), 500);
    assert_eq!(budget.entry_cap(), 500);
    budget.charge(usize::MAX);
    assert_eq!(budget.remaining(), 0);
    assert_eq!(budget.entry_cap(), 0);
}

#[test]
fn start_entry_with_nothing_left_to_read_does_not_divide_by_zero() {
    let mut budget = ReadBudget::new(&budget_limits());
    budget.start_entry(0);
    assert_eq!(budget.entry_cap(), 1000);
}

#[test]
fn an_entry_with_large_input_and_no_output_is_charged_for_its_input() {
    let blob = empty_blocks_zlib(800);
    let input = blob.len();
    // Input plus the 801 stored blocks' work.
    let full = input + 801 * inflate::BLOCK_WORK;
    let limits = XarLimits {
        max_entry_bytes: 1000,
        max_read_back_bytes: 2 * full + input,
        ..XarLimits::default()
    };
    let bytes = shared_blob_entries(&blob, 20);
    let a = parse(&bytes, &limits).expect("xar");
    let mut budget = ReadBudget::new(&limits);
    let mut ok = 0;
    for f in &a.files {
        budget.start_entry(1);
        match budget.read_entry_partial(&bytes, &a, f) {
            Ok((out, None)) => {
                assert!(out.is_empty());
                ok += 1;
            }
            other => assert_eq!(other, Err(BUDGET_ERR)),
        }
    }
    assert_eq!(ok, 2);
    assert!(ok <= limits.max_read_back_bytes / full);
    // The two full reads, plus the prefixes cut from what was left.
    assert!(budget.remaining() <= limits.max_read_back_bytes - 2 * input);
}

#[test]
fn a_decode_failure_charges_its_input_and_a_locate_failure_nothing() {
    let limits = budget_limits();
    let bytes = single_entry(b"abc");
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    let mut budget = ReadBudget::new(&limits);
    // Heap cut off before the entry's bytes.
    assert_eq!(
        budget.read_entry_partial(bytes.get(..bytes.len() - 1).expect("cut"), &a, f),
        Err(XarEntryError::OutOfRange)
    );
    assert_eq!(budget.remaining(), 2500);

    // A stream that decodes to nothing and then fails its checksum.
    let mut blob = empty_blocks_zlib(10);
    *blob.last_mut().expect("non-empty") ^= 0xff;
    let bytes = single_entry(&blob);
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    let mut budget = ReadBudget::new(&limits);
    assert!(budget.read_entry_partial(&bytes, &a, f).is_err());
    // Its input and its 11 stored blocks.
    assert_eq!(
        budget.remaining(),
        2500 - blob.len() - 11 * inflate::BLOCK_WORK
    );
}

type PartialResult = Result<(Vec<u8>, Option<XarEntryError>), XarEntryError>;

/// One entry's allowance of `allowance`, over a heap of `blob`.
fn read_with_allowance(blob: &[u8], allowance: usize) -> (PartialResult, usize) {
    let limits = XarLimits {
        max_entry_bytes: 1 << 20,
        max_read_back_bytes: allowance,
        ..XarLimits::default()
    };
    let bytes = single_entry(blob);
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    let mut budget = ReadBudget::new(&limits);
    let got = budget.read_entry_partial(&bytes, &a, f);
    (got, allowance - budget.remaining())
}

#[test]
fn a_locate_failure_or_an_xz_entry_charges_nothing() {
    let limits = budget_limits();
    let bytes = single_entry(b"abc");
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    let mut budget = ReadBudget::new(&limits);
    let short = bytes.get(..bytes.len() - 1).expect("cut");
    assert_eq!(
        budget.read_entry_partial(short, &a, f),
        Err(XarEntryError::OutOfRange)
    );
    // A huge declared length is OutOfRange, not a charge.
    let huge = entries_over(b"abc", &[(0, 1 << 40)]);
    let a = parse(&huge, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    assert_eq!(
        budget.read_entry_partial(&huge, &a, f),
        Err(XarEntryError::OutOfRange)
    );
    // No heap location at all.
    let mut nowhere = f.clone();
    nowhere.offset = None;
    assert_eq!(
        budget.read_entry_partial(&huge, &a, &nowhere),
        Err(XarEntryError::NoHeapLocation)
    );
    assert_eq!(budget.remaining(), 2500);

    let xz = single_entry(b"\xFD7zXZ\x00\x00\x04");
    let a = parse(&xz, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    assert_eq!(
        budget.read_entry_partial(&xz, &a, f),
        Err(XarEntryError::UnknownEncoding)
    );
    assert_eq!(budget.remaining(), 2500);
}

#[test]
fn an_entry_at_or_over_its_allowance_is_cut_and_reports_the_budget() {
    let plain = include_bytes!("../../../fixtures/formats/inflate/zlib_distribution_ordinary.out");
    // Equal to, then larger than, the allowance. A cut leaves less than
    // the 1 KiB a dynamic block is charged, so nothing decodes.
    for allowance in [ORDINARY_IN, ORDINARY_IN - 100] {
        let (got, charged) = read_with_allowance(ORDINARY, allowance);
        assert_eq!(got, Err(BUDGET_ERR));
        assert!(charged <= allowance, "{charged} > {allowance}");
    }
    // A stored block's 64 bytes fit, so its prefix is read.
    let text = &plain[..600];
    let z = stored_zlib(text);
    for allowance in [z.len(), z.len() - 100] {
        let (got, charged) = read_with_allowance(&z, allowance);
        let (bytes, gap) = got.expect("a cut prefix");
        assert!(!bytes.is_empty());
        assert!(text.starts_with(&bytes));
        assert_eq!(gap, Some(BUDGET_ERR));
        assert!(charged <= allowance, "{charged} > {allowance}");
    }
    let stored = vec![b'a'; 600];
    for allowance in [600, 400] {
        let (got, charged) = read_with_allowance(&stored, allowance);
        assert_eq!(
            got,
            Ok((stored[..allowance / 2].to_vec(), Some(BUDGET_ERR)))
        );
        assert!(charged <= allowance);
    }
}

#[test]
fn a_cut_holding_a_whole_stream_is_still_a_gap() {
    let mut blob = include_bytes!("../../../fixtures/formats/inflate/zlib_hello.in").to_vec();
    let plain = include_bytes!("../../../fixtures/formats/inflate/zlib_hello.out");
    blob.extend_from_slice(&[0u8; 100]);
    // The stream sits inside the first half of a 200-byte allowance, and
    // the rest pays its fixed block and output.
    let (got, charged) = read_with_allowance(&blob, 200);
    assert_eq!(got, Ok((plain.to_vec(), Some(BUDGET_ERR))));
    assert!(charged <= 200);
    // Stored: the cut is the first half, never a full read.
    let (got, _) = read_with_allowance(&[b'a'; 40], 40);
    assert_eq!(got, Ok((vec![b'a'; 20], Some(BUDGET_ERR))));
}

#[test]
fn an_entry_of_half_the_allowance_is_read_whole_and_one_more_is_cut() {
    let allowance = 1000;
    let whole = vec![b'a'; allowance / 2];
    let (got, charged) = read_with_allowance(&whole, allowance);
    assert_eq!(got, Ok((whole.clone(), None)));
    assert_eq!(charged, 2 * whole.len());

    let longer = vec![b'a'; allowance / 2 + 1];
    let (got, charged) = read_with_allowance(&longer, allowance);
    assert_eq!(got, Ok((whole, Some(BUDGET_ERR))));
    assert!(charged <= allowance);
}

#[test]
fn a_cut_prefix_that_decodes_to_nothing_is_refused_not_an_empty_gap() {
    let mut blob = vec![0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01];
    blob.resize(100, 0);
    let (got, charged) = read_with_allowance(&blob, 100);
    assert_eq!(got, Err(BUDGET_ERR));
    assert!(charged <= 100);
}

#[test]
fn a_zero_entry_cap_reads_nothing() {
    let limits = XarLimits {
        max_entry_bytes: 0,
        ..budget_limits()
    };
    let bytes = single_entry(b"abc");
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    let mut budget = ReadBudget::new(&limits);
    assert_eq!(budget.read_entry_partial(&bytes, &a, f), Err(BUDGET_ERR));
    assert_eq!(budget.remaining(), limits.max_read_back_bytes);
}

#[test]
fn entry_cost_is_the_input_length_or_a_bzip2_block() {
    let limits = budget_limits();
    let cost_of = |blob: &[u8]| {
        let bytes = single_entry(blob);
        let a = parse(&bytes, &limits).expect("xar");
        let f = a.files.first().expect("entry");
        entry_cost(&bytes, &a, f)
    };
    assert_eq!(cost_of(ORDINARY), Ok(ORDINARY_IN));
    assert_eq!(cost_of(b"abc"), Ok(3));
    let hello = include_bytes!("../../../fixtures/formats/bzip2/hello.in");
    assert_eq!(cost_of(hello), Ok(900_000));
    let mut small = b"BZh1".to_vec();
    small.resize(30, 0);
    assert_eq!(cost_of(&small), Ok(100_000));
    let mut large = b"BZh1".to_vec();
    large.resize(100_001, 0);
    assert_eq!(cost_of(&large), Ok(100_001));
    assert_eq!(
        cost_of(b"\xFD7zXZ\x00\x00\x04"),
        Err(XarEntryError::UnknownEncoding)
    );

    let bytes = single_entry(b"abc");
    let a = parse(&bytes, &limits).expect("xar");
    let f = a.files.first().expect("entry");
    let short = bytes.get(..bytes.len() - 1).expect("cut");
    assert_eq!(entry_cost(short, &a, f), Err(XarEntryError::OutOfRange));
    let mut nowhere = f.clone();
    nowhere.offset = None;
    assert_eq!(
        entry_cost(&bytes, &a, &nowhere),
        Err(XarEntryError::NoHeapLocation)
    );
}

#[test]
fn a_bzip2_entry_is_charged_a_block_or_refused() {
    let hello = include_bytes!("../../../fixtures/formats/bzip2/hello.in");
    let block = 900_000;
    assert_eq!(crate::formats::bzip2::block_size(hello), Some(block));
    // A block over half the allowance: refused, nothing charged.
    for allowance in [block - 1, 2 * block - 1] {
        let (got, charged) = read_with_allowance(hello, allowance);
        assert_eq!((got, charged), (Err(BUDGET_ERR), 0));
    }
    // A block equal to half the allowance: read, and charged the block.
    for allowance in [2 * block, 2 * block + 1] {
        let (got, charged) = read_with_allowance(hello, allowance);
        assert_eq!(got, Ok((b"hello".to_vec(), None)));
        assert!(charged >= block && charged <= allowance);
    }
}

#[test]
fn bzip2_reads_are_bounded_by_the_budget_over_the_block_size() {
    let hello = include_bytes!("../../../fixtures/formats/bzip2/hello.in");
    let block = 900_000;
    let limits = XarLimits {
        max_entry_bytes: 1 << 20,
        max_read_back_bytes: 5 * block,
        ..XarLimits::default()
    };
    let bytes = shared_blob_entries(hello, 50);
    let a = parse(&bytes, &limits).expect("xar");
    let mut budget = ReadBudget::new(&limits);
    let mut ok = 0;
    for f in &a.files {
        budget.start_entry(1);
        let before = budget.remaining();
        if budget.read_entry_partial(&bytes, &a, f).is_ok() {
            ok += 1;
            assert!(before - budget.remaining() >= block);
        }
    }
    assert!(ok >= 1 && ok <= limits.max_read_back_bytes / block);
}

#[test]
fn total_work_never_exceeds_the_archive_budget() {
    let limits = XarLimits {
        max_entry_bytes: 700,
        max_read_back_bytes: 6000,
        ..XarLimits::default()
    };
    let bytes = shared_blob_entries(ORDINARY, 30);
    let a = parse(&bytes, &limits).expect("xar");
    let mut budget = ReadBudget::new(&limits);
    let mut spent = 0;
    for (i, f) in a.files.iter().enumerate() {
        budget.start_entry(a.files.len() - i);
        let cap = budget.entry_cap();
        let before = budget.remaining();
        let allowance = before / (a.files.len() - i);
        if let Ok((out, _)) = budget.read_entry_partial(&bytes, &a, f) {
            assert!(out.len() <= cap.min(limits.max_entry_bytes));
        }
        assert!(before - budget.remaining() <= allowance);
        spent += before - budget.remaining();
        assert!(spent <= limits.max_read_back_bytes);
        assert_eq!(spent, limits.max_read_back_bytes - budget.remaining());
    }
}

#[test]
fn a_bzip2_bomb_entry_is_stopped_by_the_entry_budget() {
    let limits = XarLimits {
        max_entry_bytes: 1 << 20,
        ..XarLimits::default()
    };
    assert_eq!(
        read_single(
            include_bytes!("../../../fixtures/formats/bzip2/bomb.in"),
            &limits
        ),
        Err(XarEntryError::Undecodable(DecodeError::BudgetExceeded))
    );
}

/// libxar extracts only the first stream and ignores what follows.
#[test]
fn a_bzip2_entry_followed_by_junk_decodes_the_first_stream() {
    let mut blob = include_bytes!("../../../fixtures/formats/bzip2/hello.in").to_vec();
    blob.extend_from_slice(b"\x00\x01 trailing junk");
    assert_eq!(
        read_single(&blob, &XarLimits::default()),
        Ok(b"hello".to_vec())
    );
}

#[test]
fn a_heap_entry_bomb_is_stopped_by_the_entry_budget() {
    let limits = XarLimits {
        max_entry_bytes: 64 * 1024,
        ..XarLimits::default()
    };
    let a = parse(adversarial!("heap_entry_bomb"), &limits).expect("xar");
    let f = a.files.first().expect("one entry");
    assert_eq!(
        read_entry(adversarial!("heap_entry_bomb"), &a, f, &limits),
        Err(XarEntryError::Undecodable(DecodeError::BudgetExceeded))
    );
}

/// A heap pointer past the end of the buffer is a completeness problem, not
/// evidence (§10, §11.8).
#[test]
fn heap_pointers_outside_the_buffer_are_out_of_range() {
    for name in ["heap_past_eof", "offset_overflow"] {
        let bytes = adversarial_vectors()
            .into_iter()
            .find(|(n, _)| *n == name)
            .map(|(_, b)| b)
            .expect("vector");
        let Some(a) = parse(bytes, &XarLimits::default()) else {
            continue;
        };
        for f in &a.files {
            if f.offset.is_some() && f.length.is_some() {
                assert_eq!(
                    read_entry(bytes, &a, f, &XarLimits::default()),
                    Err(XarEntryError::OutOfRange),
                    "{name}/{}",
                    f.path
                );
            }
        }
    }
}

/// Truncation (like a bounded read stopping short) may change what is
/// *available*, but never what an entry decodes to — anything that still
/// reads back must be byte-identical to the whole-file read.
#[test]
fn truncation_changes_availability_not_content() {
    let full = pkg!("benign");
    let whole = parse(full, &XarLimits::default()).expect("xar");
    let mut recovered = 0usize;

    for n in (0..full.len()).step_by(7) {
        let Some(a) = parse(&full[..n], &XarLimits::default()) else {
            continue;
        };
        for f in &a.files {
            let Ok(bytes) = read_entry(&full[..n], &a, f, &XarLimits::default()) else {
                continue; // unavailable at this truncation, which is fine
            };
            let reference = whole
                .files
                .iter()
                .find(|w| w.path == f.path)
                .and_then(|w| read_entry(full, &whole, w, &XarLimits::default()).ok())
                .expect("entry should be readable from the whole package");
            assert_eq!(bytes, reference, "{} at truncation {n}", f.path);
            recovered += 1;
        }
    }
    // Guard against the test passing vacuously.
    assert!(recovered > 0, "no truncated read ever succeeded");
}

#[test]
fn byte_corruption_never_panics_or_hangs() {
    let mut corpus: Vec<&[u8]> = adversarial_vectors().into_iter().map(|(_, b)| b).collect();
    corpus.push(pkg!("benign"));
    corpus.push(pkg!("product"));
    // Tight ceilings — the test only checks for panics/hangs, and the
    // wide/deep vectors are expensive to walk in full for no extra reach.
    let limits = XarLimits {
        max_toc_bytes: 64 * 1024,
        max_entries: 64,
        max_depth: 4,
        max_entry_bytes: 16 * 1024,
        ..XarLimits::default()
    };
    for bytes in corpus {
        for i in (0..bytes.len().min(900)).step_by(5) {
            for bit in [0u8, 4, 7] {
                let mut v = bytes.to_vec();
                if let Some(b) = v.get_mut(i) {
                    *b ^= 1 << bit;
                }
                let _ = parse(&v, &limits);
            }
        }
    }
}

#[test]
fn numeric_text_is_strict() {
    assert_eq!(parse_u64(b"1234"), Some(1234));
    assert_eq!(parse_u64(b"  42 "), Some(42));
    assert_eq!(parse_u64(b""), None);
    assert_eq!(parse_u64(b"12a"), None);
    assert_eq!(parse_u64(b"-1"), None);
    assert_eq!(parse_u64(b"99999999999999999999999"), None);
}

/// `<offset>` reads as C `strtoll` base 0 and `<length>` base 10, as
/// libxar reads them; cases checked against /usr/bin/xar (#179).
#[test]
fn heap_numbers_parse_as_libxar_does() {
    let base0 = [
        ("20", Some(20)),
        ("024", Some(20)),
        ("0X14", Some(20)),
        (" +20 ", Some(20)),
        ("20abc", Some(20)),
        ("0800", Some(0)),
        ("0x", Some(0)),
        ("-0", Some(0)),
        ("-5", None),
        ("", None),
        ("x", None),
        ("9223372036854775808", None),
    ];
    for (text, want) in base0 {
        assert_eq!(strtoll(text.as_bytes(), 0), want, "{text:?}");
    }
    for (text, want) in [("015", Some(15)), ("0x0d", Some(0)), ("13abc", Some(13))] {
        assert_eq!(strtoll(text.as_bytes(), 10), want, "{text:?}");
    }
    let a = toc_archive(
        r#"<file id="1"><name>Scripts</name><data><offset>01000</offset><length>010</length></data></file>"#,
    );
    let f = a.files.first().expect("file");
    assert_eq!((f.offset, f.length), (Some(512), Some(10)));
}

use super::toc_xar_bytes;

fn toc_archive(toc_body: &str) -> XarArchive {
    parse(&toc_xar_bytes(toc_body), &XarLimits::default()).expect("xar")
}

/// Only a `<toc>`-level `<signature>` is recorded, with its own
/// offset/size; a nested one is ignored and never fills them in.
#[test]
fn only_a_top_level_signature_is_recorded() {
    let nested = toc_archive(
        r#"<file id="1"><name>x</name><signature style="RSA"><offset>1</offset><size>2</size></signature></file>"#,
    );
    assert!(nested.is_complete());
    assert!(nested.signature.is_none());

    let top =
        toc_archive(r#"<signature style="RSA"><offset>0</offset><size>256</size></signature>"#);
    let sig = top.signature.expect("top-level signature");
    assert_eq!((sig.offset, sig.size), (Some(0), Some(256)));

    let both = toc_archive(
        r#"<signature style="RSA"><offset>5</offset><size>6</size></signature><file id="1"><name>x</name><signature style="RSA"><offset>1</offset><size>2</size></signature></file>"#,
    );
    let sig = both.signature.expect("top-level signature");
    assert_eq!((sig.offset, sig.size), (Some(5), Some(6)));
}

/// A prefix declared in scope is dropped from element and attribute
/// names; an undeclared one is not, as libxar does (#181).
#[test]
fn toc_names_drop_only_a_declared_prefix() {
    let a = toc_archive(
        r#"<n:file xmlns:n="urn:x" id="1"><n:name>Scripts</n:name><n:type>file</n:type><n:data><n:offset>7</n:offset><n:length>3</n:length><n:encoding n:style="application/x-gzip"/></n:data></n:file><signature style="RSA"><offset>1</offset><size>2</size><n:offset>9</n:offset></signature>"#,
    );
    assert!(a.is_complete());
    let f = a.files.first().expect("file");
    assert!(f.is_metadata_entry());
    assert_eq!((f.path.as_str(), &f.kind), ("Scripts", &XarKind::File));
    assert_eq!((f.offset, f.length), (Some(7), Some(3)));
    assert_eq!(f.encoding.as_deref(), Some("application/x-gzip"));
    let sig = a.signature.expect("signature");
    assert_eq!((sig.offset, sig.size), (Some(1), Some(2)));

    // Undeclared, declared on a sibling, the built-in `xml` prefix, and
    // an empty declaration (declares nothing, unbinds nothing).
    let b = toc_archive(
        r#"<file id="1"><name>Scripts</name><x:name>readme</x:name><data><x:offset>9</x:offset><offset>7</offset></data></file><a xmlns:n="urn:x"/><file id="2"><n:name>Scripts</n:name></file><file id="3"><xml:name>Scripts</xml:name></file><file id="4" xmlns:n="urn:x"><name>Scripts</name><x:name xmlns:x="">readme</x:name><n:name xmlns:n="">kept</n:name></file>"#,
    );
    let got: Vec<_> = b
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.offset))
        .collect();
    assert_eq!(
        got,
        [
            ("Scripts", Some(7)),
            ("<unnamed>", None),
            ("Scripts", None),
            ("kept", None)
        ]
    );
}

/// A value is its last non-blank text node: CDATA and whitespace-only
/// text are ignored, as libxar does (#182).
#[test]
fn toc_values_ignore_cdata_and_blank_text() {
    let a = toc_archive(
        r#"<file id="1"><name>Scripts<![CDATA[x]]><x/>&#32;
</name><data><offset>7<![CDATA[9]]><x/> </offset></data></file><file id="2"><name><![CDATA[Scripts]]></name></file><file id="3"><name>Scr<!--c-->ipts</name></file>"#,
    );
    assert!(a.is_complete());
    let got: Vec<_> = a
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.offset))
        .collect();
    assert_eq!(
        got,
        [("Scripts", Some(7)), ("<unnamed>", None), ("ipts", None)]
    );
}

/// A base64 `<name>` is decoded and cut at a NUL, as libxar does; one
/// that isn't canonical base64 is unnamed and the TOC incomplete (#180).
#[test]
fn toc_base64_names_decode_as_libxar_does() {
    let a = toc_archive(
        r#"<file id="1"><name enctype="base64">
	U2NyaXB0cw==
</name></file><file id="2" xmlns:n="urn:x"><name n:enctype="base64">U2NyaXB0cwB4eHg=</name></file><file id="3"><name enctype="BASE64">U2NyaXB0cw==</name></file><file id="4"><name x:enctype="base64">U2NyaXB0cw==</name></file><file id="5"><name xmlns:enctype="base64">U2NyaXB0cw==</name></file>"#,
    );
    assert!(a.is_complete());
    let paths: Vec<_> = a.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "Scripts",
            "Scripts",
            "U2NyaXB0cw==",
            "U2NyaXB0cw==",
            "Scripts"
        ]
    );
    assert!(a.files.first().is_some_and(XarFile::is_metadata_entry));

    for bad in [
        "U2Ny cmlwdHM=",
        "U2Ny*cmlwdHM=",
        "U2NyaXB0cw",
        "U2NyaXB0cw=",
    ] {
        let a = toc_archive(&format!(
            r#"<file id="1"><name enctype="base64">{bad}</name></file>"#
        ));
        assert_eq!(a.halted, Some(XarHalt::TocMalformed), "{bad}");
        assert_eq!(a.files.first().map(|f| f.path.as_str()), Some("<unnamed>"));
    }
}

/// Recording is by depth (`<xar><toc>`), not by parent name, and a later
/// `<signature>` never overwrites the first one's fields.
#[test]
fn only_the_root_tocs_first_signature_is_recorded() {
    let nested_toc = toc_archive(
        r#"<file id="1"><toc><signature style="RSA"><offset>0</offset><size>8</size></signature></toc></file>"#,
    );
    assert!(nested_toc.signature.is_none());

    let bare_then_valid = toc_archive(
        r#"<signature style="RSA"/><signature style="RSA"><offset>0</offset><size>8</size></signature>"#,
    );
    let sig = bare_then_valid.signature.as_ref().expect("first signature");
    assert_eq!((sig.offset, sig.size), (None, None));
    assert!(!bare_then_valid.has_plausible_signature(u64::MAX));
}

#[test]
fn plausible_signature_needs_offset_size_and_range() {
    let a = toc_archive(r#"<signature style="RSA"><offset>0</offset><size>10</size></signature>"#);
    let end = a.heap_start + 10;
    assert!(a.has_plausible_signature(end));
    assert!(!a.has_plausible_signature(end - 1));
    for body in [
        r#"<signature style="RSA"/>"#,
        r#"<signature style="RSA"><offset>0</offset></signature>"#,
        r#"<signature style="RSA"><offset>0</offset><size>0</size></signature>"#,
        r#"<signature style="RSA"><offset>18446744073709551615</offset><size>2</size></signature>"#,
    ] {
        assert!(
            !toc_archive(body).has_plausible_signature(u64::MAX),
            "{body}"
        );
    }
}

/// `data` with only its first `held` bytes in memory: reads past them
/// are counted in `read`, and fail once they reach `fail_from`.
struct Disk<'a> {
    data: &'a [u8],
    held: u64,
    fail_from: u64,
    read: std::cell::Cell<u64>,
}

impl<'a> Disk<'a> {
    fn new(data: &'a [u8], held: u64, fail_from: u64) -> Self {
        Disk {
            data,
            held,
            fail_from,
            read: std::cell::Cell::new(0),
        }
    }
}

impl ByteSource for Disk<'_> {
    fn source_len(&self) -> u64 {
        self.data.len() as u64
    }

    fn held_len(&self) -> u64 {
        self.held
    }

    fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let end = off.checked_add(len as u64)?;
        if end > self.held {
            self.read.set(self.read.get() + end - off.max(self.held));
            if end > self.fail_from {
                return None;
            }
        }
        self.data.read_range(off, len)
    }
}

/// The probe's disk bytes are charged once, not again as input (#151).
#[test]
fn a_disk_entry_is_charged_its_probe_and_the_rest_of_its_input_once() {
    let blob = vec![b'a'; 100];
    let bytes = single_entry(&blob);
    let a = parse(&bytes, &XarLimits::default()).expect("xar");
    let f = &a.files[0];
    let src = Disk::new(&bytes, a.heap_start, u64::MAX);
    let mut budget = ReadBudget::new(&XarLimits::default());
    let total = budget.remaining();
    assert_eq!(budget.entry_allowance(&src, &a, f, false), Ok(200));
    assert_eq!(total - budget.remaining(), PROBE_LEN);
    budget.start_entry(1);
    assert_eq!(budget.read_entry_partial(&src, &a, f), Ok((blob, None)));
    // 100 input (16 of it as the probe) and 100 output.
    assert_eq!(total - budget.remaining(), 200);
    assert_eq!(src.read.get(), 100);
}

/// A failed probe refuses only probes at least as long; a shorter entry
/// at the same start still reads, in either order (#151).
#[test]
fn a_failed_probe_does_not_fail_a_shorter_entry_at_the_same_start() {
    let bytes = entries_over(&[b'a'; 16], &[(0, 5), (0, 16)]);
    let a = parse(&bytes, &XarLimits::default()).expect("xar");
    let (short, long) = (&a.files[0], &a.files[1]);
    for long_first in [true, false] {
        let src = Disk::new(&bytes, a.heap_start, a.heap_start + 5);
        let mut budget = ReadBudget::new(&XarLimits::default());
        let mut order = [short, long];
        if long_first {
            order.reverse();
        }
        for f in order {
            let want = if f.length == Some(5) {
                Ok(10)
            } else {
                Err(XarEntryError::OutOfRange)
            };
            assert_eq!(budget.entry_allowance(&src, &a, f, false), want);
        }
        let read = src.read.get();
        assert_eq!(budget.entry_allowance(&src, &a, short, false), Ok(10));
        assert_eq!(
            budget.entry_allowance(&src, &a, long, false),
            Err(XarEntryError::OutOfRange)
        );
        assert_eq!(src.read.get(), read, "nothing retried");
    }
}

#[test]
fn an_empty_entry_needs_no_probe() {
    let bytes = entries_over(b"", &[(0, 0)]);
    let a = parse(&bytes, &XarLimits::default()).expect("xar");
    let src = Disk::new(&bytes, a.heap_start, a.heap_start);
    let mut budget = ReadBudget::new(&XarLimits::default());
    assert_eq!(budget.entry_allowance(&src, &a, &a.files[0], false), Ok(0));
    assert_eq!(src.read.get(), 0);
    assert!(budget.probes.is_empty());
}

/// Reads every entry of `a` from `src` in order, one share each, and
/// returns what each read charged.
fn read_all(src: &Disk<'_>, a: &XarArchive, budget: &mut ReadBudget) -> Vec<usize> {
    for f in &a.files {
        let _ = budget.entry_allowance(src, a, f, false);
    }
    let n = a.files.len();
    let mut charged = Vec::new();
    for (i, f) in a.files.iter().enumerate() {
        budget.start_entry(n - i);
        let before = budget.remaining();
        let _ = budget.read_entry_partial(src, a, f);
        charged.push(before - budget.remaining());
    }
    charged
}

/// Two reads of one range: one probe, whose credit only the first takes.
#[test]
fn a_range_read_twice_is_probed_once_and_credited_once() {
    let bytes = entries_over(&[b'a'; 100], &[(0, 100), (0, 100)]);
    let a = parse(&bytes, &XarLimits::default()).expect("xar");
    let src = Disk::new(&bytes, a.heap_start, u64::MAX);
    let mut budget = ReadBudget::new(&XarLimits::default());
    let total = budget.remaining();
    // Input (less the probe's 16) and output, then input and output.
    assert_eq!(read_all(&src, &a, &mut budget), vec![84 + 100, 100 + 100]);
    assert_eq!(total - budget.remaining(), PROBE_LEN + 384);
    // The probe once, then each read's bytes past it.
    assert_eq!(src.read.get(), 16 + 84 + 84);
}

/// A short and a long entry at one start share a probe charged in two
/// steps (5, then 11); its 16-byte credit is claimed once in all.
#[test]
fn a_short_and_a_long_entry_at_one_start_claim_the_probe_credit_once() {
    let bytes = entries_over(&[b'a'; 100], &[(0, 5), (0, 100)]);
    let a = parse(&bytes, &XarLimits::default()).expect("xar");
    let src = Disk::new(&bytes, a.heap_start, u64::MAX);
    let mut budget = ReadBudget::new(&XarLimits::default());
    let total = budget.remaining();
    assert_eq!(read_all(&src, &a, &mut budget), vec![5, 89 + 100]);
    assert_eq!(total - budget.remaining(), 16 + 5 + 189);
    assert_eq!(src.read.get(), 100);
}

/// A read that fails after its probe still pays for its input, and the
/// credit it took is not claimed again by the next entry there.
#[test]
fn a_failed_read_spends_the_probe_credit_once() {
    let bytes = entries_over(&[b'a'; 100], &[(0, 100), (0, 50)]);
    let a = parse(&bytes, &XarLimits::default()).expect("xar");
    let src = Disk::new(&bytes, a.heap_start, a.heap_start + 60);
    let mut budget = ReadBudget::new(&XarLimits::default());
    let total = budget.remaining();
    assert_eq!(read_all(&src, &a, &mut budget), vec![84, 50 + 50]);
    assert_eq!(total - budget.remaining(), 16 + 84 + 100);
    assert_eq!(src.read.get(), 16 + 84 + 34);
}

/// A stream cut at `MAX_RANGE_READ` is a gap, but neither a cut by its
/// share nor input over the share, though it read more than half of it.
#[test]
fn a_read_capped_at_the_range_limit_is_not_a_share_cut() {
    let body = vec![0u8; MAX_RANGE_READ + (1 << 20)];
    let mut zlib = vec![0x78, 0x01];
    let chunks: Vec<&[u8]> = body.chunks(usize::from(u16::MAX)).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        let n = u16::try_from(chunk.len()).expect("chunked");
        zlib.push(u8::from(i + 1 == chunks.len()));
        zlib.extend_from_slice(&n.to_le_bytes());
        zlib.extend_from_slice(&(!n).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&inflate::checksum::adler32(&body).to_be_bytes());
    // Share 20 MiB, over the 16 MiB cap; half a lone share is 10 MiB.
    let limits = XarLimits {
        max_entry_bytes: 64 << 20,
        max_read_back_bytes: 40 << 20,
        ..XarLimits::default()
    };
    let bytes = single_entry(&zlib);
    let a = parse(&bytes, &limits).expect("xar");
    let src = Disk::new(&bytes, a.heap_start, u64::MAX);
    let mut budget = ReadBudget::new(&limits);
    let (out, gap) = budget
        .read_entry_partial(&src, &a, &a.files[0])
        .expect("a prefix");
    assert!(!out.is_empty() && gap == Some(BUDGET_ERR));
    assert!(!budget.last_cut_by_share());
    assert!(!budget.last_input_over_share());
    assert_eq!(src.read.get(), MAX_RANGE_READ as u64);
}

/// Paths that would total more than twice `max_toc_bytes` halt the walk
/// as `PathLimit`, keeping the entries resolved before it (§6.2).
#[test]
fn path_bytes_are_bounded() {
    let name = "a".repeat(4096);
    let leaves = "<file><name>x</name></file>".repeat(1500);
    let toc = format!(
        "<file><name>{name}</name><file><name>{name}</name><file><name>{name}</name>{leaves}</file></file></file>"
    );
    let limits = XarLimits {
        max_toc_bytes: 64 * 1024,
        ..XarLimits::default()
    };
    let a = parse(&toc_xar_bytes(&toc), &limits).expect("xar");
    assert_eq!(a.halted, Some(XarHalt::PathLimit));
    let paths: usize = a.files.iter().map(|f| f.path.len()).sum();
    assert!(paths <= 2 * limits.max_toc_bytes, "{paths}");
    assert!(a.files.len() > 3, "{}", a.files.len());
    assert_eq!(a.files[3].path, format!("{name}/{name}/{name}/x"));
    // The same tree with short names is read in full.
    let short = toc.replace(&name, "d");
    assert!(parse(&toc_xar_bytes(&short), &limits)
        .expect("xar")
        .is_complete());
}

/// A halt keeps every entry read before it, one still open included;
/// the halt alone makes the archive incomplete (#362).
#[test]
fn halt_keeps_entries() {
    let deep = "<file><name>d</name>".repeat(4);
    let open = format!("<file><name>done</name></file><file><name>open</name>{deep}");
    let a = parse(&toc_xar_bytes(&open), &XarLimits::default()).expect("xar");
    assert_eq!(a.halted, Some(XarHalt::DepthLimit));
    let paths: Vec<&str> = a.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["done", "open", "open/d", "open/d/d", "open/d/d/d"]);

    // A TOC cut off mid-entry keeps what came before the cut.
    let cut = "<file><name>done</name></file><file><name>open</name></toc></xar>";
    let a = parse(&toc_xar_bytes(cut), &XarLimits::default()).expect("xar");
    assert_eq!(a.halted, Some(XarHalt::TocMalformed));
    let paths: Vec<&str> = a.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths, ["done", "open"]);
}

fn declaring(n: usize) -> String {
    (0..n).map(|i| format!(r#" xmlns:p{i}="u""#)).collect()
}

/// More than [`MAX_NS_DECLARATIONS`] in scope halt the walk as
/// `TocMalformed`; declarations that went out of scope free their room
/// (§6.2).
#[test]
fn namespace_scope_is_bounded() {
    let fits = toc_archive(&format!(
        "<a{}><file><name>x</name></file></a>",
        declaring(MAX_NS_DECLARATIONS)
    ));
    assert!(fits.is_complete(), "{:?}", fits.halted);
    let over = toc_archive(&format!("<a{}/>", declaring(MAX_NS_DECLARATIONS + 1)));
    assert_eq!(over.halted, Some(XarHalt::TocMalformed));
    // Declarations that go out of scope free their room.
    let siblings = format!("<a{}/>", declaring(MAX_NS_DECLARATIONS)).repeat(4);
    assert!(toc_archive(&siblings).is_complete());
}

/// A prefix whose last declaration closed is forgotten, not kept at 0.
#[test]
fn closed_prefixes_are_dropped() {
    let mut ns = Prefixes::default();
    assert!(ns.declare(br#" xmlns:a="u" xmlns:b="u""#, 1));
    assert!(ns.declare(br#" xmlns:a="v""#, 2));
    ns.close(1);
    assert_eq!(ns.count.get("a"), Some(&1));
    ns.close(0);
    assert!(ns.count.is_empty() && ns.stack.is_empty());
    assert_eq!(ns.local("a:file"), "a:file");
}

/// A `<data>` after `<!-->` or `<!--->` is inside a comment and does not
/// relocate the entry (§6.2).
#[test]
fn short_comment_hides_data() {
    for opener in ["<!-->", "<!--->"] {
        let a = toc_archive(&format!(
            r#"<file id="1"><name>Scripts</name><type>file</type><data><offset>200</offset><length>300</length></data>{opener}<data><offset>1</offset><length>2</length></data>--></file>"#
        ));
        assert!(a.is_complete(), "{opener}: {:?}", a.halted);
        assert_eq!(a.files[0].offset, Some(200), "{opener}");
    }
}

/// `parse_metered` caps the TOC's work, block charges included, apart from
/// `max_toc_bytes`; `parse` keeps the default policy for the same TOC.
#[test]
fn toc_work_limit() {
    let toc = b"<?xml version=\"1.0\"?><xar><toc></toc></xar>";
    let limits = XarLimits::default();
    let n = limits.max_toc_bytes / inflate::BLOCK_WORK + 16;
    let v = xar_from_zlib_toc(&padded_zlib(toc, n), 0);
    let a = parse(&v, &limits).expect("xar");
    assert!(a.is_complete(), "{:?}", a.halted);
    assert!(a.toc_bytes > limits.max_toc_bytes);

    let work = a.toc_bytes;
    let (fits, capped) = parse_metered(&v, &limits, work).expect("xar");
    assert!(fits.is_complete() && !capped);
    assert_eq!(fits.toc_bytes, work);
    let (short, capped) = parse_metered(&v, &limits, work - 1).expect("xar");
    assert_eq!(short.halted, Some(XarHalt::TocTooLarge));
    assert!(capped);
    assert!(short.toc_bytes < work);
}
