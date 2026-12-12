use super::*;

#[test]
fn entities_decode() {
    assert_eq!(decode_entities(b"a&amp;b"), "a&b");
    assert_eq!(decode_entities(b"&lt;x&gt;"), "<x>");
    assert_eq!(decode_entities(b"&quot;q&apos;"), "\"q'");
    assert_eq!(decode_entities(b"&#65;&#x42;&#X43;"), "ABC");
    assert_eq!(decode_entities(b"no entities here"), "no entities here");
}

/// Text is UTF-8, and decoding must not step through it a byte at a time.
#[test]
fn non_ascii_text_survives_decoding() {
    assert_eq!(decode_entities("café".as_bytes()), "café");
    assert_eq!(
        decode_entities("naïve &amp; bold".as_bytes()),
        "naïve & bold"
    );
    assert_eq!(decode_entities("日本語".as_bytes()), "日本語");
    // Attribute values go through the same path.
    let attrs = " style=\"café\"".as_bytes();
    assert_eq!(attr(attrs, "style").as_deref(), Some("café"));
}

/// Every branch must advance (§3's amplification bug came from one that didn't).
#[test]
fn unrecognized_entities_advance_and_stay_linear() {
    assert_eq!(decode_entities(b"a&nope;b"), "a&nope;b");
    assert_eq!(decode_entities(b"&&&"), "&&&");
    assert_eq!(decode_entities(b"a&"), "a&");
    let many = vec![b'&'; 8192];
    assert_eq!(decode_entities(&many).len(), 8192);
    // An over-long body is not an entity: emitted as a literal '&'.
    let long = format!("&{};", "x".repeat(MAX_ENTITY_BODY + 5));
    assert_eq!(decode_entities(long.as_bytes()), long);
}

#[test]
fn attributes_are_read_by_name() {
    assert_eq!(attr(br#" style="sha1""#, "style").as_deref(), Some("sha1"));
    assert_eq!(attr(br#" style='RSA'"#, "style").as_deref(), Some("RSA"));
    assert_eq!(
        attr(br#" id="1" style="application/x-gzip""#, "style").as_deref(),
        Some("application/x-gzip")
    );
    assert_eq!(attr(br#" id="1""#, "style"), None);
    assert_eq!(attr(b"", "style"), None);
    assert_eq!(
        attr(br#" style="a&amp;b""#, "style").as_deref(),
        Some("a&b")
    );
}

#[test]
fn a_quoted_angle_bracket_does_not_end_a_tag() {
    let mut sc = Scanner::new(br#"<encoding style="a>b"/>"#);
    match sc.next_event() {
        Next::Event(Event::Open {
            name,
            attrs,
            self_closing,
        }) => {
            assert_eq!(name, "encoding");
            assert!(self_closing);
            assert_eq!(attr(attrs, "style").as_deref(), Some("a>b"));
        }
        other => panic!("expected a self-closing open tag, got {other:?}"),
    }
}

/// Skipping comments and PIs must not consume stack per construct.
#[test]
fn a_long_run_of_comments_does_not_recurse() {
    let mut doc = Vec::new();
    for _ in 0..50_000 {
        doc.extend_from_slice(b"<!-- c -->");
    }
    doc.extend_from_slice(b"<toc/>");

    let mut sc = Scanner::new(&doc);
    match sc.next_event() {
        Next::Event(Event::Open { name, .. }) => assert_eq!(name, "toc"),
        other => panic!("expected <toc/>, got {other:?}"),
    }
    // The cursor form has to survive it too.
    assert_eq!(peek_tag_name(&doc, skip_junk(&doc, 0)), Some("toc"));
}

/// A comment ends at the first `-->` after `<!--`, so `<!-->` and
/// `<!--->` open one (§6.2).
#[test]
fn short_comment_openers() {
    for opener in ["<!-->", "<!--->"] {
        let doc = format!("{opener}<a/>--><b/>");
        let mut sc = Scanner::new(doc.as_bytes());
        match sc.next_event() {
            Next::Event(Event::Open { name, .. }) => assert_eq!(name, "b", "{opener}"),
            other => panic!("{opener}: {other:?}"),
        }
        assert_eq!(
            peek_tag_name(doc.as_bytes(), skip_junk(doc.as_bytes(), 0)),
            Some("b")
        );
    }
    assert_eq!(Scanner::new(b"<!-->").next_event(), Next::Bad);
}

/// `<?>` ends at its own `>` in content and at the next `?>` in the
/// prolog, as CoreFoundation reads plists; the scanner refuses a PI with
/// no target, as libxml2 does (§5.2, §6.2).
#[test]
fn short_pi_by_position() {
    let doc = b"<?> x ?><a/>";
    assert_eq!(skip_junk(doc, 0), 4); // at `x`
    assert_eq!(peek_tag_name(doc, skip_prolog(doc, 0)), Some("a"));
    assert_eq!(skip_junk(b"<?x?><a/>", 0), 5);
    for bad in [&b"<?><a/>"[..], b"<? x?><a/>", b"<a><??></a>"] {
        let mut sc = Scanner::new(bad);
        let end = loop {
            match sc.next_event() {
                Next::Event(_) => {}
                other => break other,
            }
        };
        assert_eq!(end, Next::Bad, "{}", bad.escape_ascii());
    }
    let mut sc = Scanner::new(b"<?p?><a/>");
    assert!(matches!(
        sc.next_event(),
        Next::Event(Event::Open { name: "a", .. })
    ));
}

/// `saw_declaration` is set by a skipped `<!DOCTYPE>`/`<!ENTITY>`, not by
/// a comment, CDATA section or processing instruction.
#[test]
fn declarations_are_flagged() {
    for (doc, flagged) in [
        ("<?xml version=\"1.0\"?><!-- c --><![CDATA[x]]><a/>", false),
        ("<!DOCTYPE a><a/>", true),
        ("<a><!ENTITY e 'x'></a>", true),
    ] {
        let mut sc = Scanner::new(doc.as_bytes());
        while !matches!(sc.next_event(), Next::End | Next::Bad) {}
        assert_eq!(sc.saw_declaration(), flagged, "{doc}");
    }
}

#[test]
fn unterminated_constructs_are_bad_not_end() {
    assert_eq!(Scanner::new(b"<!-- unterminated").next_event(), Next::Bad);
    assert_eq!(
        Scanner::new(b"<![CDATA[ unterminated").next_event(),
        Next::Bad
    );
    assert_eq!(Scanner::new(b"<unterminated").next_event(), Next::Bad);
    assert_eq!(Scanner::new(b"<?pi unterminated").next_event(), Next::Bad);
    assert_eq!(Scanner::new(b"").next_event(), Next::End);
}

#[test]
fn cursor_primitives_round_trip_a_small_document() {
    let doc = b"<?xml version=\"1.0\"?>\n<!-- hi -->\n<plist><key>Label</key></plist>";
    let pos = skip_junk(doc, 0);
    assert_eq!(peek_tag_name(doc, pos), Some("plist"));
    let pos = consume_open_tag(doc, pos, "plist").expect("open plist");
    let pos = consume_open_tag(doc, pos, "key").expect("open key");
    let (text, pos) = read_text(doc, pos);
    assert_eq!(text, "Label");
    let pos = consume_close_tag(doc, pos, "key").expect("close key");
    assert!(consume_close_tag(doc, pos, "plist").is_some());
}

#[test]
fn scanner_never_panics_on_arbitrary_bytes() {
    let samples: [&[u8]; 8] = [
        b"",
        b"<",
        b"</",
        b"<>",
        b"< >",
        b"<a b='",
        b"<![CDATA[",
        b"\xff\xfe<a/>",
    ];
    for s in samples {
        let mut sc = Scanner::new(s);
        for _ in 0..16 {
            if matches!(sc.next_event(), Next::End | Next::Bad) {
                break;
            }
        }
    }
}

#[test]
fn raw_until_close_returns_untokenised_body() {
    let doc = b"<a><script>if (a < b) { x(\"</p>\"); }</script><b/></a>";
    let mut sc = Scanner::new(doc);
    sc.next_event();
    assert!(matches!(
        sc.next_event(),
        Next::Event(Event::Open { name: "script", .. })
    ));
    assert_eq!(
        sc.raw_until_close("script"),
        Some(b"if (a < b) { x(\"</p>\"); }".as_slice())
    );
    assert!(matches!(
        sc.next_event(),
        Next::Event(Event::Open { name: "b", .. })
    ));
}

#[test]
fn raw_until_close_skips_longer_names_and_tolerates_space() {
    let mut sc = Scanner::new(b"x</scripts>y</script >z");
    assert_eq!(
        sc.raw_until_close("script"),
        Some(b"x</scripts>y".as_slice())
    );
    assert!(matches!(sc.next_event(), Next::Event(Event::Text(b"z"))));
}

#[test]
fn raw_until_close_without_close_is_none_and_does_not_move() {
    for doc in [b"body only".as_slice(), b"x</script", b"x</scripts>"] {
        let mut sc = Scanner::new(doc);
        assert_eq!(sc.raw_until_close("script"), None);
        assert_eq!(sc.pos, 0);
    }
    let mut sc = Scanner::new(b"");
    assert_eq!(sc.raw_until_close("script"), None);
}

#[test]
fn raw_until_close_ignores_close_tags_in_cdata_comments_and_pis() {
    for (doc, body) in [
        (
            "a<![CDATA[</script>]]>b</script>z",
            "a<![CDATA[</script>]]>b",
        ),
        ("a<!-- </script> -->b</script>z", "a<!-- </script> -->b"),
        ("a<? </script> ?>b</script>z", "a<? </script> ?>b"),
    ] {
        let mut sc = Scanner::new(doc.as_bytes());
        assert_eq!(sc.raw_until_close("script"), Some(body.as_bytes()), "{doc}");
        assert!(matches!(sc.next_event(), Next::Event(Event::Text(b"z"))));
    }
    for doc in ["a<![CDATA[x</script>", "a<!-- x</script>", "a<? x</script>"] {
        let mut sc = Scanner::new(doc.as_bytes());
        assert_eq!(sc.raw_until_close("script"), None, "{doc}");
        assert_eq!(sc.pos, 0);
    }
}

#[test]
fn attribute_iterator_yields_every_pair_and_agrees_with_attr() {
    let region = br#" a="1" flag b='x &amp; y' c = "3""#;
    let got: Vec<(&[u8], &[u8])> = attrs(region).collect();
    assert_eq!(
        got,
        vec![
            (b"a".as_slice(), b"1".as_slice()),
            (b"b", b"x &amp; y"),
            (b"c", b"3")
        ]
    );
    assert_eq!(attr(region, "b").as_deref(), Some("x & y"));
    assert_eq!(attr(region, "flag"), None);
    // Malformed (unquoted) value ends iteration.
    assert_eq!(attrs(b" a=1 b=\"2\"").count(), 0);
    assert_eq!(attrs(b"").count(), 0);
}

#[test]
fn a_processing_instruction_ends_at_question_gt() {
    let mut sc = Scanner::new(b"<?pi a>b?><r/><?x?>");
    assert_eq!(
        sc.next_event(),
        Next::Event(Event::Open {
            name: "r",
            attrs: b"",
            self_closing: true
        })
    );
    assert_eq!(sc.next_event(), Next::End);
    assert_eq!(Scanner::new(b"<?pi >").next_event(), Next::Bad);
    assert_eq!(Scanner::new(b"<?>").next_event(), Next::Bad);
}

/// Only a declaration that names UTF-8/US-ASCII, or no encoding at all,
/// reads as UTF-8; a malformed declaration is refused (#373).
#[test]
fn declared_encoding() {
    for (decl, utf8) in [
        ("<a/>", true),
        ("<?xml-stylesheet encoding='x'?><a/>", true),
        ("<?xml version=\"1.0\"?>", true),
        ("<?xml\tversion='1.0' encoding = 'utf-8'?>", true),
        ("<?xml version=\"1.0\" encoding=\"US-ASCII\"?>", true),
        ("<?xml version=\"1.0\" encoding=\"UTF-7\"?>", false),
        ("<?xml version=1.0 encoding=\"UTF-7\"?>", false),
        ("<?xml encoding=\"UTF-8\" v=1 encoding=\"UTF-7\"?>", false),
        ("<?xml version=\"1.0\" encoding=\"UTF-7?>", false),
        ("<?xml version=\"1.0?>\" encoding=\"UTF-7\"?>", false),
        (
            "<?xml version=\"1.0\" encoding=\"UTF-8\" comment=\"encoding\"?>",
            true,
        ),
        ("<?xml version=\"1.0\" ENCODING=\"UTF-7\"?>", false),
        ("<?xml version=\"1.0\" encoding=utf-8?>", false),
        ("<?xml version=\"1.0\"", false),
        ("<?xml version=\"1.0\"encoding=\"UTF-7\"?>", false),
        ("<?xml ?>", true),
        (
            "<?xml version=\"1.0\"\n  encoding=\"UTF-8\" standalone=\"yes\" ?>",
            true,
        ),
        ("<?xml version='1?>' encoding='UTF-7'?>", false),
        ("<?xml encoding=\"UTF-7\" encoding=\"UTF-8\"?>", false),
        ("<?xml\x0Cversion=\"1.0\"?>", false),
        ("<?xml version=\"1.0\"\x0Bencoding=\"UTF-7\"?>", false),
    ] {
        assert_eq!(declares_utf8(decl.as_bytes()), utf8, "{decl}");
    }
}
