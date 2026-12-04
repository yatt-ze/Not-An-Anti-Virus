//! Shared bounded XML primitives — tag boundaries, names, attributes, entity
//! decoding — used by both `plist.rs` and `xar.rs` so there is one XML
//! implementation on the attacker-controlled path, not two.
//!
//! §3/§11.9 discipline: no panics, every offset bounds-checked, and **bounded
//! lookahead that always advances** (a scanner that re-reads what it already
//! looked at goes quadratic on a run of bare `&`s — §3).

/// Longest entity body (`lt`, `#x1F600`, …) to look ahead for. Bounding it
/// keeps text with bare `&`s linear.
pub const MAX_ENTITY_BODY: usize = 32;

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decode XML text: the five predefined entities plus numeric character
/// references. Iterates *characters* (text may be UTF-8), not bytes.
pub fn decode_entities(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    if !s.contains('&') {
        return s.into_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '&' {
            out.push(c);
            continue;
        }

        // Bounded lookahead to the body's ';'. Every path below either consumes
        // the body it scanned or emits one '&' and consumes nothing extra.
        let mut body = String::new();
        let mut terminated = false;
        for ch in chars.clone().take(MAX_ENTITY_BODY + 1) {
            if ch == ';' {
                terminated = true;
                break;
            }
            body.push(ch);
        }
        if !terminated || body.is_empty() {
            // A bare '&', not an entity. Emit it without consuming what follows.
            out.push('&');
            continue;
        }

        let decoded = match body.as_str() {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if body.starts_with("#x") || body.starts_with("#X") => body
                .get(2..)
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .and_then(char::from_u32),
            _ if body.starts_with('#') => body
                .get(1..)
                .and_then(|d| d.parse::<u32>().ok())
                .and_then(char::from_u32),
            _ => None,
        };
        match decoded {
            Some(ch) => out.push(ch),
            // Well-formed but unrecognized — keep it verbatim.
            None => {
                out.push('&');
                out.push_str(&body);
                out.push(';');
            }
        }

        // Advance past the body and its ';' — at most MAX_ENTITY_BODY + 1.
        for _ in 0..=body.len() {
            if chars.next().is_none() {
                break;
            }
        }
    }
    out
}

// --- cursor primitives ---------------------------------------------------
//
// Each takes a buffer + position and returns the new position, leaving the
// caller to keep whatever surrounding state it wants.

pub fn skip_ws(b: &[u8], mut pos: usize) -> usize {
    while b.get(pos).is_some_and(|c| c.is_ascii_whitespace()) {
        pos = pos.saturating_add(1);
    }
    pos
}

/// Skip whitespace, comments, processing instructions and the DOCTYPE inside
/// the root element. Loops, not recurses (a long run of comments would
/// overflow the stack). An unterminated construct consumes the rest of the
/// buffer.
pub fn skip_junk(b: &[u8], pos: usize) -> usize {
    skip(b, pos, false)
}

/// [`skip_junk`] before the root element, where CoreFoundation ends `<?>` at
/// the next `?>` rather than at its own `>` (§5.2).
pub fn skip_prolog(b: &[u8], pos: usize) -> usize {
    skip(b, pos, true)
}

fn skip(b: &[u8], mut pos: usize, prolog: bool) -> usize {
    loop {
        pos = skip_ws(b, pos);
        let rest = match b.get(pos..) {
            Some(r) => r,
            None => return b.len(),
        };
        // Where the closer search starts: after `<!--`, so `<!-->` opens a
        // comment (as to libxml2 and CoreFoundation), and for `<?` only in
        // the prolog, so `<?>` in content is whole.
        let (opener, closer): (usize, &[u8]) = if rest.starts_with(b"<!--") {
            (4, b"-->")
        } else if rest.starts_with(b"<?") {
            (if prolog { 2 } else { 1 }, b"?>")
        } else if rest.starts_with(b"<!") {
            // DOCTYPE (a plist's has no internal subset); stop at the next '>'.
            (2, b">")
        } else {
            return pos;
        };
        match rest.get(opener..).and_then(|r| find(r, closer)) {
            Some(i) => {
                pos = pos
                    .saturating_add(opener)
                    .saturating_add(i)
                    .saturating_add(closer.len())
            }
            None => return b.len(),
        }
    }
}

/// False if `b` starts with an XML declaration whose `encoding` is anything
/// but UTF-8 or US-ASCII (ASCII case-insensitive). No declaration, or none
/// naming an encoding, is true. A malformed declaration (unquoted or
/// unterminated value, junk, no `?>`) is false: how CoreFoundation reads one
/// was not measured.
pub fn declares_utf8(b: &[u8]) -> bool {
    declares_encoding(b, |v| {
        v.eq_ignore_ascii_case(b"UTF-8") || v.eq_ignore_ascii_case(b"US-ASCII")
    })
}

/// As [`declares_utf8`], with `ok` deciding which `encoding` values pass.
pub fn declares_encoding(b: &[u8], ok: impl Fn(&[u8]) -> bool) -> bool {
    // XML's whitespace only: a form feed between attributes is junk.
    fn skip_decl_ws(b: &[u8], mut pos: usize) -> usize {
        while matches!(b.get(pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            pos = pos.saturating_add(1);
        }
        pos
    }
    let Some(decl) = b.strip_prefix(b"<?xml") else {
        return true;
    };
    if !decl.first().is_some_and(u8::is_ascii_whitespace) {
        return true; // another processing instruction, e.g. `<?xml-stylesheet`
    }
    let mut pos = 0usize;
    loop {
        let start = pos;
        pos = skip_decl_ws(decl, pos);
        if decl.get(pos..).is_some_and(|r| r.starts_with(b"?>")) {
            return true;
        }
        if pos == start {
            return false; // attributes must be whitespace-separated
        }
        let name_start = pos;
        while decl
            .get(pos)
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b':' | b'.'))
        {
            pos = pos.saturating_add(1);
        }
        let Some(name) = decl.get(name_start..pos).filter(|n| !n.is_empty()) else {
            return false;
        };
        pos = skip_decl_ws(decl, pos);
        if decl.get(pos) != Some(&b'=') {
            return false;
        }
        pos = skip_decl_ws(decl, pos.saturating_add(1));
        let Some(&quote) = decl.get(pos).filter(|q| matches!(q, b'"' | b'\'')) else {
            return false;
        };
        let value_start = pos.saturating_add(1);
        let Some(len) = decl
            .get(value_start..)
            .and_then(|r| r.iter().position(|&c| c == quote))
        else {
            return false;
        };
        let value_end = value_start.saturating_add(len);
        let value = decl.get(value_start..value_end).unwrap_or_default();
        if name.eq_ignore_ascii_case(b"encoding") && !ok(value) {
            return false;
        }
        pos = value_end.saturating_add(1);
    }
}

/// Name of the tag at `pos` (`<name ...>` or `<name/>`), consuming nothing.
/// `None` if the cursor isn't on a start tag.
pub fn peek_tag_name(b: &[u8], pos: usize) -> Option<&str> {
    let r = b.get(pos..)?;
    if r.first() != Some(&b'<') || matches!(r.get(1), Some(b'/') | Some(b'!') | Some(b'?')) {
        return None;
    }
    let name: &[u8] = r
        .get(1..)?
        .split(|c: &u8| c.is_ascii_whitespace() || *c == b'>' || *c == b'/')
        .next()?;
    if name.is_empty() {
        return None;
    }
    std::str::from_utf8(name).ok()
}

/// Consume `<name ...>` (not self-closing), returning the new position.
pub fn consume_open_tag(b: &[u8], pos: usize, name: &str) -> Option<usize> {
    let pos = skip_junk(b, pos);
    if peek_tag_name(b, pos)? != name {
        return None;
    }
    let rest = b.get(pos..)?;
    let i = find(rest, b">")?;
    let tag = rest.get(..i)?;
    if tag.ends_with(b"/") {
        return None; // self-closing; caller wanted an open tag
    }
    pos.checked_add(i)?.checked_add(1)
}

/// Consume `</name>`, returning the new position.
pub fn consume_close_tag(b: &[u8], pos: usize, name: &str) -> Option<usize> {
    let pos = skip_ws(b, pos);
    let want = format!("</{name}>");
    if b.get(pos..)?.starts_with(want.as_bytes()) {
        pos.checked_add(want.len())
    } else {
        None
    }
}

/// Read text up to the next `<`, with entities decoded. Returns the text and
/// the new position.
pub fn read_text(b: &[u8], pos: usize) -> (String, usize) {
    let Some(rest) = b.get(pos..) else {
        return (String::new(), b.len());
    };
    let end = find(rest, b"<").unwrap_or(rest.len());
    let raw = rest.get(..end).unwrap_or(rest);
    (decode_entities(raw), pos.saturating_add(end))
}

/// Locate a tag's closing `>`, skipping any that appear inside quoted
/// attribute values.
pub fn find_tag_end(rest: &[u8], from: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    let mut i = from;
    while let Some(&c) = rest.get(i) {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                b'"' | b'\'' => quote = Some(c),
                b'>' => return Some(i),
                _ => {}
            },
        }
        i = i.checked_add(1)?;
    }
    None
}

/// Iterator over a tag's attributes as raw `(name, value)` byte slices
/// (value undecoded, quotes stripped). Valueless attributes are skipped; it
/// stops at the first malformed one. Always advances.
pub struct Attrs<'a> {
    attrs: &'a [u8],
    i: usize,
}

/// Attributes of a tag's attribute region; see [`Attrs`].
pub fn attrs(attrs: &[u8]) -> Attrs<'_> {
    Attrs { attrs, i: 0 }
}

impl<'a> Iterator for Attrs<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let a = self.attrs;
        let mut i = self.i;
        loop {
            if i >= a.len() {
                self.i = a.len();
                return None;
            }
            while a.get(i).is_some_and(|c| c.is_ascii_whitespace()) {
                i = i.checked_add(1)?;
            }
            let start = i;
            while a
                .get(i)
                .is_some_and(|c| !c.is_ascii_whitespace() && *c != b'=')
            {
                i = i.checked_add(1)?;
            }
            let name = a.get(start..i)?;
            if name.is_empty() {
                self.i = a.len();
                return None;
            }
            while a.get(i).is_some_and(|c| c.is_ascii_whitespace()) {
                i = i.checked_add(1)?;
            }
            if a.get(i) != Some(&b'=') {
                continue; // valueless attribute; move on
            }
            i = i.checked_add(1)?;
            while a.get(i).is_some_and(|c| c.is_ascii_whitespace()) {
                i = i.checked_add(1)?;
            }
            let q = *a.get(i)?;
            if q != b'"' && q != b'\'' {
                self.i = a.len();
                return None;
            }
            i = i.checked_add(1)?;
            let vstart = i;
            while a.get(i).is_some_and(|c| *c != q) {
                i = i.checked_add(1)?;
            }
            let value = a.get(vstart..i)?;
            self.i = i.checked_add(1)?;
            return Some((name, value));
        }
    }
}

/// Read a quoted attribute value by name out of a tag's attribute region.
pub fn attr(attr_region: &[u8], want: &str) -> Option<String> {
    attrs(attr_region)
        .find(|(name, _)| *name == want.as_bytes())
        .map(|(_, value)| decode_entities(value))
}

/// `name` without its namespace prefix (`n:file` → `file`), as libxml2's
/// local name. A name without a non-empty prefix and local part is returned whole.
pub fn local_name(name: &str) -> &str {
    match name.split_once(':') {
        Some((prefix, local)) if !prefix.is_empty() && !local.is_empty() => local,
        _ => name,
    }
}

// --- event scanning ------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event<'a> {
    Open {
        name: &'a str,
        attrs: &'a [u8],
        self_closing: bool,
    },
    Close {
        name: &'a str,
    },
    Text(&'a [u8]),
    /// A CDATA section's contents, verbatim.
    CData(&'a [u8]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next<'a> {
    Event(Event<'a>),
    End,
    /// Structurally broken — an unterminated tag, comment or CDATA section.
    Bad,
}

/// A pull scanner over an XML document.
pub struct Scanner<'a> {
    b: &'a [u8],
    pos: usize,
    saw_declaration: bool,
    saw_misplaced_xml_decl: bool,
}

pub(crate) const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";

impl<'a> Scanner<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Scanner {
            b,
            pos: 0,
            saw_declaration: false,
            saw_misplaced_xml_decl: false,
        }
    }

    /// Whether a processing instruction targeted `xml` (any case) anywhere
    /// but a lowercase `<?xml` at the document's start, after any UTF-8 BOM.
    /// libxml2 treats that as a fatal error.
    pub fn saw_misplaced_xml_decl(&self) -> bool {
        self.saw_misplaced_xml_decl
    }

    /// Whether a `<!` declaration (`<!DOCTYPE`, `<!ENTITY`, …) outside
    /// comments and CDATA has been skipped. It is skipped to its first `>`,
    /// not parsed.
    pub fn saw_declaration(&self) -> bool {
        self.saw_declaration
    }

    /// The bytes not yet consumed.
    pub fn rest(&self) -> &'a [u8] {
        self.b.get(self.pos..).unwrap_or(&[])
    }

    pub fn next_event(&mut self) -> Next<'a> {
        // Loops past skippable constructs — see `skip_junk`.
        loop {
            let Some(rest) = self.b.get(self.pos..) else {
                return Next::End;
            };
            if rest.is_empty() {
                return Next::End;
            }

            if rest.first() != Some(&b'<') {
                // Text runs to the next '<'; always advances at least one byte.
                let end = find(rest, b"<").unwrap_or(rest.len());
                let text = rest.get(..end).unwrap_or(rest);
                self.pos = self.pos.saturating_add(end.max(1));
                return Next::Event(Event::Text(text));
            }

            if rest.starts_with(b"<!--") {
                // `-->` after the opener: `<!-->` and `<!--->` open a comment.
                match rest.get(4..).and_then(|r| find(r, b"-->")) {
                    Some(i) => {
                        self.pos = self.pos.saturating_add(i + 7);
                        continue;
                    }
                    None => return Next::Bad,
                }
            }
            if rest.starts_with(b"<![CDATA[") {
                match find(rest, b"]]>") {
                    Some(i) => {
                        let text = rest.get(9..i).unwrap_or(&[]);
                        self.pos = self.pos.saturating_add(i + 3);
                        return Next::Event(Event::CData(text));
                    }
                    None => return Next::Bad,
                }
            }
            if rest.starts_with(b"<?") {
                // libxml2 refuses a PI without a target (`<?>`, `<? x?>`).
                if !rest.get(2).is_some_and(|&c| {
                    c.is_ascii_alphabetic() || c == b'_' || c == b':' || c >= 0x80
                }) {
                    return Next::Bad;
                }
                let target = rest.get(2..).unwrap_or_default();
                let target_len = target
                    .iter()
                    .position(|&c| {
                        !(c.is_ascii_alphanumeric()
                            || matches!(c, b'_' | b':' | b'-' | b'.')
                            || c >= 0x80)
                    })
                    .unwrap_or(target.len());
                let at_start = self.pos == 0 || (self.pos == 3 && self.b.starts_with(UTF8_BOM));
                if target
                    .get(..target_len)
                    .is_some_and(|t| t.eq_ignore_ascii_case(b"xml"))
                    && !(at_start && rest.starts_with(b"<?xml"))
                {
                    self.saw_misplaced_xml_decl = true;
                }
                // A processing instruction ends at `?>`, not the first `>`.
                match rest.get(2..).and_then(|r| find(r, b"?>")) {
                    Some(i) => {
                        self.pos = self.pos.saturating_add(i + 4);
                        continue;
                    }
                    None => return Next::Bad,
                }
            }
            if rest.starts_with(b"<!") {
                self.saw_declaration = true;
                match find(rest, b">") {
                    Some(i) => {
                        self.pos = self.pos.saturating_add(i + 1);
                        continue;
                    }
                    None => return Next::Bad,
                }
            }

            let closing = rest.get(1) == Some(&b'/');
            let body_start = if closing { 2 } else { 1 };
            let Some(gt) = find_tag_end(rest, body_start) else {
                return Next::Bad;
            };
            let Some(body) = rest.get(body_start..gt) else {
                return Next::Bad;
            };
            self.pos = self.pos.saturating_add(gt + 1);

            let self_closing = body.last() == Some(&b'/');
            let body = if self_closing {
                body.get(..body.len().saturating_sub(1)).unwrap_or(&[])
            } else {
                body
            };

            let split = body
                .iter()
                .position(|c| c.is_ascii_whitespace())
                .unwrap_or(body.len());
            let Some(name_bytes) = body.get(..split) else {
                return Next::Bad;
            };
            if name_bytes.is_empty() {
                return Next::Bad;
            }
            let Ok(name) = std::str::from_utf8(name_bytes) else {
                return Next::Bad;
            };
            let attrs = body.get(split..).unwrap_or(&[]);

            return if closing {
                Next::Event(Event::Close { name })
            } else {
                Next::Event(Event::Open {
                    name,
                    attrs,
                    self_closing,
                })
            };
        }
    }

    /// Called right after an `Open` event for `name`: returns the raw bytes up
    /// to the matching `</name>` (untokenised, so `<` in a script body is
    /// fine) and advances past it. A `</name` inside a CDATA section, comment
    /// or processing instruction does not count. `None`, position unchanged,
    /// if there is no close tag or one of those is unterminated.
    pub fn raw_until_close(&mut self, name: &str) -> Option<&'a [u8]> {
        let rest = self.b.get(self.pos..)?;
        let needle = format!("</{name}");
        let mut i = 0usize;
        loop {
            i = i.checked_add(find(rest.get(i..)?, b"<")?)?;
            let here = rest.get(i..)?;
            let skip: Option<(usize, &[u8])> = if here.starts_with(b"<![CDATA[") {
                Some((9, b"]]>"))
            } else if here.starts_with(b"<!--") {
                Some((4, b"-->"))
            } else if here.starts_with(b"<?") {
                Some((2, b"?>"))
            } else {
                None
            };
            if let Some((open_len, closer)) = skip {
                let from = i.checked_add(open_len)?;
                let end = from.checked_add(find(rest.get(from..)?, closer)?)?;
                i = end.checked_add(closer.len())?;
                continue;
            }
            if here.starts_with(needle.as_bytes()) {
                let after = i.checked_add(needle.len())?;
                // Reject longer names such as `</scripts>`.
                if rest
                    .get(after)
                    .is_some_and(|c| *c == b'>' || *c == b'/' || c.is_ascii_whitespace())
                {
                    let gt = after.checked_add(find(rest.get(after..)?, b">")?)?;
                    let body = rest.get(..i)?;
                    self.pos = self.pos.saturating_add(gt.checked_add(1)?);
                    return Some(body);
                }
            }
            i = i.checked_add(1)?;
        }
    }
}

/// UTF-16 code units of `body` (BOM already removed), read in the given byte
/// order. A trailing odd byte is not a unit and is skipped.
pub(crate) fn utf16_units(body: &[u8], big_endian: bool) -> impl Iterator<Item = u16> + '_ {
    body.as_chunks::<2>().0.iter().map(move |&pair| {
        if big_endian {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        }
    })
}

#[cfg(test)]
mod tests {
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
}
