//! `Distribution` XML reader for installer packages (§5.2): the JavaScript
//! Installer would run and the `pkg-ref` entries it can install. Reads only
//! documents it can read the way Installer's parser would (§11.8).

use super::xml;
use std::collections::{HashMap, HashSet};

#[cfg(test)]
mod tests;

/// The document can't be read the way Installer's parser would.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unreadable;

/// Extracts the installer JavaScript from `Distribution` XML: `<script>`
/// bodies as an XML parser would deliver them (see [`script_body_texts`]) and
/// every attribute value (entity-decoded), joined with `\n`. Over-inclusive on
/// purpose: any attribute can carry an expression. Empty if there is none.
/// `NotApplicable` on malformed XML, an unterminated `<script>`, any `<!`
/// declaration, or any document we could not read the way Installer's
/// parser would (see [`check_faithfully_readable`], §11.8).
#[cfg(test)]
pub(crate) fn distribution_js(raw: &[u8]) -> Result<Vec<u8>, Unreadable> {
    let decoded = utf16_to_utf8(raw);
    let mut pieces = Vec::new();
    distribution_pieces(
        decoded.as_deref().unwrap_or(raw),
        decoded.is_some(),
        &mut pieces,
    )?;
    Ok(join_pieces(&pieces))
}

/// Non-blank `pieces` joined with `\n`.
pub(crate) fn join_pieces(pieces: &[String]) -> Vec<u8> {
    let kept: Vec<&str> = pieces
        .iter()
        .map(String::as_str)
        .filter(|p| !p.trim().is_empty())
        .collect();
    kept.join("\n").into_bytes()
}

/// The walker behind `distribution_js`, over UTF-8 or 8-bit bytes;
/// `transcoded` says they came out of [`utf16_to_utf8`]. Pieces collected
/// before a failure stay in `pieces`; an unterminated `<script>` contributes
/// its body so far.
pub(crate) fn distribution_pieces(
    xml_bytes: &[u8],
    transcoded: bool,
    pieces: &mut Vec<String>,
) -> Result<(), Unreadable> {
    check_faithfully_readable(xml_bytes, transcoded)?;
    let mut saw_element = false;
    let mut scanner = xml::Scanner::new(xml_bytes);
    loop {
        match scanner.next_event() {
            xml::Next::End => break,
            xml::Next::Bad => return Err(Unreadable),
            xml::Next::Event(xml::Event::Open {
                name,
                attrs,
                self_closing,
            }) => {
                saw_element = true;
                for (_, value) in xml::attrs(attrs) {
                    pieces.push(xml::decode_entities(value));
                    check_entities(value)?;
                }
                if name == "script" && !self_closing {
                    let Some(raw) = scanner.raw_until_close("script") else {
                        if let Ok(body) = script_body_texts(scanner.rest()) {
                            pieces.extend(body);
                        }
                        return Err(Unreadable);
                    };
                    pieces.extend(script_body_texts(raw)?);
                }
            }
            xml::Next::Event(_) => {}
        }
    }
    // The scanner skips a DOCTYPE to its first `>`; libxml2 reads its literals
    // and internal subset whole, so what follows may not be what Installer sees.
    if !saw_element || scanner.saw_declaration() {
        return Err(Unreadable);
    }
    Ok(())
}

/// Transcodes UTF-16 (BOM, or BOM-less starting `<\0` / `\0<`) to UTF-8
/// bytes; `None` if `b` doesn't look like UTF-16. A trailing odd byte is dropped.
/// Not in `formats::xml`: the BOM-less sniff and lossy decode are this
/// reader's choices; the shared part is already [`xml::utf16_units`].
pub(crate) fn utf16_to_utf8(b: &[u8]) -> Option<Vec<u8>> {
    let (big_endian, body) = match b {
        [0xFF, 0xFE, rest @ ..] => (false, rest),
        [0xFE, 0xFF, rest @ ..] => (true, rest),
        [b'<', 0, ..] => (false, b),
        [0, b'<', ..] => (true, b),
        _ => return None,
    };
    let units: Vec<u16> = xml::utf16_units(body, big_endian).collect();
    Some(String::from_utf16_lossy(&units).into_bytes())
}

/// The text(s) a `<script>` body yields: CDATA verbatim, comments and
/// processing instructions dropped, the rest entity-decoded (a raw `<` that
/// starts none of those stays literal, as in `a < b`). A second variant with
/// tag-shaped runs removed is added when it differs, covering child elements
/// that split a token (`cu<b/>rl`).
fn script_body_texts(raw: &[u8]) -> Result<Vec<String>, Unreadable> {
    let mut with_tags = String::new();
    let mut without_tags = String::new();
    let (mut seg_start, mut from) = (0usize, 0usize);
    while let Some(off) = raw.get(from..).and_then(|r| xml::find(r, b"<")) {
        let at = from.saturating_add(off);
        let here = raw.get(at..).unwrap_or(&[]);
        let markup: Option<(usize, &[u8])> = if here.starts_with(b"<![CDATA[") {
            Some((9, b"]]>"))
        } else if here.starts_with(b"<!--") {
            Some((4, b"-->"))
        } else if here.starts_with(b"<?") {
            Some((2, b"?>"))
        } else {
            None
        };
        let Some((open_len, closer)) = markup else {
            from = at.saturating_add(1);
            continue;
        };
        let seg = raw.get(seg_start..at).unwrap_or(&[]);
        check_entities(seg)?;
        flush_segment(seg, &mut with_tags, &mut without_tags);
        let body_start = at.saturating_add(open_len);
        let body = raw.get(body_start..).unwrap_or(&[]);
        let (inner, after) = match xml::find(body, closer) {
            Some(i) => (
                body.get(..i).unwrap_or(&[]),
                body_start.saturating_add(i).saturating_add(closer.len()),
            ),
            None => (body, raw.len()),
        };
        if open_len == 9 {
            let text = String::from_utf8_lossy(inner);
            with_tags.push_str(&text);
            without_tags.push_str(&text);
        }
        seg_start = after;
        from = after;
    }
    let seg = raw.get(seg_start..).unwrap_or(&[]);
    check_entities(seg)?;
    flush_segment(seg, &mut with_tags, &mut without_tags);
    let mut out = vec![with_tags.clone()];
    if without_tags != with_tags {
        out.push(without_tags);
    }
    Ok(out)
}

/// `NotApplicable` unless the document would be read by Installer's parser as
/// the characters we are scanning: it must start with `<` (after an optional
/// UTF-8 BOM and whitespace), declare no unsupported `encoding`, and declare
/// no entities. `transcoded` says `b` came out of [`utf16_to_utf8`]: a UTF-16
/// label is accepted only then, and an 8-bit document must contain no NUL.
fn check_faithfully_readable(b: &[u8], transcoded: bool) -> Result<(), Unreadable> {
    if !transcoded && b.contains(&0) {
        return Err(Unreadable);
    }
    let b = b.strip_prefix(b"\xEF\xBB\xBF".as_slice()).unwrap_or(b);
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let head = b.get(start..).unwrap_or(&[]);
    if head.first() != Some(&b'<') {
        return Err(Unreadable);
    }
    if head.starts_with(b"<?xml") {
        let decl_end = xml::find(head, b"?>").unwrap_or(head.len());
        let decl = head.get(..decl_end).unwrap_or(&[]);
        if let Some(i) = xml::find(decl, b"encoding") {
            let after = decl.get(i + "encoding".len()..).unwrap_or(&[]);
            let value = after
                .iter()
                .position(|c| *c == b'"' || *c == b'\'')
                .and_then(|q| {
                    let rest = after.get(q + 1..)?;
                    let end = rest.iter().position(|c| Some(c) == after.get(q))?;
                    rest.get(..end)
                })
                .map(|v| String::from_utf8_lossy(v).to_ascii_lowercase());
            let ok = value.as_deref().is_some_and(|v| {
                matches!(
                    v,
                    "utf-8" | "utf8" | "us-ascii" | "ascii" | "iso-8859-1" | "latin-1" | "latin1"
                ) || (transcoded && matches!(v, "utf-16" | "utf-16le" | "utf-16be"))
            });
            if !ok {
                return Err(Unreadable);
            }
        }
    }
    if xml::find(b, b"<!ENTITY").is_some() {
        return Err(Unreadable);
    }
    Ok(())
}

/// `NotApplicable` if `text` has a named entity reference other than the five
/// predefined ones: a DTD could define it to be anything.
fn check_entities(text: &[u8]) -> Result<(), Unreadable> {
    let mut from = 0usize;
    while let Some(off) = text.get(from..).and_then(|r| xml::find(r, b"&")) {
        let at = from.saturating_add(off).saturating_add(1);
        from = at;
        let window = text.get(at..).unwrap_or(&[]);
        let window = window
            .get(..window.len().min(xml::MAX_ENTITY_BODY + 1))
            .unwrap_or(&[]);
        let Some(semi) = window.iter().position(|c| *c == b';') else {
            continue;
        };
        let body = window.get(..semi).unwrap_or(&[]);
        let is_name = !body.is_empty()
            && body
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':' | b'-'));
        let known = matches!(body, b"lt" | b"gt" | b"amp" | b"quot" | b"apos");
        if is_name && !known {
            return Err(Unreadable);
        }
    }
    Ok(())
}

/// Appends the entity-decoded `seg` to the with-tags text, and the same with
/// tag-shaped runs removed to the other.
fn flush_segment(seg: &[u8], with_tags: &mut String, without_tags: &mut String) {
    with_tags.push_str(&xml::decode_entities(seg));
    without_tags.push_str(&xml::decode_entities(&strip_tags(seg)));
}

/// Removes tag-shaped runs (`<` + letter or `/`, through the next `>`).
fn strip_tags(seg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(seg.len());
    let mut i = 0usize;
    let mut no_more_gt = false;
    while let Some(&c) = seg.get(i) {
        let tag_like = c == b'<'
            && !no_more_gt
            && seg
                .get(i + 1)
                .is_some_and(|n| n.is_ascii_alphabetic() || *n == b'/');
        if tag_like {
            match seg.get(i..).and_then(|r| xml::find(r, b">")) {
                Some(g) => {
                    i = i.saturating_add(g).saturating_add(1);
                    continue;
                }
                None => no_more_gt = true,
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Which `pkg-ref` paths to collect: at most `max`, each one `resolve` maps
/// to a `Scripts` entry index; see [`pkg_ref_paths`].
pub(crate) struct RefQuery<'a> {
    pub(crate) max: usize,
    pub(crate) resolve: &'a dyn Fn(&str) -> Option<usize>,
}

/// Entries named by `<pkg-ref>#path</pkg-ref>` elements, in document order,
/// distinct, at most `query.max`. Only `#`-prefixed values name an archive
/// member; the `#` is stripped and the rest percent-decoded. With a clear
/// `<choices-outline>`, only references Installer can run are kept (see
/// [`Wiring`]); otherwise all are.
///
/// `None` (trust no reference) if any reference could resolve differently in
/// Installer: CDATA inside it, child elements beside non-blank text (or a
/// `script` or [`Wiring`] element), non-ASCII or control
/// characters, a non-plain path (empty, `.` or `..` segment), or a `%` escape
/// for a byte of 0x80 or above, `/` or NUL.
pub(crate) fn pkg_ref_paths(text: &[u8], query: &RefQuery) -> Option<Vec<usize>> {
    let mut named: Vec<(Option<String>, usize)> = Vec::new();
    let mut wiring = Wiring::default();
    let mut scanner = xml::Scanner::new(text);
    let mut open: Option<(&[u8], Option<String>)> = None;
    let mut content = Vec::new();
    // Elements open inside the current `pkg-ref`, and whether it had any.
    let mut inner: Vec<&str> = Vec::new();
    let mut child = false;
    loop {
        let event = match scanner.next_event() {
            xml::Next::Event(event) => event,
            xml::Next::End if open.is_none() => break,
            xml::Next::End | xml::Next::Bad => return None,
        };
        match (event, &open) {
            (
                xml::Event::Open {
                    name: "pkg-ref",
                    attrs,
                    self_closing: false,
                },
                None,
            ) => {
                let id = wiring.pkg_ref(attrs);
                open = Some((scanner.rest(), id));
                content.clear();
                child = false;
            }
            // Skipped as `distribution_pieces` skips it: raw text, not markup.
            (
                xml::Event::Open {
                    name: "script",
                    self_closing: false,
                    ..
                },
                None,
            ) => {
                // libxml2 parses a script body as markup; NAV does not.
                let body = scanner.raw_until_close("script")?;
                wiring.unclear |= has_wiring_tag(body);
            }
            // Metadata children (`<bundle-version>`) are fine; a script or
            // anything the wiring reads is not.
            (
                xml::Event::Open {
                    name, self_closing, ..
                },
                Some(_),
            ) => {
                if Wiring::is_wiring(name) || local_name(name).eq_ignore_ascii_case("script") {
                    return None;
                }
                child = true;
                if !self_closing {
                    inner.push(name);
                }
            }
            (
                xml::Event::Open {
                    name,
                    attrs,
                    self_closing,
                },
                None,
            ) => wiring.open(name, attrs, self_closing),
            (xml::Event::Text(t) | xml::Event::CData(t), Some(_)) => content.extend_from_slice(t),
            (xml::Event::Close { name }, Some(_)) if !inner.is_empty() => {
                if inner.pop() != Some(name) {
                    return None;
                }
            }
            (xml::Event::Close { name: "pkg-ref" }, Some((start, _))) => {
                // A path split by markup could read differently in Installer.
                if child && !content.iter().all(u8::is_ascii_whitespace) {
                    return None;
                }
                let span = start.get(..start.len().checked_sub(scanner.rest().len())?)?;
                if xml::find(span, b"<![CDATA[").is_some() {
                    return None;
                }
                let (_, id) = open.take()?;
                if let Some(path) = ref_path(&content)? {
                    if let Some(j) = (query.resolve)(&path) {
                        named.push((id, j));
                    }
                }
            }
            (xml::Event::Close { .. }, Some(_)) => return None,
            (xml::Event::Close { name }, None) => wiring.close(name),
            _ => {}
        }
    }
    wiring.unclear |= has_declaration(text);
    // Installer resolves an id to one path; which one, for a repeat, is unmeasured.
    let mut path_of: HashMap<&str, usize> = HashMap::new();
    for (id, j) in &named {
        if let Some(id) = id {
            wiring.unclear |= *path_of.entry(id.as_str()).or_insert(*j) != *j;
        }
    }
    let runs = wiring.runnable();
    let mut seen = HashSet::new();
    let found = named
        .into_iter()
        .filter(|(id, _)| {
            runs.as_ref()
                .is_none_or(|ids| id.as_ref().is_some_and(|i| ids.contains(i.as_str())))
        })
        .map(|(_, j)| j)
        .filter(|j| seen.insert(*j))
        .take(query.max)
        .collect();
    Some(found)
}

/// Which `pkg-ref` ids a `Distribution`'s choices can install: those a
/// `<choice>` holds whose id a `<line>` in `<choices-outline>` names (§5.2).
/// Ids compare ASCII case-folded.
#[derive(Default)]
struct Wiring<'a> {
    /// Open element names outside any `pkg-ref`.
    names: Vec<&'a str>,
    outline_depth: usize,
    /// Ids of the open `<choice>` elements.
    choices: Vec<Option<String>>,
    outline: bool,
    lines: bool,
    reachable: HashSet<String>,
    /// `(choice id, pkg-ref id)` for each `pkg-ref` inside a `<choice>`.
    choice_refs: Vec<(String, String)>,
    /// Structure NAV might read differently from Installer: keep every ref.
    unclear: bool,
}

impl<'a> Wiring<'a> {
    const NAMES: [&'static str; 4] = ["choices-outline", "line", "choice", "pkg-ref"];

    /// Whether `name`, in any case or with a prefix, is one the wiring reads.
    fn is_wiring(name: &str) -> bool {
        let local = local_name(name);
        Self::NAMES.iter().any(|n| n.eq_ignore_ascii_case(local))
    }

    fn open(&mut self, name: &'a str, attrs: &[u8], self_closing: bool) {
        if Self::is_wiring(name) && !Self::NAMES.contains(&name) {
            self.unclear = true;
        }
        let mut choice = None;
        match name {
            "choices-outline" if self.names.len() == 1 => self.outline = true,
            "choices-outline" => self.unclear = true,
            "line" if self.outline_depth > 0 => {
                self.lines = true;
                if let Some(c) = self.id(attrs, "choice") {
                    self.reachable.insert(c);
                }
            }
            "choice" => {
                self.unclear |= !self.choices.is_empty();
                choice = Some(self.id(attrs, "id"));
            }
            "pkg-ref" => {
                self.pkg_ref(attrs);
            }
            _ => {}
        }
        if !self_closing {
            self.names.push(name);
            self.outline_depth += usize::from(name == "choices-outline");
            if let Some(c) = choice {
                self.choices.push(c);
            }
        }
    }

    fn close(&mut self, name: &str) {
        match self.names.pop() {
            Some(n) if n == name => {}
            _ => self.unclear = true,
        }
        match name {
            "choices-outline" => self.outline_depth = self.outline_depth.saturating_sub(1),
            "choice" => {
                self.choices.pop();
            }
            _ => {}
        }
    }

    /// Records a `pkg-ref` and returns its id.
    fn pkg_ref(&mut self, attrs: &[u8]) -> Option<String> {
        let id = self.id(attrs, "id");
        match (self.choices.last(), &id) {
            (Some(Some(c)), Some(i)) => self.choice_refs.push((c.clone(), i.clone())),
            (Some(_), _) => self.unclear = true,
            (None, _) => {}
        }
        id
    }

    /// The `want` attribute, case-folded, when it is plain ASCII with no
    /// entity or space; anything else (a repeat, another case, an odd value)
    /// is unclear.
    fn id(&mut self, attrs: &[u8], want: &str) -> Option<String> {
        let mut out = None;
        for (name, value) in xml::attrs(attrs) {
            let name = String::from_utf8_lossy(name);
            if !local_name(&name).eq_ignore_ascii_case(want) {
                continue;
            }
            let plain =
                !value.is_empty() && value.iter().all(|b| b.is_ascii_graphic() && *b != b'&');
            if name != want || out.is_some() || !plain {
                self.unclear = true;
                return None;
            }
            out = Some(String::from_utf8_lossy(value).to_ascii_lowercase());
        }
        out
    }

    /// The runnable `pkg-ref` ids, or `None` to keep every reference.
    fn runnable(&self) -> Option<HashSet<&str>> {
        if !self.outline || !self.lines || self.unclear || !self.names.is_empty() {
            return None;
        }
        Some(
            self.choice_refs
                .iter()
                .filter(|(c, _)| self.reachable.contains(c))
                .map(|(_, id)| id.as_str())
                .collect(),
        )
    }
}

/// Whether `raw` holds something shaped like a tag the wiring reads.
fn has_wiring_tag(raw: &[u8]) -> bool {
    raw.split(|b| *b == b'<').skip(1).any(|tail| {
        let end = tail
            .iter()
            .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.')))
            .unwrap_or(tail.len());
        std::str::from_utf8(tail.get(..end).unwrap_or(&[])).is_ok_and(Wiring::is_wiring)
    })
}

/// The part of `name` after its last `:` (`a:b:c` → `c`, `x:` → `""`); unlike
/// [`xml::local_name`], which returns `a:b:c`'s `b:c` and `x:` whole.
fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// Whether `text` has a `<!` declaration outside comments and CDATA (a
/// DOCTYPE's attribute defaults could add an id or choice NAV never sees).
fn has_declaration(text: &[u8]) -> bool {
    let mut rest = text;
    while let Some(i) = xml::find(rest, b"<!") {
        let here = rest.get(i..).unwrap_or(&[]);
        let closer: &[u8] = if here.starts_with(b"<!--") {
            b"-->"
        } else if here.starts_with(b"<![CDATA[") {
            b"]]>"
        } else {
            return true;
        };
        match xml::find(here.get(4..).unwrap_or(&[]), closer) {
            Some(end) => rest = here.get(4 + end + closer.len()..).unwrap_or(&[]),
            None => return false,
        }
    }
    false
}

/// The archive path named by one `pkg-ref`'s text: `Some(None)` if it names
/// nothing in the archive, `None` if it is ambiguous (see [`pkg_ref_paths`]).
fn ref_path(content: &[u8]) -> Option<Option<String>> {
    if !content.is_ascii() {
        return None;
    }
    let decoded = xml::decode_entities(content);
    let odd_control = |b: u8| b.is_ascii_control() && !b.is_ascii_whitespace();
    // A `&` not from `&amp;` is an entity libxml2 may expand and we didn't.
    let unexpanded = || {
        let rest = String::from_utf8_lossy(content).replace("&amp;", "");
        xml::decode_entities(rest.as_bytes()).contains('&')
    };
    if !decoded.is_ascii() || decoded.bytes().any(odd_control) || unexpanded() {
        return None;
    }
    let value = decoded.trim_matches(|c: char| c.is_ascii_whitespace());
    let Some(raw) = value.strip_prefix('#') else {
        return Some(None);
    };
    let path = percent_decode(raw)?;
    let plain = !path.bytes().any(|b| b.is_ascii_control())
        && path.split('/').all(|seg| !matches!(seg, "" | "." | ".."));
    plain.then_some(Some(path))
}

/// Decodes `%XX` escapes. `None` for a malformed escape (unmeasured in
/// Installer) or one that decodes to a byte of 0x80 or above, `/` or NUL.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let hex = |k: usize| b.get(k).and_then(|d| (*d as char).to_digit(16));
        match (c, hex(i + 1), hex(i + 2)) {
            (b'%', Some(hi), Some(lo)) => {
                let v = u8::try_from(hi * 16 + lo).ok()?;
                if v >= 0x80 || v == b'/' || v == 0 {
                    return None;
                }
                out.push(v);
                i += 3;
            }
            (b'%', _, _) => return None,
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}
