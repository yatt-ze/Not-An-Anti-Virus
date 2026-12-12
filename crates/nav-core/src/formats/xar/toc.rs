//! Walking the TOC into entries, as libxar does.

use crate::formats::xml::{self, Event, Next, Scanner};
use std::collections::hash_map::Entry;
use std::collections::HashMap;

use super::{
    XarArchive, XarFile, XarHalt, XarKind, XarLimits, XarSignature, PATH_BYTES_PER_TOC_BYTE,
};

/// A `<file>` node under construction. Fields arrive in no fixed order (and
/// `<name>` may follow the children), so paths are resolved in a second pass.
struct Node {
    parent: Option<usize>,
    name: Option<String>,
    kind: XarKind,
    encoding: Option<String>,
    offset: Option<u64>,
    length: Option<u64>,
    size: Option<u64>,
    depth: usize,
}

/// How libxar's TOC walk treats an element's children: which `<file>`s it
/// lists, and whose text it reads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Before the first `<xar>` (at any depth), which libxar skips to.
    BeforeXar,
    /// From the first `<xar>` to its `<toc>` child: other children are read
    /// whole.
    Xar,
    /// From that `<toc>` to the end: a `<file>` child is an entry.
    Toc,
    /// A listed entry: a `<file>` child is an entry, the rest its properties.
    Entry,
    /// Inside a property, a `<signature>` or another `<toc>`, read whole.
    Skipped,
}

impl Scope {
    /// The scope of a child element `name` opened in this one.
    fn child(self, name: &str) -> Scope {
        match (self, name) {
            (Scope::BeforeXar, "xar") => Scope::Xar,
            (Scope::BeforeXar, _) => Scope::BeforeXar,
            (Scope::Xar, "toc") => Scope::Toc,
            (Scope::Toc | Scope::Entry, "file") => Scope::Entry,
            _ => Scope::Skipped,
        }
    }
}

/// The TOC walk's state between XML events.
struct Walker<'a> {
    /// Open elements as the XML nests them: well-formedness, namespace scope
    /// and the root `<signature>`.
    elems: Vec<&'a str>,
    /// The same elements' names as written, prefix included.
    qnames: Vec<&'a str>,
    /// The elements libxar has open, with their scopes. A self-closing
    /// `<file/>` stays open here (libxar sees no end tag for it), so this can
    /// run deeper than `elems`.
    ctx: Vec<(&'a str, Scope)>,
    /// The document's scope outside any element in `ctx`.
    root: Scope,
    open_files: Vec<usize>,
    nodes: Vec<Node>,
    sig: Option<XarSignature>,
    /// True while the recorded root-level `<signature>` is the open element.
    in_sig: bool,
    /// A TOC with no `<toc>` child of the first `<xar>` must halt, not come
    /// back "complete, zero files" (which reads as "package contains nothing").
    saw_toc: bool,
    /// The open `<file>`'s `<name>` is `enctype="base64"`; a base64 name NAV
    /// can't decode as libxar would leaves the TOC incomplete (#180).
    name_b64: bool,
    bad_name: bool,
    ns: Prefixes,
}

impl<'a> Walker<'a> {
    fn new() -> Self {
        Walker {
            elems: Vec::new(),
            qnames: Vec::new(),
            ctx: Vec::new(),
            root: Scope::BeforeXar,
            open_files: Vec::new(),
            nodes: Vec::new(),
            sig: None,
            in_sig: false,
            saw_toc: false,
            name_b64: false,
            bad_name: false,
            ns: Prefixes::default(),
        }
    }

    /// A start tag: `qname` as written, its raw `attrs`. Records an entry,
    /// its `<data>`/`<encoding>` or the root `<signature>` in the walker, and
    /// the first `<checksum>` style in `archive`. `Err` (bad namespace, depth
    /// or entry limit) ends the walk.
    fn open(
        &mut self,
        qname: &'a str,
        attrs: &[u8],
        self_closing: bool,
        limits: &XarLimits,
        archive: &mut XarArchive,
    ) -> Result<(), XarHalt> {
        if !self.ns.declare(attrs, self.elems.len() + 1) {
            return Err(XarHalt::TocMalformed);
        }
        let name = self.ns.local(qname);
        let parent = ancestor(&self.ctx, 1);
        let parent_elem = parent.map(|(n, _)| n);
        let here = parent.map_or(self.root, |(_, s)| s);
        let scope = here.child(name);
        if matches!(scope, Scope::Xar | Scope::Toc) {
            // libxar's loops for `<xar>` and its `<toc>` run from here
            // to the end of the document.
            self.root = scope;
            self.ctx.iter_mut().for_each(|c| c.1 = scope);
            self.saw_toc |= scope == Scope::Toc;
        }
        let in_entry = here == Scope::Entry;

        match name {
            "file" if scope == Scope::Entry => {
                if self.open_files.len() >= limits.max_depth {
                    return Err(XarHalt::DepthLimit);
                }
                if self.nodes.len() >= limits.max_entries {
                    return Err(XarHalt::EntryLimit);
                }
                let idx = self.nodes.len();
                self.nodes.push(Node {
                    parent: self.open_files.last().copied(),
                    name: None,
                    kind: XarKind::Unspecified,
                    encoding: None,
                    offset: None,
                    length: None,
                    size: None,
                    depth: self.open_files.len(),
                });
                self.open_files.push(idx);
            }
            "name" if in_entry => {
                self.name_b64 = self.ns.has_attr(attrs, "enctype", "base64");
            }
            // libxar locates an entry by its last direct `<data>` alone.
            "data" if in_entry => {
                if let Some(n) = self.open_files.last().and_then(|&i| self.nodes.get_mut(i)) {
                    n.offset = None;
                    n.length = None;
                    n.size = None;
                    n.encoding = None;
                }
            }
            "encoding"
                if parent_elem == Some("data")
                    && ancestor(&self.ctx, 2).is_some_and(|(_, s)| s == Scope::Entry) =>
            {
                if let Some(n) = self.open_files.last().and_then(|&i| self.nodes.get_mut(i)) {
                    n.encoding = self.ns.attr(attrs, "style");
                }
            }
            "signature" if self.sig.is_none() && self.elems.as_slice() == ["xar", "toc"] => {
                self.sig = Some(XarSignature {
                    style: self.ns.attr(attrs, "style").unwrap_or_default(),
                    offset: None,
                    size: None,
                });
                self.in_sig = !self_closing;
            }
            "checksum" if archive.checksum_style.is_none() => {
                archive.checksum_style = self.ns.attr(attrs, "style");
            }
            _ => {}
        }

        if self_closing {
            self.ns.close(self.elems.len());
            // An empty `<file/>` takes what follows, up to the next
            // end tag, as libxar reads it.
            if scope == Scope::Entry {
                self.ctx.push((name, scope));
            }
        } else {
            self.elems.push(name);
            self.qnames.push(qname);
            self.ctx.push((name, scope));
        }
        Ok(())
    }

    /// An end tag, `qname` as written. `Err` if it doesn't match the open
    /// element.
    fn close(&mut self, qname: &str) -> Result<(), XarHalt> {
        let name = self.ns.local(qname);
        if name == "signature" && self.elems.len() == 3 {
            self.in_sig = false;
        }
        // libxml2 refuses an end tag whose qualified name differs
        // from the open one, and xar and pkgutil then refuse the
        // whole archive (#367).
        if self.qnames.pop() != Some(qname) {
            return Err(XarHalt::TocMalformed);
        }
        self.elems.pop();
        self.ns.close(self.elems.len());
        // libxar ends its innermost open element at any end tag.
        if self.ctx.pop().is_some_and(|(_, s)| s == Scope::Entry) {
            self.open_files.pop();
        }
        Ok(())
    }

    /// A non-blank text node, `raw` as written: a property of the open
    /// entry or of the recorded signature.
    fn text(&mut self, raw: &[u8]) {
        let Some(elem) = ancestor(&self.elems, 1) else {
            return;
        };
        let parent = ancestor(&self.elems, 2);

        // Offset/size of the recorded signature only; any other
        // <signature> never fills it in.
        if parent == Some("signature") {
            if let (Some(s), true) = (self.sig.as_mut(), self.in_sig && self.elems.len() == 4) {
                match elem {
                    "offset" => s.offset = parse_u64(xml::decode_entities(raw).as_bytes()),
                    "size" => s.size = parse_u64(xml::decode_entities(raw).as_bytes()),
                    _ => {}
                }
            }
            return;
        }

        let Some(i) = self.open_files.last().copied() else {
            return;
        };
        let Some(node) = self.nodes.get_mut(i) else {
            return;
        };

        // Only a listed entry's own properties, by libxar's nesting:
        // text inside any other element there, an unlisted `<file>`
        // included, is skipped.
        let Some((elem, _)) = ancestor(&self.ctx, 1) else {
            return;
        };
        let in_entry = ancestor(&self.ctx, 2).is_some_and(|(_, s)| s == Scope::Entry);
        let in_data = ancestor(&self.ctx, 2).is_some_and(|(n, _)| n == "data")
            && ancestor(&self.ctx, 3).is_some_and(|(_, s)| s == Scope::Entry);
        match elem {
            "name" if in_entry => {
                let text = xml::decode_entities(raw);
                node.name = if self.name_b64 {
                    let decoded = base64_name(&text);
                    self.bad_name |= decoded.is_none();
                    decoded.filter(|n| !n.is_empty())
                } else {
                    Some(text)
                };
            }
            "type" if in_entry => {
                node.kind = match xml::decode_entities(raw).as_str() {
                    "file" => XarKind::File,
                    "directory" => XarKind::Directory,
                    other => XarKind::Other(other.to_string()),
                }
            }
            "offset" if in_data => {
                node.offset = strtoll(xml::decode_entities(raw).as_bytes(), 0);
            }
            "length" if in_data => {
                node.length = strtoll(xml::decode_entities(raw).as_bytes(), 10);
            }
            "size" if in_data => node.size = parse_u64(xml::decode_entities(raw).as_bytes()),
            _ => {}
        }
    }

    /// The end of the document. `Err` if elements are still open.
    fn end(&self) -> Result<(), XarHalt> {
        // Elements still open at EOF => the TOC was cut short.
        if self.elems.is_empty() {
            Ok(())
        } else {
            Err(XarHalt::TocMalformed)
        }
    }

    /// Store the signature and entries in `archive`, halting it for a bad
    /// name, a missing `<toc>` or the path budget unless it already halted.
    fn finish(self, limits: &XarLimits, archive: &mut XarArchive) {
        if (self.bad_name || !self.saw_toc) && archive.halted.is_none() {
            archive.halted = Some(XarHalt::TocMalformed);
        }

        archive.signature = self.sig;
        let (files, cut) = resolve_paths(&self.nodes, limits);
        archive.files = files;
        if cut && archive.halted.is_none() {
            archive.halted = Some(XarHalt::PathLimit);
        }
    }
}

pub(super) fn walk_toc(toc: &[u8], limits: &XarLimits, archive: &mut XarArchive) {
    if !reads_as_utf8(toc) {
        archive.halted = Some(XarHalt::TocMalformed);
        return;
    }
    let mut sc = Scanner::new(toc);
    let mut w = Walker::new();
    let walked = loop {
        let next = sc.next_event();
        // libxml2 applies a DTD's entities and attribute defaults; NAV skips
        // it. A misplaced `<?xml` is fatal to libxml2 (#367).
        if sc.saw_declaration() || sc.saw_misplaced_xml_decl() {
            break Err(XarHalt::TocMalformed);
        }
        let step = match next {
            Next::End => break w.end(),
            Next::Bad => Err(XarHalt::TocMalformed),
            Next::Event(Event::Open {
                name,
                attrs,
                self_closing,
            }) => w.open(name, attrs, self_closing, limits, archive),
            Next::Event(Event::Close { name }) => w.close(name),
            // libxar sets a value from text nodes only: CDATA and
            // whitespace-only text leave it as it was (#182).
            Next::Event(Event::CData(_)) => Ok(()),
            Next::Event(Event::Text(raw)) if is_blank(raw) => Ok(()),
            Next::Event(Event::Text(raw)) => {
                w.text(raw);
                Ok(())
            }
        };
        if let Err(halt) = step {
            break Err(halt);
        }
    };
    if let Err(halt) = walked {
        archive.halted = Some(halt);
    }
    w.finish(limits, archive);
}

/// The `n`th innermost open element's entry: 1 is the current one, 2 its
/// parent.
fn ancestor<T: Copy>(stack: &[T], n: usize) -> Option<T> {
    stack
        .len()
        .checked_sub(n)
        .and_then(|i| stack.get(i))
        .copied()
}

/// Second pass: now that every node's name is known, build full paths, in
/// TOC order until their total would pass [`PATH_BYTES_PER_TOC_BYTE`] times
/// `max_toc_bytes`. Returns the entries and whether that cut them short.
/// A node's parent always precedes it in `nodes`.
fn resolve_paths(nodes: &[Node], limits: &XarLimits) -> (Vec<XarFile>, bool) {
    let budget = limits.max_toc_bytes.saturating_mul(PATH_BYTES_PER_TOC_BYTE);
    let mut spent = 0usize;
    let mut out: Vec<XarFile> = Vec::with_capacity(nodes.len());
    for n in nodes {
        let name = n.name.as_deref().unwrap_or("<unnamed>");
        let parent = n.parent.and_then(|p| out.get(p)).map(|p| p.path.as_str());
        let len = parent.map_or(0, |p| p.len() + 1) + name.len();
        spent = spent.saturating_add(len);
        if spent > budget {
            return (out, true);
        }
        let path = match parent {
            Some(p) => format!("{p}/{name}"),
            None => name.to_string(),
        };
        out.push(XarFile {
            path,
            name: name.to_string(),
            depth: n.depth,
            kind: n.kind.clone(),
            encoding: n.encoding.clone(),
            offset: n.offset,
            length: n.length,
            size: n.size,
        });
    }
    (out, false)
}

/// Whether libxml2 reads `toc` as UTF-8, as NAV does: no UTF-16/32 byte
/// order mark or other signature libxml2 detects in the first four bytes,
/// and no XML declaration naming an encoding but UTF-8 or, for an
/// all-ASCII TOC, US-ASCII (§6.2).
fn reads_as_utf8(toc: &[u8]) -> bool {
    let b = toc.strip_prefix(xml::UTF8_BOM).unwrap_or(toc);
    let head = b.get(..4).unwrap_or(b);
    // UTF-16 and UCS-4, with or without a BOM, put a NUL in the first four
    // bytes; `Lo\xA7\x94` is `<?xm` in EBCDIC.
    if b.starts_with(b"\xFE\xFF")
        || b.starts_with(b"\xFF\xFE")
        || head.contains(&0)
        || head == b"Lo\xA7\x94"
    {
        return false;
    }
    // Names libxml2 read as UTF-8 or ASCII, any case; its ASCII decoder
    // stops at the first byte >= 0x80 (#367).
    let utf8 = |v: &[u8]| {
        [&b"UTF-8"[..], b"UTF8", b"UTF_8"]
            .iter()
            .any(|n| v.eq_ignore_ascii_case(n))
    };
    let ascii = |v: &[u8]| v.eq_ignore_ascii_case(b"US-ASCII") || v.eq_ignore_ascii_case(b"ASCII");
    xml::declares_encoding(b, utf8)
        || (b.is_ascii() && xml::declares_encoding(b, |v| utf8(v) || ascii(v)))
}

/// A `<name enctype="base64">` value decoded and cut at a NUL, as libxar
/// does, or `None` unless it is canonical base64 (padded, no inner spaces):
/// libxar misreads or refuses anything else.
fn base64_name(text: &str) -> Option<String> {
    let t = text.trim_matches([' ', '\t', '\n', '\r']);
    let body = t.trim_end_matches('=');
    let canonical = t.len().is_multiple_of(4)
        && t.len() - body.len() <= 2
        && body
            .bytes()
            .all(|b| crate::formats::base64::char_value(b).is_some());
    if !canonical {
        return None;
    }
    let (bytes, _) = crate::formats::base64::decode_bounded(
        t.as_bytes(),
        t.len(),
        crate::formats::base64::OnInvalid::Stop,
    );
    let name = bytes.split(|&b| b == 0).next().unwrap_or(&[]);
    Some(String::from_utf8_lossy(name).into_owned())
}

/// Most namespace declarations in scope at once (§6.2).
pub(super) const MAX_NS_DECLARATIONS: usize = 256;

/// Namespace prefixes declared on the open elements. libxml2 strips only a
/// prefix declared in scope, so an undeclared `<x:name>` is a different
/// element to libxar (#181).
#[derive(Default)]
pub(super) struct Prefixes {
    /// Declarations in document order, with the depth each was made at.
    pub(super) stack: Vec<(String, usize)>,
    /// How many in-scope declarations each prefix has.
    pub(super) count: HashMap<String, usize>,
}

impl Prefixes {
    /// Record an element's `xmlns:p` declarations at `depth`. An empty
    /// namespace is an error to libxml2 and declares nothing. False, past
    /// the last one that fits, once [`MAX_NS_DECLARATIONS`] are in scope.
    pub(super) fn declare(&mut self, attrs: &[u8], depth: usize) -> bool {
        for (name, value) in xml::attrs(attrs) {
            let Some(p) = name.strip_prefix(b"xmlns:") else {
                continue;
            };
            if xml::decode_entities(value).is_empty() {
                continue;
            }
            if self.stack.len() >= MAX_NS_DECLARATIONS {
                return false;
            }
            let p = String::from_utf8_lossy(p).into_owned();
            *self.count.entry(p.clone()).or_default() += 1;
            self.stack.push((p, depth));
        }
        true
    }

    /// Drop declarations made deeper than `depth` (their element closed).
    pub(super) fn close(&mut self, depth: usize) {
        while self.stack.last().is_some_and(|(_, d)| *d > depth) {
            if let Some((p, _)) = self.stack.pop() {
                if let Entry::Occupied(mut n) = self.count.entry(p) {
                    let left = n.get().saturating_sub(1);
                    if left == 0 {
                        n.remove();
                    } else {
                        *n.get_mut() = left;
                    }
                }
            }
        }
    }

    /// `name`'s local name if its prefix is in scope (`xml` and `xmlns`
    /// always are), else `name` whole.
    pub(super) fn local<'a>(&self, name: &'a str) -> &'a str {
        let local = xml::local_name(name);
        let prefix = name.split_once(':').map_or("", |(p, _)| p);
        let declared =
            matches!(prefix, "xml" | "xmlns") || self.count.get(prefix).is_some_and(|&n| n > 0);
        if declared {
            local
        } else {
            name
        }
    }

    /// Whether any attribute whose name resolves to `want` decodes to
    /// `value`, as libxar tests `enctype` (an `xmlns:enctype` counts too).
    fn has_attr(&self, attrs: &[u8], want: &str, value: &str) -> bool {
        xml::attrs(attrs).any(|(n, v)| {
            std::str::from_utf8(n).is_ok_and(|n| self.local(n) == want)
                && xml::decode_entities(v) == value
        })
    }

    /// The decoded value of the attribute whose name resolves to `want`.
    fn attr(&self, attrs: &[u8], want: &str) -> Option<String> {
        xml::attrs(attrs)
            .find(|(n, _)| std::str::from_utf8(n).is_ok_and(|n| self.local(n) == want))
            .map(|(_, v)| xml::decode_entities(v))
    }
}

/// True if `raw` decodes to XML whitespace only, which libxml2 reports as a
/// whitespace node rather than text.
fn is_blank(raw: &[u8]) -> bool {
    xml::decode_entities(raw)
        .bytes()
        .all(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
}

/// Parse element text as C `strtoll` does, as libxar reads `<offset>`
/// (`radix` 0: `0x` hex, a leading `0` octal) and `<length>` (`radix` 10):
/// leading whitespace and a sign allowed, stopping at the first non-digit.
/// `None` with no digits, a negative value, or past `i64::MAX`.
pub(super) fn strtoll(raw: &[u8], radix: u32) -> Option<u64> {
    let start = raw
        .iter()
        .position(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
        .unwrap_or(raw.len());
    let mut t = raw.get(start..)?;
    let negative = t.first() == Some(&b'-');
    if matches!(t.first(), Some(b'-' | b'+')) {
        t = t.get(1..)?;
    }
    let (radix, digits) = match (radix, t) {
        (0, [b'0', b'x' | b'X', rest @ ..]) if rest.first().is_some_and(u8::is_ascii_hexdigit) => {
            (16, rest)
        }
        (0, [b'0', ..]) => (8, t),
        (0, _) => (10, t),
        (r, _) => (r, t),
    };
    let mut v: u64 = 0;
    let mut any = false;
    for &c in digits {
        let Some(d) = char::from(c).to_digit(radix) else {
            break;
        };
        v = v.checked_mul(u64::from(radix))?.checked_add(u64::from(d))?;
        any = true;
    }
    (any && v <= i64::MAX as u64 && !(negative && v != 0)).then_some(v)
}

/// Parse element text as a decimal `u64`, rejecting anything else.
pub(super) fn parse_u64(raw: &[u8]) -> Option<u64> {
    // Hand-rolled trim: `<[u8]>::trim_ascii` is stable only since 1.80.
    let start = raw
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(raw.len());
    let end = raw
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    let t = raw.get(start..end)?;
    if t.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &c in t {
        v = v
            .checked_mul(10)?
            .checked_add(u64::from(char::from(c).to_digit(10)?))?;
    }
    Some(v)
}
