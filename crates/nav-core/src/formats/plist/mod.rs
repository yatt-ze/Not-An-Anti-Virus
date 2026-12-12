//! Minimal, defensive property-list reading (binary `bplist00` and XML), for
//! `.app` executable resolution ([`crate::engine::bundle`]) and the launchd-persistence
//! rule. Real bundles ship binary plists, so both formats are handled.
//!
//! §3/§11.9 discipline: no panics, no unbounded reads, every offset
//! bounds-checked, ceilings on depth/node-count/total-bytes, no external crate.
//! Not a general plist library — unsupported types, malformed structure,
//! cycles, or anything past a ceiling make [`parse`] return `None`.

/// Deepest container nesting [`parse`] will descend.
const MAX_DEPTH: usize = 32;
/// Most values [`parse`] will materialize — a ceiling on total work.
const MAX_NODES: usize = 100_000;
/// Largest `<data>` / binary blob retained. No caller inspects the bytes.
const MAX_DATA_BYTES: usize = 4 * 1024 * 1024;
/// Cumulative ceiling on payload bytes one [`parse`] will materialize.
/// `MAX_NODES` bounds the count; this bounds the size. The binary format needs
/// both: shared references form a DAG (not a cycle), and each shared object is
/// re-materialized per path. Above [`crate::engine::context::MAX_CONTENT_BYTES`] with
/// headroom for UTF-16 → UTF-8 growth.
const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// A parsed plist value. `Dict` preserves key order (plists are small; a vec is
/// cheaper and more predictable than a map here).
#[derive(Debug, Clone, PartialEq)]
pub enum PlistValue {
    Bool(bool),
    Integer(i64),
    Real(f64),
    String(String),
    Data(Vec<u8>),
    Array(Vec<PlistValue>),
    Dict(Vec<(String, PlistValue)>),
    /// Seconds relative to the Core Foundation epoch (2001-01-01T00:00:00Z),
    /// kept raw — no rule needs calendar math yet.
    Date(f64),
}

impl PlistValue {
    pub fn as_dict(&self) -> Option<&[(String, PlistValue)]> {
        match self {
            PlistValue::Dict(entries) => Some(entries),
            _ => None,
        }
    }

    /// Value for `key` if this is a dict containing it. A repeated key
    /// resolves to its last occurrence, as launchd does for both formats and
    /// CoreFoundation does for XML (CoreFoundation keeps the first in binary).
    pub fn get(&self, key: &str) -> Option<&PlistValue> {
        self.as_dict()?
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    /// Every value for `key`, in document order, if this is a dict.
    pub fn get_all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a PlistValue> + 'a {
        self.as_dict()
            .unwrap_or_default()
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            PlistValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            PlistValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[PlistValue]> {
        match self {
            PlistValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            PlistValue::Integer(n) => Some(*n),
            _ => None,
        }
    }
}

/// True if `bytes` opens with a recognized plist form: binary, or XML (`<`
/// after a BOM and whitespace) in UTF-8 or BOM-prefixed UTF-16. [`parse`] and
/// [`parse_launchd`] use this same check to dispatch, so they can't drift.
pub(crate) fn could_be_plist(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"bplist00") {
        return true;
    }
    match utf16_bom(bytes) {
        Some((big_endian, body)) => utf16_starts_xml(body, big_endian),
        None => skip_bom_and_ws(bytes).first() == Some(&b'<'),
    }
}

/// False only if `bytes` can't be a plist `launchctl` loads: not binary and
/// not XML. OpenStep (UTF-8 or UTF-16), JSON, text before the `<`, BOM-less
/// UTF-16 and UTF-32 were measured as refused (§5.2).
pub(crate) fn could_be_launchd_plist(bytes: &[u8]) -> bool {
    bytes.starts_with(b"bplist") || could_be_plist(bytes)
}

/// True if `bytes` is only a BOM and ASCII whitespace, in UTF-8 or UTF-16
/// (or empty). A trailing odd byte of UTF-16 is ignored, as a cap may split a
/// unit.
pub(crate) fn is_blank(bytes: &[u8]) -> bool {
    match utf16_bom(bytes) {
        Some((big_endian, body)) => {
            let mut units = crate::formats::xml::utf16_units(body, big_endian).peekable();
            units.next_if_eq(&0xFEFF);
            units.all(|u| u8::try_from(u).is_ok_and(|b| b.is_ascii_whitespace()))
        }
        None => skip_bom_and_ws(bytes).is_empty(),
    }
}

/// Parse `bytes` as a binary (`bplist00`) or UTF-8 XML property list.
///
/// Returns `None` for anything that isn't a plist this reader recognizes, or
/// that it can't walk within its bounds — truncated, malformed, cyclic, an
/// unsupported object type, or past the depth/node ceilings. Never panics.
pub fn parse(bytes: &[u8]) -> Option<PlistValue> {
    if !could_be_plist(bytes) {
        return None;
    }
    if bytes.starts_with(b"bplist00") {
        return binary::parse(bytes);
    }
    let text = skip_bom_and_ws(bytes);
    // CoreFoundation decodes a declared UTF-7 etc., so a UTF-8 read could
    // miss keys it sees (#373).
    if utf16_bom(bytes).is_some() || !crate::formats::xml::declares_utf8(text) {
        return None;
    }
    xml_reader::parse(text)
}

/// [`parse`], plus XML in BOM-prefixed UTF-16, which launchd loads (§5.2,
/// #111). Only the launchd rule uses it: other plist consumers weren't measured.
pub fn parse_launchd(bytes: &[u8]) -> Option<PlistValue> {
    match utf16_bom(bytes) {
        Some((big_endian, body)) if could_be_plist(bytes) => {
            let text = utf16_to_string(body, big_endian)?;
            xml_reader::parse_str(skip_bom_and_ws_str(&text))
        }
        _ => parse(bytes),
    }
}

/// `(big_endian, rest)` if `bytes` starts with a UTF-16 BOM. A BOM decides
/// UTF-16 and the declared encoding is ignored, as measured for launchd (§5.2).
fn utf16_bom(bytes: &[u8]) -> Option<(bool, &[u8])> {
    match bytes {
        [0xFF, 0xFE, rest @ ..] => Some((false, rest)),
        [0xFE, 0xFF, rest @ ..] => Some((true, rest)),
        _ => None,
    }
}

/// True if the UTF-16 `body` is an optional U+FEFF, ASCII whitespace, then `<`
/// (the same prefix [`skip_bom_and_ws`] allows in UTF-8).
fn utf16_starts_xml(body: &[u8], big_endian: bool) -> bool {
    let mut units = crate::formats::xml::utf16_units(body, big_endian).peekable();
    units.next_if_eq(&0xFEFF);
    let mut rest = units.skip_while(|&u| u8::try_from(u).is_ok_and(|b| b.is_ascii_whitespace()));
    rest.next() == Some(u16::from(b'<'))
}

/// Strict UTF-16 decode: `None` on an odd byte count or an unpaired surrogate,
/// both measured as refused by launchd.
fn utf16_to_string(body: &[u8], big_endian: bool) -> Option<String> {
    if !body.len().is_multiple_of(2) {
        return None;
    }
    char::decode_utf16(crate::formats::xml::utf16_units(body, big_endian))
        .collect::<Result<String, _>>()
        .ok()
}

/// [`skip_bom_and_ws`] for text already decoded.
fn skip_bom_and_ws_str(text: &str) -> &str {
    text.strip_prefix('\u{FEFF}')
        .unwrap_or(text)
        .trim_start_matches(|c: char| c.is_ascii_whitespace())
}

/// Skip a UTF-8 BOM and leading ASCII whitespace, returning the remaining slice.
fn skip_bom_and_ws(bytes: &[u8]) -> &[u8] {
    let mut b = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    while let [first, rest @ ..] = b {
        if first.is_ascii_whitespace() {
            b = rest;
        } else {
            break;
        }
    }
    b
}

/// Read up to 8 big-endian bytes as a `u64`. `slice.len()` must be `<= 8`.
fn be_uint(slice: &[u8]) -> u64 {
    slice.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64)
}

// ---------------------------------------------------------------------------
// Binary plist (`bplist00`)
// ---------------------------------------------------------------------------

mod binary {
    use super::{be_uint, PlistValue, MAX_DATA_BYTES, MAX_DEPTH, MAX_NODES, MAX_TOTAL_BYTES};

    const TRAILER_LEN: usize = 32;
    const HEADER_LEN: usize = 8;

    struct Ctx<'a> {
        data: &'a [u8],
        /// Byte offset of each object, indexed by object number.
        offsets: Vec<usize>,
        ref_size: usize,
        /// One past the last byte an object may occupy (the offset table and
        /// trailer live at/after this).
        objects_end: usize,
        nodes: usize,
        /// Payload bytes materialized so far ([`MAX_TOTAL_BYTES`]) — not implied
        /// by `nodes` or input length, because of shared references.
        bytes: usize,
        /// Object indices currently being expanded; an index appearing twice is
        /// a reference cycle.
        active: Vec<usize>,
    }

    /// Charge `n` payload bytes against the parse-wide budget.
    fn charge(ctx: &mut Ctx, n: usize) -> Option<()> {
        ctx.bytes = ctx.bytes.checked_add(n)?;
        (ctx.bytes <= MAX_TOTAL_BYTES).then_some(())
    }

    pub(super) fn parse(data: &[u8]) -> Option<PlistValue> {
        if data.len() < HEADER_LEN + TRAILER_LEN {
            return None;
        }
        let trailer_start = data.len() - TRAILER_LEN;
        let trailer = &data[trailer_start..];

        let offset_size = trailer[6] as usize;
        let ref_size = trailer[7] as usize;
        if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
            return None;
        }
        let num_objects = usize::try_from(be_uint(&trailer[8..16])).ok()?;
        let top_object = usize::try_from(be_uint(&trailer[16..24])).ok()?;
        let offset_table_offset = usize::try_from(be_uint(&trailer[24..32])).ok()?;

        // Each object is >= 1 byte, so more objects than the region can hold is
        // impossible — reject before allocating.
        if num_objects == 0
            || num_objects > MAX_NODES
            || num_objects > trailer_start
            || top_object >= num_objects
            || offset_table_offset < HEADER_LEN
            || offset_table_offset > trailer_start
        {
            return None;
        }

        let table_len = num_objects.checked_mul(offset_size)?;
        let table_end = offset_table_offset.checked_add(table_len)?;
        if table_end > trailer_start {
            return None;
        }

        let mut offsets = Vec::with_capacity(num_objects);
        for i in 0..num_objects {
            let start = offset_table_offset + i * offset_size;
            let off = usize::try_from(be_uint(&data[start..start + offset_size])).ok()?;
            // An object must live in the region before the offset table.
            if off < HEADER_LEN || off >= offset_table_offset {
                return None;
            }
            offsets.push(off);
        }

        let mut ctx = Ctx {
            data,
            offsets,
            ref_size,
            objects_end: offset_table_offset,
            nodes: 0,
            bytes: 0,
            active: Vec::new(),
        };
        decode(&mut ctx, top_object, 0)
    }

    fn decode(ctx: &mut Ctx, index: usize, depth: usize) -> Option<PlistValue> {
        if depth > MAX_DEPTH {
            return None;
        }
        ctx.nodes += 1;
        if ctx.nodes > MAX_NODES {
            return None;
        }
        if ctx.active.contains(&index) {
            return None; // reference cycle
        }

        let offset = *ctx.offsets.get(index)?;
        let marker = *ctx.data.get(offset)?;
        let (high, low) = (marker >> 4, (marker & 0x0f) as usize);

        match high {
            0x0 => match low {
                0x08 => Some(PlistValue::Bool(false)),
                0x09 => Some(PlistValue::Bool(true)),
                _ => None, // null / fill / unsupported singleton
            },
            0x1 => decode_int(ctx.data, offset, low),
            0x2 => decode_real(ctx.data, offset, low),
            0x3 if low == 0x3 => {
                let bytes: [u8; 8] = ctx.data.get(offset + 1..offset + 9)?.try_into().ok()?;
                Some(PlistValue::Date(f64::from_be_bytes(bytes)))
            }
            0x4 => {
                let (len, start) = read_len(ctx.data, offset, low)?;
                if len > MAX_DATA_BYTES {
                    return None;
                }
                let end = start.checked_add(len)?;
                let blob = ctx.data.get(start..end)?.to_vec();
                charge(ctx, blob.len())?;
                Some(PlistValue::Data(blob))
            }
            0x5 => {
                let (len, start) = read_len(ctx.data, offset, low)?;
                let end = start.checked_add(len)?;
                let bytes = ctx.data.get(start..end)?;
                let s = std::str::from_utf8(bytes).ok()?.to_string();
                charge(ctx, s.len())?;
                Some(PlistValue::String(s))
            }
            0x6 => {
                let (units, start) = read_len(ctx.data, offset, low)?;
                let byte_len = units.checked_mul(2)?;
                let end = start.checked_add(byte_len)?;
                let bytes = ctx.data.get(start..end)?;
                let u16s: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&pair| u16::from_be_bytes(pair))
                    .collect();
                let s = char::decode_utf16(u16s)
                    .collect::<Result<String, _>>()
                    .ok()?;
                charge(ctx, s.len())?;
                Some(PlistValue::String(s))
            }
            0xa => {
                let (count, start) = read_len(ctx.data, offset, low)?;
                let refs = read_refs(ctx, start, count)?;
                ctx.active.push(index);
                let mut items = Vec::with_capacity(refs.len());
                for r in refs {
                    match decode(ctx, r, depth + 1) {
                        Some(v) => items.push(v),
                        None => {
                            ctx.active.pop();
                            return None;
                        }
                    }
                }
                ctx.active.pop();
                Some(PlistValue::Array(items))
            }
            0xd => {
                let (count, start) = read_len(ctx.data, offset, low)?;
                let key_refs = read_refs(ctx, start, count)?;
                let val_start = start + count * ctx.ref_size;
                let val_refs = read_refs(ctx, val_start, count)?;
                ctx.active.push(index);
                let mut entries = Vec::with_capacity(count);
                for (kr, vr) in key_refs.into_iter().zip(val_refs) {
                    let key = match decode(ctx, kr, depth + 1) {
                        Some(PlistValue::String(s)) => s,
                        _ => {
                            ctx.active.pop();
                            return None;
                        }
                    };
                    match decode(ctx, vr, depth + 1) {
                        Some(v) => entries.push((key, v)),
                        None => {
                            ctx.active.pop();
                            return None;
                        }
                    }
                }
                ctx.active.pop();
                Some(PlistValue::Dict(entries))
            }
            _ => None, // uid, set, and anything unrecognized
        }
    }

    fn decode_int(data: &[u8], offset: usize, low: usize) -> Option<PlistValue> {
        let count = 1usize << low; // 1, 2, 4, 8, or 16 bytes
        let bytes = data.get(offset + 1..offset + 1 + count)?;
        let value = match count {
            1 | 2 | 4 => be_uint(bytes) as i64,
            8 => i64::from_be_bytes(bytes.try_into().ok()?),
            16 => i64::try_from(i128::from_be_bytes(bytes.try_into().ok()?)).ok()?,
            _ => return None,
        };
        Some(PlistValue::Integer(value))
    }

    fn decode_real(data: &[u8], offset: usize, low: usize) -> Option<PlistValue> {
        let count = 1usize << low;
        let bytes = data.get(offset + 1..offset + 1 + count)?;
        let value = match count {
            4 => f32::from_be_bytes(bytes.try_into().ok()?) as f64,
            8 => f64::from_be_bytes(bytes.try_into().ok()?),
            _ => return None,
        };
        Some(PlistValue::Real(value))
    }

    /// Decode the length nibble shared by data/string/array/dict markers,
    /// returning `(length, offset_of_first_content_byte)`. A nibble of `0xf`
    /// means the real length follows as an inline integer object.
    fn read_len(data: &[u8], offset: usize, low: usize) -> Option<(usize, usize)> {
        if low != 0x0f {
            return Some((low, offset + 1));
        }
        let int_marker = *data.get(offset + 1)?;
        if int_marker >> 4 != 0x1 {
            return None;
        }
        let int_count = 1usize << (int_marker & 0x0f);
        // `be_uint` folds to u64 and silently drops the top bytes of a wider
        // integer (2^56+2 would read back as 2). A real length is 1/2/4/8 bytes.
        if int_count > 8 {
            return None;
        }
        let bytes = data.get(offset + 2..offset + 2 + int_count)?;
        let len = usize::try_from(be_uint(bytes)).ok()?;
        Some((len, offset + 2 + int_count))
    }

    /// Read `count` object references of `ctx.ref_size` bytes each, starting at
    /// `start`, validating every one is a real object index and the whole run
    /// sits inside the object region.
    fn read_refs(ctx: &Ctx, start: usize, count: usize) -> Option<Vec<usize>> {
        if count > MAX_NODES {
            return None;
        }
        let span = count.checked_mul(ctx.ref_size)?;
        let end = start.checked_add(span)?;
        if end > ctx.objects_end {
            return None;
        }
        let mut refs = Vec::with_capacity(count);
        for i in 0..count {
            let at = start + i * ctx.ref_size;
            let r = usize::try_from(be_uint(&ctx.data[at..at + ctx.ref_size])).ok()?;
            if r >= ctx.offsets.len() {
                return None;
            }
            refs.push(r);
        }
        Some(refs)
    }
}

// ---------------------------------------------------------------------------
// XML plist
// ---------------------------------------------------------------------------

mod xml_reader {
    use super::{PlistValue, MAX_DATA_BYTES, MAX_DEPTH, MAX_NODES};
    use crate::formats::base64;
    use crate::formats::xml;

    pub(super) fn parse(bytes: &[u8]) -> Option<PlistValue> {
        parse_str(std::str::from_utf8(bytes).ok()?)
    }

    pub(super) fn parse_str(text: &str) -> Option<PlistValue> {
        let mut p = Parser {
            b: text.as_bytes(),
            pos: 0,
            nodes: 0,
        };
        p.skip_prolog();
        // <plist ...> wrapper is optional in the wild; step past it if present.
        if p.peek_tag_name() == Some("plist") {
            p.consume_open_tag("plist")?;
        }
        p.skip_junk();
        let value = p.parse_value(0)?;
        Some(value)
    }

    struct Parser<'a> {
        b: &'a [u8],
        pos: usize,
        nodes: usize,
    }

    impl<'a> Parser<'a> {
        fn rest(&self) -> &'a [u8] {
            self.b.get(self.pos.min(self.b.len())..).unwrap_or(&[])
        }

        fn starts_with(&self, s: &str) -> bool {
            self.rest().starts_with(s.as_bytes())
        }

        /// Skip whitespace, comments, processing instructions and the DOCTYPE.
        fn skip_junk(&mut self) {
            self.pos = xml::skip_junk(self.b, self.pos);
        }

        fn skip_prolog(&mut self) {
            self.pos = xml::skip_prolog(self.b, self.pos);
        }

        /// Name of the tag the cursor is on (`<name ...>` or `<name/>`), without
        /// consuming anything. `None` if the cursor isn't on a start tag.
        fn peek_tag_name(&self) -> Option<&'a str> {
            xml::peek_tag_name(self.b, self.pos)
        }

        /// Consume `<name ...>` (not self-closing). Returns `None` on mismatch.
        fn consume_open_tag(&mut self, name: &str) -> Option<()> {
            self.pos = xml::consume_open_tag(self.b, self.pos, name)?;
            Some(())
        }

        /// Consume `</name>`.
        fn consume_close_tag(&mut self, name: &str) -> Option<()> {
            self.pos = xml::consume_close_tag(self.b, self.pos, name)?;
            Some(())
        }

        /// Read text up to the next `<`, with XML entities decoded.
        fn read_text(&mut self) -> String {
            let (text, pos) = xml::read_text(self.b, self.pos);
            self.pos = pos;
            text
        }

        /// [`Self::read_text`], plus any `<![CDATA[...]]>` sections, taken raw,
        /// as CoreFoundation reads `<string>` and `<key>` (#374). `None` for an
        /// unterminated section.
        fn read_string(&mut self) -> Option<String> {
            let mut s = self.read_text();
            while self.starts_with("<![CDATA[") {
                self.pos += "<![CDATA[".len();
                let end = xml::find(self.rest(), b"]]>")?;
                s.push_str(std::str::from_utf8(&self.rest()[..end]).ok()?);
                self.pos += end + "]]>".len();
                s.push_str(&self.read_text());
            }
            Some(s)
        }

        fn bump_nodes(&mut self) -> Option<()> {
            self.nodes += 1;
            if self.nodes > MAX_NODES {
                None
            } else {
                Some(())
            }
        }

        fn parse_value(&mut self, depth: usize) -> Option<PlistValue> {
            if depth > MAX_DEPTH {
                return None;
            }
            self.bump_nodes()?;
            self.skip_junk();
            let name = self.peek_tag_name()?;

            // Self-closing forms: <true/>, <false/>, <string/>, <array/>, <dict/>, <data/>.
            let r = self.rest();
            let close = xml::find(r, b">")?;
            let self_closing = r[..close].ends_with(b"/");
            self.pos += close + 1;

            match name {
                "true" => Some(PlistValue::Bool(true)),
                "false" => Some(PlistValue::Bool(false)),
                _ if self_closing => match name {
                    "string" => Some(PlistValue::String(String::new())),
                    "data" => Some(PlistValue::Data(Vec::new())),
                    "array" => Some(PlistValue::Array(Vec::new())),
                    "dict" => Some(PlistValue::Dict(Vec::new())),
                    "integer" | "real" => None,
                    _ => None,
                },
                "string" => {
                    let s = self.read_string()?;
                    self.consume_close_tag("string")?;
                    Some(PlistValue::String(s))
                }
                "integer" => {
                    let s = self.read_text();
                    self.consume_close_tag("integer")?;
                    s.trim().parse::<i64>().ok().map(PlistValue::Integer)
                }
                "real" => {
                    let s = self.read_text();
                    self.consume_close_tag("real")?;
                    s.trim().parse::<f64>().ok().map(PlistValue::Real)
                }
                "date" => {
                    let _ = self.read_text();
                    self.consume_close_tag("date")?;
                    Some(PlistValue::Date(0.0)) // value unused; keep the shape
                }
                "data" => {
                    let s = self.read_text();
                    self.consume_close_tag("data")?;
                    Some(PlistValue::Data(decode_base64_bounded(&s)))
                }
                "array" => {
                    let mut items = Vec::new();
                    loop {
                        self.skip_junk();
                        if self.starts_with("</array>") {
                            self.pos += "</array>".len();
                            break;
                        }
                        if self.rest().is_empty() {
                            return None;
                        }
                        items.push(self.parse_value(depth + 1)?);
                    }
                    Some(PlistValue::Array(items))
                }
                "dict" => {
                    let mut entries = Vec::new();
                    loop {
                        self.skip_junk();
                        if self.starts_with("</dict>") {
                            self.pos += "</dict>".len();
                            break;
                        }
                        if !self.starts_with("<key>") {
                            return None;
                        }
                        self.pos += "<key>".len();
                        let key = self.read_string()?;
                        self.consume_close_tag("key")?;
                        let value = self.parse_value(depth + 1)?;
                        entries.push((key, value));
                    }
                    Some(PlistValue::Dict(entries))
                }
                // CoreFoundation takes exactly one value inside; launchd
                // refuses the job, so reading it is a superset there (#374).
                "plist" => {
                    let value = self.parse_value(depth + 1)?;
                    self.skip_junk();
                    self.consume_close_tag("plist")?;
                    Some(value)
                }
                _ => None,
            }
        }
    }

    /// Best-effort bounded base64 decode. A malformed blob yields an empty vec
    /// rather than failing the parse — callers only need the value's shape.
    /// Tolerant: any byte outside the alphabet (padding included) is skipped
    /// rather than ending the decode, unlike `entropy`'s run decoder.
    fn decode_base64_bounded(s: &str) -> Vec<u8> {
        base64::decode_bounded(s.as_bytes(), MAX_DATA_BYTES, base64::OnInvalid::Skip).0
    }
}

#[cfg(test)]
mod tests;
