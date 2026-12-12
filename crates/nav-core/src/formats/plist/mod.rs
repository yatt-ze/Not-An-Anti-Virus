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

mod binary;

// ---------------------------------------------------------------------------
// XML plist
// ---------------------------------------------------------------------------

mod xml_reader;

#[cfg(test)]
mod tests;
