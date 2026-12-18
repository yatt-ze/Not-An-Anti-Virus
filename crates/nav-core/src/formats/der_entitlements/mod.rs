//! Strict decoder for the DER entitlements blob (code-signature slot 7, §5.2,
//! #371): `[APPLICATION 16] { INTEGER 1, [CONTEXT 16] dict }`, where a dict is
//! a run of `SEQUENCE { UTF8String key, value }` and a value is a BOOLEAN,
//! INTEGER, UTF8String, SEQUENCE (array) or `[CONTEXT 16]` (nested dict).
//! The older form some 2021-era binaries carry is also read: a bare SET as
//! the dict, SET for nested dicts, and any nonzero BOOLEAN byte as true.
//!
//! Anything outside that shape, or past the depth/node ceilings, is `None`
//! (§11.8: the caller reports a gap). No panics, no index slicing.

use crate::formats::plist::PlistValue;

/// Deepest dict/array nesting accepted; the top-level dict is depth 1.
const MAX_DEPTH: usize = 16;
/// Most elements decoded, every TLV counted once.
const MAX_NODES: usize = 4096;

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_SEQUENCE: u8 = 0x30;
/// A dict in the legacy form.
const TAG_SET: u8 = 0x31;
/// `[APPLICATION 16]`, constructed: the outer wrapper.
const TAG_ENTITLEMENTS: u8 = 0x70;
/// `[CONTEXT 16]`, constructed: a dict.
const TAG_DICT: u8 = 0xb0;

/// Decode a DER entitlements payload (the bytes after the blob's 8-byte
/// magic+length header) into a plist `Dict`. Duplicate keys are kept in
/// order. `None` on any deviation from the strict shape above; a blob whose
/// root is a SET is read in the legacy form instead.
pub fn decode(bytes: &[u8]) -> Option<PlistValue> {
    let mut d = Decoder {
        nodes: 0,
        legacy: false,
    };
    let (tag, body, rest) = d.tlv(bytes)?;
    if !rest.is_empty() {
        return None;
    }
    if tag == TAG_SET {
        d.legacy = true;
        return d.dict(body, 1);
    }
    if tag != TAG_ENTITLEMENTS {
        return None;
    }
    let (tag, version, body) = d.tlv(body)?;
    if tag != TAG_INTEGER || version != [1] {
        return None;
    }
    let (tag, dict, rest) = d.tlv(body)?;
    if tag != TAG_DICT || !rest.is_empty() {
        return None;
    }
    d.dict(dict, 1)
}

struct Decoder {
    nodes: usize,
    /// Decoding the legacy SET form.
    legacy: bool,
}

impl Decoder {
    /// Split one TLV off `buf`: `(tag, contents, remainder)`. Single-byte
    /// tags and minimal definite lengths of at most 4 length bytes only.
    fn tlv<'a>(&mut self, buf: &'a [u8]) -> Option<(u8, &'a [u8], &'a [u8])> {
        self.nodes = self.nodes.checked_add(1)?;
        if self.nodes > MAX_NODES {
            return None;
        }
        let (&tag, buf) = buf.split_first()?;
        let (&first, mut buf) = buf.split_first()?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 {
                return None; // indefinite, or longer than any real blob
            }
            let (len_bytes, rest) = buf.split_at_checked(n)?;
            buf = rest;
            if len_bytes.first() == Some(&0) {
                return None; // non-minimal: leading zero length byte
            }
            let len = len_bytes
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            if len < 0x80 {
                return None; // non-minimal: fits the short form
            }
            len
        };
        let (contents, rest) = buf.split_at_checked(len)?;
        Some((tag, contents, rest))
    }

    /// A dict body: `SEQUENCE { UTF8String, value }` entries to its end.
    fn dict(&mut self, mut body: &[u8], depth: usize) -> Option<PlistValue> {
        if depth > MAX_DEPTH {
            return None;
        }
        let mut entries = Vec::new();
        while !body.is_empty() {
            let (tag, pair, rest) = self.tlv(body)?;
            body = rest;
            if tag != TAG_SEQUENCE {
                return None;
            }
            let (tag, key, pair) = self.tlv(pair)?;
            if tag != TAG_UTF8_STRING {
                return None;
            }
            let key = std::str::from_utf8(key).ok()?.to_owned();
            let (tag, value, pair) = self.tlv(pair)?;
            if !pair.is_empty() {
                return None;
            }
            entries.push((key, self.value(tag, value, depth)?));
        }
        Some(PlistValue::Dict(entries))
    }

    /// One value with tag `tag` and contents `body`, inside a container at
    /// `depth`.
    fn value(&mut self, tag: u8, body: &[u8], depth: usize) -> Option<PlistValue> {
        match tag {
            TAG_BOOLEAN => match body {
                [0x00] => Some(PlistValue::Bool(false)),
                [0xff] => Some(PlistValue::Bool(true)),
                [_] if self.legacy => Some(PlistValue::Bool(true)),
                _ => None,
            },
            TAG_INTEGER => integer(body).map(PlistValue::Integer),
            TAG_UTF8_STRING => Some(PlistValue::String(
                std::str::from_utf8(body).ok()?.to_owned(),
            )),
            TAG_SEQUENCE => {
                let depth = depth.checked_add(1)?;
                if depth > MAX_DEPTH {
                    return None;
                }
                let mut items = Vec::new();
                let mut body = body;
                while !body.is_empty() {
                    let (tag, item, rest) = self.tlv(body)?;
                    body = rest;
                    items.push(self.value(tag, item, depth)?);
                }
                Some(PlistValue::Array(items))
            }
            TAG_DICT => self.dict(body, depth.checked_add(1)?),
            TAG_SET if self.legacy => self.dict(body, depth.checked_add(1)?),
            _ => None,
        }
    }
}

/// A minimal two's-complement DER INTEGER that fits `i64`.
fn integer(body: &[u8]) -> Option<i64> {
    match body {
        [] => return None,
        [0x00, next, ..] if next & 0x80 == 0 => return None,
        [0xff, next, ..] if next & 0x80 != 0 => return None,
        _ if body.len() > 8 => return None,
        _ => {}
    }
    let negative = body.first()? & 0x80 != 0;
    let init: i64 = if negative { -1 } else { 0 };
    Some(body.iter().fold(init, |acc, &b| (acc << 8) | i64::from(b)))
}

#[cfg(test)]
mod tests;
