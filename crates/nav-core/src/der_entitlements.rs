//! Strict decoder for the DER entitlements blob (code-signature slot 7, §5.2,
//! #371): `[APPLICATION 16] { INTEGER 1, [CONTEXT 16] dict }`, where a dict is
//! a run of `SEQUENCE { UTF8String key, value }` and a value is a BOOLEAN,
//! INTEGER, UTF8String, SEQUENCE (array) or `[CONTEXT 16]` (nested dict).
//! The older form some 2021-era binaries carry is also read: a bare SET as
//! the dict, SET for nested dicts, and any nonzero BOOLEAN byte as true.
//!
//! Anything outside that shape, or past the depth/node ceilings, is `None`
//! (§11.8: the caller reports a gap). No panics, no index slicing.

use crate::plist::PlistValue;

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
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// DER TLV with a minimal length encoding.
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        let len = body.len();
        if len < 0x80 {
            v.push(len as u8);
        } else {
            let bytes: Vec<u8> = len
                .to_be_bytes()
                .into_iter()
                .skip_while(|&b| b == 0)
                .collect();
            v.push(0x80 | bytes.len() as u8);
            v.extend(bytes);
        }
        v.extend_from_slice(body);
        v
    }

    /// A whole blob around a dict body.
    fn wrap(dict_body: &[u8]) -> Vec<u8> {
        let mut inner = vec![TAG_INTEGER, 1, 1];
        inner.extend(tlv(TAG_DICT, dict_body));
        tlv(TAG_ENTITLEMENTS, &inner)
    }

    /// A dict entry `key: value` (value already TLV-encoded).
    fn entry(key: &str, value: &[u8]) -> Vec<u8> {
        let mut pair = tlv(TAG_UTF8_STRING, key.as_bytes());
        pair.extend_from_slice(value);
        tlv(TAG_SEQUENCE, &pair)
    }

    fn one(value: &[u8]) -> Option<PlistValue> {
        decode(&wrap(&entry("k", value)))
    }

    /// `codesign` output for {a:[p,q], d:{k:false}, i:7, s:"x"}.
    #[test]
    fn decodes_mixed_types() {
        let v = decode(&hex(
            "7031020101b02c300b0c016130060c01700c0171300d0c0164b00830060c016b01010030060c016902010730060c01730c0178",
        ))
        .unwrap();
        let s = |x: &str| PlistValue::String(x.into());
        assert_eq!(
            v,
            PlistValue::Dict(vec![
                ("a".into(), PlistValue::Array(vec![s("p"), s("q")])),
                (
                    "d".into(),
                    PlistValue::Dict(vec![("k".into(), PlistValue::Bool(false))])
                ),
                ("i".into(), PlistValue::Integer(7)),
                ("s".into(), s("x")),
            ])
        );
    }

    /// `codesign` output for the two dyld-injection entitlements, both true.
    #[test]
    fn decodes_real_bools() {
        let v = decode(&hex(
            "7079020101b074303b0c36636f6d2e6170706c652e73656375726974792e63732e616c6c6f772d64796c642d656e7669726f6e6d656e742d7661726961626c65730101ff30350c30636f6d2e6170706c652e73656375726974792e63732e64697361626c652d6c6962726172792d76616c69646174696f6e0101ff",
        ))
        .unwrap();
        for key in [
            "com.apple.security.cs.allow-dyld-environment-variables",
            "com.apple.security.cs.disable-library-validation",
        ] {
            assert_eq!(v.get(key).and_then(PlistValue::as_bool), Some(true));
        }
    }

    /// Legacy blobs from two benchmark samples: empty, and get-task-allow
    /// with a `0x01` true.
    #[test]
    fn decodes_legacy_set() {
        assert_eq!(decode(&hex("3100")), Some(PlistValue::Dict(vec![])));
        let v = decode(&hex(
            "312830260c21636f6d2e6170706c652e73656375726974792e6765742d7461736b2d616c6c6f77010101",
        ))
        .unwrap();
        let key = "com.apple.security.get-task-allow";
        assert_eq!(v.get(key).and_then(PlistValue::as_bool), Some(true));
    }

    /// Legacy form: a nested SET is a dict, unknown tags and trailing bytes
    /// are refused, and a `0x01` BOOLEAN or SET in the modern form still is.
    #[test]
    fn legacy_rules() {
        let legacy = |body: &[u8]| decode(&tlv(TAG_SET, body));
        let inner = tlv(TAG_SET, &entry("b", &[TAG_BOOLEAN, 1, 0x00]));
        let v = legacy(&entry("d", &inner)).unwrap();
        let d = v.get("d").unwrap();
        assert_eq!(d.get("b").and_then(PlistValue::as_bool), Some(false));
        assert_eq!(legacy(&entry("k", &[0x05, 0])), None); // unknown tag
        let mut trailing = tlv(TAG_SET, &[]);
        trailing.push(0);
        assert_eq!(decode(&trailing), None);
        assert_eq!(one(&[TAG_BOOLEAN, 1, 0x01]), None); // modern form stays strict
        assert_eq!(one(&tlv(TAG_SET, &[])), None);
    }

    /// The fuzz seeds in `testdata/der_entitlements/` decode.
    #[test]
    fn fuzz_seeds_decode() {
        assert!(decode(include_bytes!("../testdata/der_entitlements/mixed.der")).is_some());
        assert!(decode(include_bytes!(
            "../testdata/der_entitlements/dyld_injection.der"
        ))
        .is_some());
        assert!(decode(include_bytes!(
            "../testdata/der_entitlements/legacy_set.der"
        ))
        .is_some());
    }

    /// An empty dict and duplicate keys are kept as given, in order.
    #[test]
    fn keeps_duplicates() {
        assert_eq!(decode(&wrap(&[])), Some(PlistValue::Dict(vec![])));
        let mut body = entry("k", &[TAG_BOOLEAN, 1, 0x00]);
        body.extend(entry("k", &[TAG_BOOLEAN, 1, 0xff]));
        let v = decode(&wrap(&body)).unwrap();
        let all: Vec<_> = v.get_all("k").filter_map(PlistValue::as_bool).collect();
        assert_eq!(all, [false, true]);
    }

    /// Minimal integers across the i64 range decode; anything else doesn't.
    #[test]
    fn integer_bounds() {
        let int = |b: &[u8]| one(&tlv(TAG_INTEGER, b)).and_then(|v| v.get("k")?.as_i64());
        assert_eq!(int(&[0x00, 0x80]), Some(128));
        assert_eq!(int(&[0xff]), Some(-1));
        assert_eq!(int(&[0x80]), Some(-128));
        assert_eq!(int(&i64::MAX.to_be_bytes()), Some(i64::MAX));
        assert_eq!(int(&i64::MIN.to_be_bytes()), Some(i64::MIN));
        assert_eq!(int(&[]), None);
        assert_eq!(int(&[0x00, 0x01]), None); // non-minimal
        assert_eq!(int(&[0xff, 0x80]), None); // non-minimal
        assert_eq!(int(&[0x00, 0x80, 0, 0, 0, 0, 0, 0, 0]), None); // > i64::MAX
    }

    /// A 200-byte string needs the long length form, which must decode.
    #[test]
    fn long_form_length() {
        let s = "x".repeat(200);
        let v = one(&tlv(TAG_UTF8_STRING, s.as_bytes())).unwrap();
        assert_eq!(v.get("k").and_then(PlistValue::as_str), Some(s.as_str()));
    }

    /// Each malformed length encoding is refused.
    #[test]
    fn rejects_bad_lengths() {
        let good = one(&[TAG_BOOLEAN, 1, 0xff]).unwrap();
        assert!(matches!(good, PlistValue::Dict(_)));
        let cases: &[&[u8]] = &[
            &[TAG_BOOLEAN, 0x80, 0xff, 0, 0],             // indefinite
            &[TAG_BOOLEAN, 0x81, 0x01, 0xff],             // long form for a short length
            &[TAG_BOOLEAN, 0x82, 0x00, 0x01, 0xff],       // leading zero
            &[TAG_BOOLEAN, 0x85, 0, 0, 0, 0, 1],          // more than 4 length bytes
            &[TAG_BOOLEAN, 0x84, 0xff, 0xff, 0xff, 0xff], // past the buffer
            &[TAG_BOOLEAN, 0x02, 0xff],                   // past the buffer
        ];
        for bad in cases {
            assert_eq!(one(bad), None, "{bad:02x?}");
        }
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[TAG_ENTITLEMENTS]), None);
    }

    /// The outer wrapper must be exactly `[APPLICATION 16] { INTEGER 1, dict }`.
    #[test]
    fn rejects_bad_envelope() {
        let dict = tlv(TAG_DICT, &[]);
        let env = |version: &[u8], tail: &[u8]| {
            let mut inner = version.to_vec();
            inner.extend_from_slice(&dict);
            inner.extend_from_slice(tail);
            tlv(TAG_ENTITLEMENTS, &inner)
        };
        assert!(decode(&env(&[TAG_INTEGER, 1, 1], &[])).is_some());
        assert_eq!(decode(&env(&[TAG_INTEGER, 1, 2], &[])), None); // version 2
        assert_eq!(decode(&env(&[TAG_INTEGER, 2, 0, 1], &[])), None); // non-minimal 1
        assert_eq!(decode(&env(&[TAG_BOOLEAN, 1, 1], &[])), None); // not an INTEGER
        assert_eq!(decode(&env(&[TAG_INTEGER, 1, 1], &[0x05, 0])), None); // trailing in wrapper
        let mut trailing = env(&[TAG_INTEGER, 1, 1], &[]);
        trailing.push(0);
        assert_eq!(decode(&trailing), None); // trailing after wrapper
        let mut other_outer = env(&[TAG_INTEGER, 1, 1], &[]);
        other_outer[0] = TAG_SEQUENCE;
        assert_eq!(decode(&other_outer), None);
        let mut inner = vec![TAG_INTEGER, 1, 1];
        inner.extend(tlv(TAG_SEQUENCE, &[])); // dict slot holds a SEQUENCE
        assert_eq!(decode(&tlv(TAG_ENTITLEMENTS, &inner)), None);
    }

    /// Dict entries must be `SEQUENCE { UTF8String, value }`, nothing more.
    #[test]
    fn rejects_bad_entries() {
        let b = [TAG_BOOLEAN, 1, 0xff];
        let key = tlv(TAG_UTF8_STRING, b"k");
        let seq = |parts: &[&[u8]]| tlv(TAG_SEQUENCE, &parts.concat());
        let cases = [
            tlv(TAG_DICT, &[key.as_slice(), &b].concat()), // not a SEQUENCE
            seq(&[&key]),                                  // no value
            seq(&[&key, &b, &b]),                          // extra element
            seq(&[&tlv(TAG_INTEGER, &[1]), &b]),           // non-string key
            seq(&[&tlv(TAG_UTF8_STRING, &[0xff]), &b]),    // key not UTF-8
            b.to_vec(),                                    // bare value
        ];
        for bad in &cases {
            assert_eq!(decode(&wrap(bad)), None, "{bad:02x?}");
        }
    }

    /// Bad scalars and unknown tags are refused.
    #[test]
    fn rejects_bad_values() {
        let cases = [
            vec![TAG_BOOLEAN, 1, 0x01],                 // not 0x00/0xff
            vec![TAG_BOOLEAN, 0],                       // empty
            vec![TAG_BOOLEAN, 2, 0xff, 0xff],           // too long
            tlv(TAG_UTF8_STRING, &[0xc3]),              // invalid UTF-8
            vec![0x04, 0],                              // OCTET STRING
            vec![0x05, 0],                              // NULL
            vec![0x1f, 0x10, 0],                        // high-tag form
            tlv(TAG_SEQUENCE, &[TAG_BOOLEAN, 1, 0x02]), // bad item in array
            tlv(TAG_SEQUENCE, &[TAG_BOOLEAN, 1]),       // truncated item in array
        ];
        for bad in &cases {
            assert_eq!(one(bad), None, "{bad:02x?}");
        }
    }

    /// Nested arrays decode up to `MAX_DEPTH` and are refused past it.
    #[test]
    fn depth_cap() {
        let nest = |levels: usize| {
            let mut v = vec![TAG_BOOLEAN, 1, 0xff];
            for _ in 0..levels {
                v = tlv(TAG_SEQUENCE, &v);
            }
            one(&v)
        };
        assert!(nest(MAX_DEPTH - 1).is_some());
        assert_eq!(nest(MAX_DEPTH), None);
        let nest_dicts = |levels: usize| {
            let mut v = vec![TAG_BOOLEAN, 1, 0xff];
            for _ in 0..levels {
                v = tlv(TAG_DICT, &entry("k", &v));
            }
            one(&v)
        };
        assert!(nest_dicts(MAX_DEPTH - 1).is_some());
        assert_eq!(nest_dicts(MAX_DEPTH), None);
        // Far past the cap still terminates without exhausting the stack.
        assert_eq!(nest(1000), None);
    }

    /// An array of booleans decodes up to `MAX_NODES` TLVs and no further.
    #[test]
    fn node_cap() {
        // Outer, version, dict, entry SEQUENCE, key, array: 6 TLVs plus items.
        let array = |items: usize| tlv(TAG_SEQUENCE, &[TAG_BOOLEAN, 1, 0xff].repeat(items));
        assert!(one(&array(MAX_NODES - 6)).is_some());
        assert_eq!(one(&array(MAX_NODES - 5)), None);
    }
}
