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
