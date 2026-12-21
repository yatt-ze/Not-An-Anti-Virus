//! Data-URI and PEM carrier claims before a base64 run, and their magic checks (§5.2).

use crate::formats::textclass::BINARY_MAGICS;

/// How many preceding lines [`find_pem_carrier`] will look back through
/// (header lines and a blank separator) to find a `-----BEGIN ` line.
const PEM_LOOKBACK_LINES: usize = 8;

/// Longest line [`find_pem_carrier`] will consider: PEM armor and header
/// lines are short, so a longer one is neither.
pub(crate) const MAX_PEM_LINE_BYTES: usize = 1024;

/// Bytes to search backward from a `;base64,` suffix for a `data:` prefix —
/// mime types are short, so this is generous.
const MAX_MIME_LOOKBACK: usize = 64;

/// What a base64 run is claimed to carry, read once from the text before it:
/// `;base64,` (a data URI) or a nearby `-----BEGIN ` line (PEM armor). Only
/// a claim confirmed by the candidate's *decoded* bytes ([`Carrier::matches`])
/// is actually skipped (§5.2) — a spoofed prefix matches nothing.
pub(crate) enum Carrier {
    None,
    /// The mime type's expected magic bytes, or `None` for an unrecognized
    /// mime (never matches — scored normally).
    DataUri(Option<&'static [u8]>),
    Pem(PemArmor),
}

/// A `-----BEGIN `-armored carrier's shape, as read from its label and
/// header lines.
pub(crate) struct PemArmor {
    /// The label contains `PGP` — an OpenPGP packet, not DER.
    is_pgp: bool,
    /// A `Proc-Type: 4,ENCRYPTED` header — a legacy OpenSSL encrypted key.
    /// Its body is ciphertext with no magic to check.
    is_legacy_encrypted: bool,
}

impl Carrier {
    pub(crate) fn detect(content: &[u8], run_start: usize) -> Carrier {
        if let Some(pem) = find_pem_carrier(content, run_start) {
            return Carrier::Pem(pem);
        }
        if let Some(mime) = find_data_uri_mime(content, run_start) {
            return Carrier::DataUri(data_uri_magic(mime));
        }
        Carrier::None
    }

    /// Whether `decoded` (the run's own decoded start) matches what this
    /// carrier claims to hold.
    pub(crate) fn matches(&self, decoded: &[u8]) -> bool {
        match self {
            Carrier::None => false,
            Carrier::DataUri(magic) => magic.is_some_and(|m| decoded.starts_with(m)),
            Carrier::Pem(pem) => pem.matches(decoded),
        }
    }
}

/// Bytes of decoded prefix needed to check any carrier's magic (the longest
/// is 4 bytes) — enough regardless of which candidate settles the check.
pub(crate) const CARRIER_MAGIC_PREFIX_BYTES: usize = 8;

impl PemArmor {
    fn matches(&self, decoded: &[u8]) -> bool {
        if self.is_legacy_encrypted {
            return true; // ciphertext — no magic to check
        }
        let Some(&first) = decoded.first() else {
            return false;
        };
        if first == 0x30 {
            return true; // DER SEQUENCE
        }
        self.is_pgp && first & 0x80 != 0 // OpenPGP packet tag
    }
}

/// Find a PEM carrier for the run starting at `run_start`: walk backward
/// through the text lines ending there (independent of run boundaries — a
/// run can start mid-line, since a header value's last word is itself a run
/// byte). Up to [`PEM_LOOKBACK_LINES`] blank/`Key: value`-header lines are
/// tolerated before a `-----BEGIN ` line; anything else, including a line
/// longer than [`MAX_PEM_LINE_BYTES`], means no carrier.
fn find_pem_carrier(content: &[u8], run_start: usize) -> Option<PemArmor> {
    let mut end = run_start;
    let mut is_legacy_encrypted = false;

    for _ in 0..PEM_LOOKBACK_LINES {
        if end == 0 {
            return None;
        }
        let floor = end.saturating_sub(MAX_PEM_LINE_BYTES + 1); // +1: the '\n' before a line of exactly the cap
        let start = match content[floor..end].iter().rposition(|&b| b == b'\n') {
            Some(p) => floor + p + 1,
            None if floor == 0 => 0,
            None => return None, // line longer than the cap
        };
        let line_end = if end > start && content[end - 1] == b'\r' {
            end - 1
        } else {
            end
        };
        let line = &content[start..line_end];

        if line.starts_with(b"-----BEGIN ") {
            return Some(PemArmor {
                is_pgp: contains_bytes(line, b"PGP"),
                is_legacy_encrypted,
            });
        }
        if is_blank_line(line) {
            end = start.saturating_sub(1);
            continue;
        }
        if is_header_line(line) {
            if line.starts_with(b"Proc-Type:") && contains_bytes(line, b"ENCRYPTED") {
                is_legacy_encrypted = true;
            }
            end = start.saturating_sub(1);
            continue;
        }
        return None;
    }
    None
}

fn is_blank_line(line: &[u8]) -> bool {
    line.iter().all(|b| b.is_ascii_whitespace())
}

/// Whether `line` looks like a `Key: value` header — a run of alphanumeric/
/// `-` characters, followed by `:`.
fn is_header_line(line: &[u8]) -> bool {
    match line.iter().position(|&b| b == b':') {
        Some(0) => false,
        Some(i) => line[..i]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-'),
        None => false,
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Find the mime type of a data URI whose base64 body starts at `run_start`:
/// the bytes immediately before it must end `;base64,`, with a `data:`
/// prefix within [`MAX_MIME_LOOKBACK`] bytes before that.
fn find_data_uri_mime(content: &[u8], run_start: usize) -> Option<&[u8]> {
    let before = &content[..run_start];
    if !before.ends_with(b";base64,") {
        return None;
    }
    let mime_end = before.len() - b";base64,".len();
    let search_start = mime_end.saturating_sub(MAX_MIME_LOOKBACK);
    let window = &content[search_start..mime_end];
    let data_pos = window.windows(5).rposition(|w| w == b"data:")?;
    Some(&content[search_start + data_pos + 5..mime_end])
}

/// Expected magic bytes for a known mime type carried as a data URI, or
/// `None` for an unrecognized one.
fn data_uri_magic(mime: &[u8]) -> Option<&'static [u8]> {
    BINARY_MAGICS
        .iter()
        .find(|(mimes, _)| mimes.contains(&mime))
        .map(|&(_, magic)| magic)
}
