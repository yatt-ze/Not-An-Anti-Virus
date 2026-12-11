//! Static ZIP reader (§6.2, #86): decodes members from in-memory bytes and
//! never writes them to disk. It reads both views a tool might use, the
//! central directory and a walk of local headers from the first one
//! (resyncing past junk), and decodes each distinct interpretation once,
//! so a zip that tools read differently cannot hide a member behind the
//! view we did not read (§11.8). Stored, deflate and bzip2 are decoded;
//! anything else is a gap.
//!
//! Every gap (encryption, an unsupported method, a limit, damage, a
//! disagreement between views) is reported; none of them is a finding.
//! Hand-written per §3: every offset is bounds-checked and nothing panics.

use std::fmt;
use std::ops::Range;

mod detect;
mod locate;
mod reader;
mod record;

pub use detect::is_zip_format;
pub use reader::read;

const LOCAL_SIG: &[u8] = b"PK\x03\x04";
const CENTRAL_SIG: &[u8] = b"PK\x01\x02";
const END_SIG: &[u8] = b"PK\x05\x06";
const END64_SIG: &[u8] = b"PK\x06\x06";
const LOCATOR_SIG: &[u8] = b"PK\x06\x07";
const DESCRIPTOR_SIG: &[u8] = b"PK\x07\x08";

const LOCAL_LEN: usize = 30;
const CENTRAL_LEN: usize = 46;
const END_LEN: usize = 22;
const LOCATOR_LEN: usize = 20;
const END64_LEN: usize = 56;

/// How far back from the end an end-of-central-directory record can start:
/// the record plus the longest archive comment.
const END_SEARCH_LEN: usize = END_LEN + 0xFFFF;

const FLAG_ENCRYPTED: u16 = 1;
const FLAG_DESCRIPTOR: u16 = 1 << 3;
const FLAG_STRONG_ENCRYPTION: u16 = 1 << 6;
/// Flag bits that change how a member's data is read.
const COMPARED_FLAGS: u16 = FLAG_ENCRYPTED | FLAG_DESCRIPTOR | FLAG_STRONG_ENCRYPTION;

const STORED: u16 = 0;
const DEFLATE: u16 = 8;
const BZIP2: u16 = 12;
/// WinZip AES: the real method is inside an extra field.
const AES: u16 = 99;

const ZIP64_EXTRA: u16 = 0x0001;
/// Info-ZIP Unicode Path: version, CRC-32 of the raw name, UTF-8 name.
const UNICODE_PATH_EXTRA: u16 = 0x7075;
/// The Zip64 marker in a classic 16-bit entry count.
const U16_MAX: u64 = 0xFFFF;
const U32_MAX: u64 = 0xFFFF_FFFF;

/// Budget charged for each member started, decoded or not.
const ENTRY_COST: usize = 1024;

/// Gaps kept in [`ZipRead::gaps`]; the rest are only counted (§11.12).
const MAX_GAPS: usize = 64;
/// Characters of a member name shown; longer names keep both ends.
const MAX_NAME_CHARS: usize = 256;

/// Ceilings for one [`read`] (§6.2). Hitting any of them is a gap, never a
/// finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipLimits {
    /// Headers parsed across both views and every nested zip.
    pub max_entries: usize,
    /// Zip levels read, the outer one included (§6.2's recursion depth).
    pub max_depth: usize,
    /// Decoded bytes kept of one member.
    pub max_member_bytes: usize,
    /// Compressed input plus decoded output plus decode work across the
    /// whole read, nested zips included.
    pub max_read_back_bytes: usize,
    /// Decoded bytes per compressed byte of one member (§6.2's 300:1).
    pub max_ratio: usize,
}

impl Default for ZipLimits {
    fn default() -> Self {
        ZipLimits {
            max_entries: 10_000,
            max_depth: 4,
            max_member_bytes: crate::context::MAX_CONTENT_BYTES,
            max_read_back_bytes: 256 * 1024 * 1024,
            max_ratio: 300,
        }
    }
}

/// A §6.2 extraction limit that stopped part of the read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Limit {
    Entries,
    Depth,
    MemberSize,
    Ratio,
    Budget,
}

/// Damage that kept a member, or a view, from being read in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Damage {
    NoEndRecord,
    NoCentralDirectory,
    CentralDirectoryShort,
    LocalHeaderMissing,
    CutShort,
    Undecodable,
    CrcMismatch,
}

/// A place where tools may read the zip differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Disagreement {
    /// A central-directory entry and its local header differ.
    Headers,
    /// One member's data runs over another's header.
    Overlap,
    /// The walk could not find where a member ends.
    UnknownSize,
    /// A stream ends before the size the central directory gives it.
    StreamEnd,
}

/// Why part of a zip was not inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GapKind {
    Encrypted,
    Method(u16),
    Limit(Limit),
    Damaged(Damage),
    Disagree(Disagreement),
}

impl fmt::Display for GapKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let limit = |what| format!("extraction limit exceeded ({what})");
        let text = match self {
            GapKind::Encrypted => "encrypted member not inspected".to_string(),
            GapKind::Method(m) => format!("compression method {m} not supported"),
            GapKind::Limit(Limit::Entries) => limit("entry count"),
            GapKind::Limit(Limit::Depth) => limit("nesting depth"),
            GapKind::Limit(Limit::MemberSize) => limit("member size"),
            GapKind::Limit(Limit::Ratio) => limit("compression ratio"),
            GapKind::Limit(Limit::Budget) => limit("read budget"),
            GapKind::Damaged(d) => match d {
                Damage::NoEndRecord => "no end of central directory",
                Damage::NoCentralDirectory => "central directory not found",
                Damage::CentralDirectoryShort => "central directory cut short",
                Damage::LocalHeaderMissing => "local header missing",
                Damage::CutShort => "member cut short",
                Damage::Undecodable => "member undecodable",
                Damage::CrcMismatch => "CRC mismatch",
            }
            .to_string(),
            GapKind::Disagree(d) => match d {
                Disagreement::Headers => "central directory and local header disagree",
                Disagreement::Overlap => "entries overlap",
                Disagreement::UnknownSize => "member size unknown to a streaming reader",
                Disagreement::StreamEnd => "stream ends before its recorded size",
            }
            .to_string(),
        };
        f.write_str(&text)
    }
}

/// A gap and the member it is in: `outer.zip!inner` style, or the archive
/// path (empty for the outer zip) when it is about the archive itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub member: String,
    pub kind: GapKind,
}

/// One decoded member, handed to [`read`]'s visitor once however many names
/// it has.
#[derive(Debug)]
pub struct Member<'a> {
    /// Its name, with any nested zips' names before it joined by `!`.
    pub path: &'a str,
    /// Other names the views give the same bytes, prefixed as `path` is;
    /// each is reported as `path` is (§11.8).
    pub aliases: &'a [String],
    pub bytes: Vec<u8>,
    /// `bytes` stops short of the whole member.
    pub cut: bool,
    /// For a nested zip's masked copy, its bytes before masking.
    pub unmasked: Option<Unmasked>,
}

/// A nested zip before [`mask`], so a line crossing an edge of its member
/// data can still be read whole (§6.2, #492).
#[derive(Debug, Clone)]
pub struct Unmasked {
    pub bytes: Vec<u8>,
    /// The spans `mask` blanked.
    pub data_spans: Vec<Range<usize>>,
}

/// What [`read`] could not inspect, and how many members it visited.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZipRead {
    /// The first [`MAX_GAPS`] distinct gaps.
    pub gaps: Vec<Gap>,
    /// Distinct gaps past those.
    pub more_gaps: usize,
    /// Names visited, aliases included.
    pub members: usize,
    /// Budget charged, at most `max_read_back_bytes`.
    pub spent: usize,
    /// Bytes decompressed, nested zips included; stored members not counted.
    pub decoded: usize,
    /// The outer zip's member data that was decoded, sorted and merged:
    /// what [`mask`] blanks for a raw scan (§6.2).
    pub data_spans: Vec<Range<usize>>,
}

/// Overwrites each of `spans` in `bytes` with NUL; spans past the end are cut.
pub fn mask(bytes: &mut [u8], spans: &[Range<usize>]) {
    for span in spans {
        let end = span.end.min(bytes.len());
        if let Some(blanked) = bytes.get_mut(span.start.min(end)..end) {
            blanked.fill(0);
        }
    }
}

/// `spans` sorted by start, empty ones dropped and touching ones merged.
fn merged(mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    spans.retain(|s| s.start < s.end);
    spans.sort_unstable_by_key(|s| s.start);
    let mut out: Vec<Range<usize>> = Vec::with_capacity(spans.len());
    for span in spans {
        match out.last_mut() {
            Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
            _ => out.push(span),
        }
    }
    out
}

fn sig_at(data: &[u8], at: usize, sig: &[u8]) -> bool {
    at.checked_add(sig.len())
        .and_then(|end| data.get(at..end))
        .is_some_and(|b| b == sig)
}

fn le_u16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        d.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn le_u32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le_u64(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        d.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

#[cfg(test)]
pub(crate) mod tests_support;

#[cfg(test)]
mod tests;
