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

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::ops::Range;

use crate::budget::ShareBudget;
use crate::decode::DecodeError;
use crate::source::ByteSource;
use crate::{bzip2, inflate};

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

/// Whether `src` is ZIP-format (§6.2): a local header at offset 0; an end
/// record whose comment ends at the end of `src` and which, by any reading,
/// has entries or a directory record where its size or start puts one; or
/// either that record or the last one, trailing bytes allowed, by any
/// reading of which a directory a reader finds names a local header
/// ([`finds_member`]). `None` if a read in range fails.
pub fn is_zip_format<S: ByteSource + ?Sized>(src: &S) -> Option<bool> {
    let budget = Cell::new(MAX_PROBE_BYTES);
    let len = src.source_len();
    let head = src.read_range(0, len.min(4) as usize)?;
    if head.starts_with(LOCAL_SIG) {
        return Some(true);
    }
    let last_len = len.min(END_LEN as u64);
    if ends_with_entries(&src.read_range(len - last_len, last_len as usize)?) {
        return Some(true);
    }
    let tail_len = len.min(END_SEARCH_LEN as u64);
    let tail_at = len - tail_len;
    let tail = src.read_range(tail_at, tail_len as usize)?;
    let reaching = end_candidates(&tail).find(|&p| comment_end(&tail, p) == Some(tail.len()));
    if let Some(pos) = reaching {
        let found =
            &mut |end: &End| Some(finds_directory(src, end)? || finds_member(src, end, &budget)?);
        if any_reading(src, &tail[pos..], tail_at + pos as u64, found)? {
            return Some(true);
        }
    }
    let last = end_candidates(&tail)
        .next()
        .filter(|&p| Some(p) != reaching);
    if let Some(pos) = last {
        let found = &mut |end: &End| finds_member(src, end, &budget);
        if any_reading(src, &tail[pos..], tail_at + pos as u64, found)? {
            return Some(true);
        }
    }
    Some(false)
}

/// Whether `test` holds for a reading of the end record `record`, which is
/// at `end_at`: its own values, then the Zip64 record its locator names
/// (unzip's, or libarchive's without a signature) and the one just before
/// the locator (Python 3.9's). Readings are tried in that order; `None` if
/// a read in range fails first.
fn any_reading<S: ByteSource + ?Sized>(
    src: &S,
    record: &[u8],
    end_at: u64,
    test: &mut dyn FnMut(&End) -> Option<bool>,
) -> Option<bool> {
    if test(&classic_end(record, end_at)?)? {
        return Some(true);
    }
    let Some(locator_at) = end_at.checked_sub(LOCATOR_LEN as u64) else {
        return Some(false);
    };
    let locator = src.read_range(locator_at, LOCATOR_LEN)?;
    if !locator.starts_with(LOCATOR_SIG) {
        return Some(false);
    }
    let before = locator_at.checked_sub(END64_LEN as u64);
    for (at, unsigned_ok) in [(le_u64(&locator, 8), true), (before, false)] {
        let Some(at) = at else { continue };
        let Some(record) = read_within(src, at, END64_LEN)? else {
            continue;
        };
        let room = src.source_len() - at;
        let taken = record.starts_with(END64_SIG)
            || (unsigned_ok && libarchive_zip64(&locator, &record, room));
        if taken && test(&zip64_end(&record, at)?)? {
            return Some(true);
        }
    }
    Some(false)
}

/// Whether a directory at one of `end`'s [`directory_starts`] names a local
/// header ([`names_local_header`]); yes when `budget` runs out first
/// ([`MAX_PROBE_BYTES`]). `None` if a read in range fails.
fn finds_member<S: ByteSource + ?Sized>(src: &S, end: &End, budget: &Cell<u64>) -> Option<bool> {
    let searched = match end.search_from() {
        Some(from) => match next_record(src, from, budget)? {
            Search::Found(at) => Some(at),
            Search::NotFound => None,
            Search::TooFar => return Some(true),
        },
        None => None,
    };
    for start in directory_starts(end, searched) {
        if names_local_header(src, start, budget)? {
            return Some(true);
        }
    }
    Some(false)
}

/// Directory records [`names_local_header`] reads from one start before it
/// gives up and answers yes (§11.12).
const MAX_PROBED_RECORDS: usize = 64;

/// Where a reader looks for the local header a directory record names at
/// `header`: shifted by `shift`, then, when that is not one, unshifted (unzip
/// retries there).
fn header_offsets(header: u64, shift: i64) -> [Option<u64>; 2] {
    [
        header.checked_add_signed(shift),
        (shift != 0).then_some(header),
    ]
}

/// Whether a directory record at `start`, or one of those after it while
/// they parse, has a local header where [`header_offsets`] look. Yes past
/// [`MAX_PROBED_RECORDS`], or when `budget` can't cover a record. `None` if
/// a read in range fails.
fn names_local_header<S: ByteSource + ?Sized>(
    src: &S,
    start: Start,
    budget: &Cell<u64>,
) -> Option<bool> {
    let mut at = start.at;
    for _ in 0..MAX_PROBED_RECORDS {
        let Some(fixed) = read_within(src, at, CENTRAL_LEN)? else {
            return Some(false);
        };
        if !fixed.starts_with(CENTRAL_SIG) {
            return Some(false);
        }
        let len = [28, 30, 32]
            .iter()
            .filter_map(|&field| le_u16(&fixed, field))
            .fold(CENTRAL_LEN, |len, n| len + usize::from(n));
        let Some(left) = budget.get().checked_sub(len as u64) else {
            return Some(true);
        };
        budget.set(left);
        let Some(record) = read_within(src, at, len)? else {
            return Some(false);
        };
        let Some(entry) = central_at(&record, 0) else {
            return Some(false);
        };
        for header in header_offsets(entry.header, start.shift)
            .into_iter()
            .flatten()
        {
            if read_within(src, header, LOCAL_SIG.len())?.is_some_and(|s| *s == *LOCAL_SIG) {
                return Some(true);
            }
        }
        at += len as u64;
    }
    Some(true)
}

/// Whether `end` has entries or a directory record where its size puts the
/// directory (before or after the stated start) or where it says the
/// directory starts. `None` if a read in range fails.
fn finds_directory<S: ByteSource + ?Sized>(src: &S, end: &End) -> Option<bool> {
    if end.entries != 0 {
        return Some(true);
    }
    let starts = [end.ends_at.checked_sub(end.size), Some(end.stated_start)];
    for start in starts.into_iter().flatten() {
        if read_within(src, start, CENTRAL_SIG.len())?.is_some_and(|s| *s == *CENTRAL_SIG) {
            return Some(true);
        }
    }
    Some(false)
}

/// The `len` bytes at `off`: `Some(None)` if they are not all in `src`,
/// `None` if the read fails.
fn read_within<S: ByteSource + ?Sized>(
    src: &S,
    off: u64,
    len: usize,
) -> Option<Option<Cow<'_, [u8]>>> {
    let fits = off
        .checked_add(len as u64)
        .is_some_and(|end| end <= src.source_len());
    if !fits {
        return Some(None);
    }
    src.read_range(off, len).map(Some)
}

/// The last [`END_LEN`] bytes are an end record with no comment and entries,
/// which [`is_zip_format`] needs nothing more to accept.
fn ends_with_entries(last: &[u8]) -> bool {
    sig_at(last, 0, END_SIG)
        && last.len() == END_LEN
        && le_u16(last, 20) == Some(0)
        && le_u16(last, 10) != Some(0)
}

/// Reads every member of the zip in `data` under `limits`, passing each
/// decoded member to `visit`. A nested zip is read in place of being
/// visited (also visited when its zip data does not start at offset 0, or
/// when it is past the depth limit).
pub fn read(data: &[u8], limits: &ZipLimits, visit: &mut dyn FnMut(Member)) -> ZipRead {
    let mut reader = Reader {
        limits: *limits,
        entries: 0,
        gaps: Vec::new(),
        more_gaps: 0,
        seen_gaps: HashSet::new(),
        members: 0,
        decoded: 0,
        visit,
    };
    let mut shares = ShareBudget::new(limits.max_read_back_bytes);
    let data_spans = reader.archive(data, 1, "", &mut shares);
    ZipRead {
        gaps: reader.gaps,
        more_gaps: reader.more_gaps,
        members: reader.members,
        spent: limits.max_read_back_bytes - shares.remaining(),
        decoded: reader.decoded,
        data_spans,
    }
}

/// Start offsets of `PK\x05\x06` in the last [`END_SEARCH_LEN`] bytes of
/// `data`, nearest the end first.
fn end_candidates(data: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let last = data.len().checked_sub(END_LEN);
    let first = data.len().saturating_sub(END_SEARCH_LEN);
    last.into_iter()
        .flat_map(move |last| (first..=last).rev())
        .filter(move |&p| sig_at(data, p, END_SIG))
}

/// Where the end record at `pos` says its comment ends.
fn comment_end(data: &[u8], pos: usize) -> Option<usize> {
    let len = le_u16(data, pos + 20)?;
    Some(pos + END_LEN + usize::from(len))
}

/// The end records readers use: the last one whose comment ends at the end
/// of the data, and the last one at all (unzip, Python and libarchive,
/// which allow trailing bytes). At most two.
fn end_records(data: &[u8]) -> Vec<usize> {
    let reaching = end_candidates(data).find(|&p| comment_end(data, p) == Some(data.len()));
    let last = end_candidates(data).next().filter(|&p| Some(p) != reaching);
    reaching.into_iter().chain(last).collect()
}

/// What the end records say about the central directory.
#[derive(Debug, PartialEq, Eq)]
struct End {
    /// Where the central directory says it starts, before any prefix shift.
    stated_start: u64,
    size: u64,
    entries: u64,
    /// Where the central directory actually ends: the (Zip64) end record.
    ends_at: u64,
    zip64: bool,
}

impl End {
    /// Where libarchive starts its search for the directory: the stated
    /// start for a Zip64 record, else where the size puts it.
    fn search_from(&self) -> Option<u64> {
        if self.zip64 {
            Some(self.stated_start)
        } else {
            self.ends_at.checked_sub(self.size)
        }
    }
}

/// Whether libarchive takes `record`, the 56 bytes at the offset `locator`
/// names, as a Zip64 end record: it checks the locator's disk fields and
/// the record's size, disk and count fields, never its signature. `room` is
/// how many bytes the file has from the record on.
fn libarchive_zip64(locator: &[u8], record: &[u8], room: u64) -> bool {
    let size = le_u64(record, 4).and_then(|n| n.checked_add(12));
    le_u32(locator, 4) == Some(0)
        && le_u32(locator, 16) == Some(1)
        && size.is_some_and(|n| (END64_LEN as u64..=16384).contains(&n) && n <= room)
        && le_u32(record, 16) == Some(0)
        && le_u32(record, 20) == Some(0)
        && le_u64(record, 24) == le_u64(record, 32)
}

/// The readings of the end record at `pos` in `data`: the Zip64 record a
/// locator before it names (with its signature, or as libarchive takes it
/// without one), the one just before the locator, and the record's own
/// values unless they hold a marker and both Info-ZIP ([`info_zip_takes`])
/// and libarchive take the signed named record. At most three; empty if the
/// end record is cut short.
fn end_readings(data: &[u8], pos: usize) -> Vec<End> {
    let Some(end) = data.get(pos..).and_then(|r| classic_end(r, pos as u64)) else {
        return Vec::new();
    };
    let mut readings: Vec<End> = Vec::new();
    let mut classic = true;
    let locator = pos
        .checked_sub(LOCATOR_LEN)
        .and_then(|at| data.get(at..pos))
        .filter(|l| l.starts_with(LOCATOR_SIG));
    if let Some(locator) = locator {
        let named = le_u64(locator, 8).and_then(|at| usize::try_from(at).ok());
        let before = (pos - LOCATOR_LEN).checked_sub(END64_LEN);
        for (at, unsigned_ok) in [(named, true), (before, false)] {
            let Some(at) = at else { continue };
            let Some(record) = data.get(at..).filter(|r| r.len() >= END64_LEN) else {
                continue;
            };
            let has_sig = record.starts_with(END64_SIG);
            let taken =
                has_sig || (unsigned_ok && libarchive_zip64(locator, record, record.len() as u64));
            let Some(zip64) = zip64_end(record, at as u64).filter(|_| taken) else {
                continue;
            };
            if has_sig && unsigned_ok {
                // Kept for libarchive (and Python) unless it reads this
                // record too, and for unmarked values' own start position.
                classic = !(info_zip_takes(&end, &zip64)
                    && has_marker(&end)
                    && libarchive_zip64(locator, record, record.len() as u64));
            }
            if !readings.contains(&zip64) {
                readings.push(zip64);
            }
        }
    }
    if classic {
        readings.push(end);
    }
    readings
}

/// Whether Info-ZIP reads signed Zip64 record `zip64` in place of classic
/// `end`: only when each classic field holds the all-ones marker or agrees
/// with it. Otherwise it reads `end` alone, at its own position (#363).
fn info_zip_takes(end: &End, zip64: &End) -> bool {
    let agrees = |classic: u64, marker: u64, wide: u64| classic == marker || classic == wide;
    agrees(end.entries, U16_MAX, zip64.entries)
        && agrees(end.size, U32_MAX, zip64.size)
        && agrees(end.stated_start, U32_MAX, zip64.stated_start)
}

/// Whether a classic field of `end` holds the all-ones Zip64 marker.
fn has_marker(end: &End) -> bool {
    end.entries == U16_MAX || end.size == U32_MAX || end.stated_start == U32_MAX
}

/// The values of the classic end record `record`, which is at `pos`.
fn classic_end(record: &[u8], pos: u64) -> Option<End> {
    Some(End {
        entries: u64::from(le_u16(record, 10)?),
        size: u64::from(le_u32(record, 12)?),
        stated_start: u64::from(le_u32(record, 16)?),
        ends_at: pos,
        zip64: false,
    })
}

/// The values of the Zip64 end record `record`, which is at `at`.
fn zip64_end(record: &[u8], at: u64) -> Option<End> {
    Some(End {
        entries: le_u64(record, 32)?,
        size: le_u64(record, 40)?,
        stated_start: le_u64(record, 48)?,
        ends_at: at,
        zip64: true,
    })
}

/// A place a reader starts reading a central directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Start {
    at: u64,
    /// Added to each record's local-header offset.
    shift: i64,
}

impl Start {
    /// A start at `at` for a directory said to start at `stated`.
    fn shifted(at: u64, stated: u64) -> Option<Start> {
        let shift = i64::try_from(i128::from(at) - i128::from(stated)).ok()?;
        Some(Start { at, shift })
    }
}

/// A central directory to read: where it starts, and the most entries and
/// furthest end any reading that starts there gives it.
struct Directory {
    start: Start,
    entries: u64,
    ends_at: u64,
}

/// Where readers look for `end`'s central directory, each shifted by its
/// distance from the stated start: where the size puts it before the end
/// record (Info-ZIP, Python), the stated start, and `searched`, the first
/// record signature libarchive's search reaches ([`End::search_from`]).
/// Distinct; a caller still checks each for a directory signature.
fn directory_starts(end: &End, searched: Option<u64>) -> Vec<Start> {
    let sized = end.ends_at.checked_sub(end.size);
    let mut starts: Vec<Start> = Vec::new();
    for at in [sized, Some(end.stated_start), searched]
        .into_iter()
        .flatten()
    {
        if let Some(start) = Start::shifted(at, end.stated_start) {
            if !starts.contains(&start) {
                starts.push(start);
            }
        }
    }
    starts
}

/// For each of `bases`, the first directory or end record signature at or
/// after it in `data`, where libarchive's search for the directory stops.
/// Each byte is searched at most once.
fn first_records(data: &[u8], bases: &[u64]) -> HashMap<u64, Option<u64>> {
    let mut sorted = bases.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut found = HashMap::new();
    let mut previous: Option<Option<u64>> = None;
    for base in sorted {
        let hit = match previous {
            Some(Some(hit)) if hit >= base => Some(hit),
            Some(None) => None,
            _ => {
                let from = usize::try_from(base).unwrap_or(usize::MAX);
                (from..data.len())
                    .find(|&p| ends_stream(data, p))
                    .map(|p| p as u64)
            }
        };
        found.insert(base, hit);
        previous = Some(hit);
    }
    found
}

/// Bytes one [`is_zip_format`] call reads across all its [`next_record`]
/// searches and [`names_local_header`] records (§11.12).
const MAX_PROBE_BYTES: u64 = 8 << 20;

/// What [`next_record`] reached.
enum Search {
    Found(u64),
    NotFound,
    /// The budget ran out before a signature.
    TooFar,
}

/// The first directory or end record signature at or after `from` in
/// `src`, as [`first_records`] finds it in memory, each chunk charged to
/// `budget`. `None` if a read fails.
fn next_record<S: ByteSource + ?Sized>(src: &S, from: u64, budget: &Cell<u64>) -> Option<Search> {
    const CHUNK: u64 = 64 * 1024;
    let mut at = from;
    loop {
        let len = src.source_len().saturating_sub(at).min(CHUNK);
        if len < END_SIG.len() as u64 {
            return Some(Search::NotFound);
        }
        let len = len.min(budget.get());
        if len < END_SIG.len() as u64 {
            return Some(Search::TooFar);
        }
        budget.set(budget.get() - len);
        let chunk = src.read_range(at, len as usize)?;
        if let Some(p) = (0..chunk.len()).find(|&p| ends_stream(&chunk, p)) {
            return Some(Search::Found(at + p as u64));
        }
        // A signature may straddle the chunk's last three bytes.
        at += len - 3;
    }
}

/// A local file header.
struct Local<'d> {
    name: &'d [u8],
    flags: u16,
    method: u16,
    crc: u32,
    csize: u64,
    usize: u64,
    /// Offset of the member's data.
    start: usize,
    /// It carries a Zip64 extra field, so a data descriptor has 8-byte sizes.
    zip64: bool,
    /// See [`unicode_name`].
    unicode: Option<&'d [u8]>,
}

fn local_at(data: &[u8], at: usize) -> Option<Local<'_>> {
    if !sig_at(data, at, LOCAL_SIG) {
        return None;
    }
    let name_len = usize::from(le_u16(data, at + 26)?);
    let extra_len = usize::from(le_u16(data, at + 28)?);
    let name_at = at.checked_add(LOCAL_LEN)?;
    let name = data.get(name_at..name_at.checked_add(name_len)?)?;
    let extra_at = name_at + name_len;
    let extra = data.get(extra_at..extra_at.checked_add(extra_len)?)?;
    let mut csize = u64::from(le_u32(data, at + 18)?);
    let mut usize = u64::from(le_u32(data, at + 22)?);
    let zip64 = extra_field(extra, ZIP64_EXTRA);
    if let Some(field) = zip64 {
        let mut values = Zip64Values(field);
        values.take_if(&mut usize);
        values.take_if(&mut csize);
    }
    Some(Local {
        name,
        flags: le_u16(data, at + 6)?,
        method: le_u16(data, at + 8)?,
        crc: le_u32(data, at + 14)?,
        csize,
        usize,
        start: extra_at + extra_len,
        zip64: zip64.is_some(),
        unicode: unicode_name(extra, name),
    })
}

/// A central-directory entry.
struct Central {
    name: Vec<u8>,
    flags: u16,
    method: u16,
    crc: u32,
    csize: u64,
    usize: u64,
    header: u64,
    /// Bytes the record takes.
    len: usize,
    /// See [`unicode_name`].
    unicode: Option<Vec<u8>>,
}

fn central_at(data: &[u8], at: usize) -> Option<Central> {
    if !sig_at(data, at, CENTRAL_SIG) {
        return None;
    }
    let name_len = usize::from(le_u16(data, at + 28)?);
    let extra_len = usize::from(le_u16(data, at + 30)?);
    let comment_len = usize::from(le_u16(data, at + 32)?);
    let name_at = at.checked_add(CENTRAL_LEN)?;
    let name = data.get(name_at..name_at.checked_add(name_len)?)?;
    let extra_at = name_at + name_len;
    let extra = data.get(extra_at..extra_at.checked_add(extra_len)?)?;
    let len = CENTRAL_LEN + name_len + extra_len + comment_len;
    data.get(at..at.checked_add(len)?)?;
    let mut usize = u64::from(le_u32(data, at + 24)?);
    let mut csize = u64::from(le_u32(data, at + 20)?);
    let mut header = u64::from(le_u32(data, at + 42)?);
    if let Some(field) = extra_field(extra, ZIP64_EXTRA) {
        let mut values = Zip64Values(field);
        values.take_if(&mut usize);
        values.take_if(&mut csize);
        values.take_if(&mut header);
    }
    Some(Central {
        name: name.to_vec(),
        flags: le_u16(data, at + 8)?,
        method: le_u16(data, at + 10)?,
        crc: le_u32(data, at + 16)?,
        csize,
        usize,
        header,
        len,
        unicode: unicode_name(extra, name).map(<[u8]>::to_vec),
    })
}

/// The name in the first Unicode Path extra field, if its CRC matches the
/// header's `raw` name and it is non-empty UTF-8, as bsdtar requires; bsdtar
/// ignores the version byte, so it is not checked (#356).
fn unicode_name<'d>(extra: &'d [u8], raw: &[u8]) -> Option<&'d [u8]> {
    let field = extra_field(extra, UNICODE_PATH_EXTRA)?;
    let name = field.get(5..).filter(|n| !n.is_empty())?;
    let crc = le_u32(field, 1)?;
    (crc == inflate::crc32_extend(0, raw) && std::str::from_utf8(name).is_ok()).then_some(name)
}

/// The data of the first extra field with `id`.
fn extra_field(mut extra: &[u8], id: u16) -> Option<&[u8]> {
    while extra.len() >= 4 {
        let size = usize::from(le_u16(extra, 2)?);
        let body = extra.get(4..4 + size)?;
        if le_u16(extra, 0)? == id {
            return Some(body);
        }
        extra = &extra[4 + size..];
    }
    None
}

/// A Zip64 extra field's values, each present only for a field whose 32-bit
/// value is `0xFFFFFFFF`, in field order.
struct Zip64Values<'d>(&'d [u8]);

impl Zip64Values<'_> {
    fn take_if(&mut self, value: &mut u64) {
        if *value != U32_MAX {
            return;
        }
        if let Some(v) = le_u64(self.0, 0) {
            *value = v;
            self.0 = &self.0[8..];
        }
    }
}

/// How far a member's data runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Extent {
    Known(u64),
    /// A self-terminating stream whose end the decode finds.
    Stream,
}

/// One reading of a member: where its data is and how to decode it.
#[derive(Debug, Clone)]
struct Item {
    name: Vec<u8>,
    /// Other names merged readings of the same bytes carry (§11.8).
    aliases: Vec<Vec<u8>>,
    header: usize,
    start: usize,
    method: u16,
    flags: u16,
    extent: Extent,
    /// The CRC the data must match; `None` for a stream whose descriptor
    /// gives it.
    crc: Option<u32>,
    /// The local header carries Zip64 sizes (descriptor width).
    zip64: bool,
    /// A streaming reader finds this member's end by decoding and walks on
    /// from there, so an early end resumes the walk.
    verify_end: bool,
}

/// Interpretations with equal keys decode the same bytes the same way.
type Key = (usize, u16, Extent, bool);

impl Item {
    fn encrypted(&self) -> bool {
        self.flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION) != 0 || self.method == AES
    }

    fn key(&self) -> Key {
        (self.start, self.method, self.extent, self.encrypted())
    }

    /// Allowance to read it in full: input plus output at 1:1.
    fn cost(&self, data_len: usize) -> u64 {
        match self.extent {
            Extent::Known(n) => n,
            Extent::Stream => data_len.saturating_sub(self.start) as u64,
        }
        .saturating_mul(2)
    }

    /// Adds `name` unless it displays as one the item already has.
    fn add_alias(&mut self, name: &[u8]) {
        let shown = display_name(name);
        let known = std::iter::once(&self.name)
            .chain(&self.aliases)
            .any(|n| display_name(n) == shown);
        if !known {
            self.aliases.push(name.to_vec());
        }
    }

    fn from_local(header: usize, local: &Local) -> Self {
        let mut item = Item {
            name: local.name.to_vec(),
            aliases: Vec::new(),
            header,
            start: local.start,
            method: local.method,
            flags: local.flags,
            extent: Extent::Known(local.csize),
            crc: Some(local.crc),
            zip64: local.zip64,
            verify_end: false,
        };
        if let Some(name) = local.unicode {
            item.add_alias(name);
        }
        item
    }
}

/// Where a local-header walk resumes: at `pos`, past a data descriptor
/// first when `descriptor` is set (its value: Zip64 sizes).
#[derive(Debug, Clone, Copy)]
struct Walk {
    pos: usize,
    descriptor: Option<bool>,
}

/// A directory or end record signature at `at`: where a streaming reader
/// stops.
fn ends_stream(data: &[u8], at: usize) -> bool {
    [CENTRAL_SIG, END_SIG, END64_SIG]
        .iter()
        .any(|sig| sig_at(data, at, sig))
}

/// What a resync search reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resumed {
    /// A local header signature: the walk goes on from it.
    Header(usize),
    /// A directory or end record signature, or the end of the data.
    End,
    /// The budget ran out first.
    BudgetCut,
}

/// Where a walk stopped at junk resumes: each byte of one archive is
/// searched at most once, however many walks stop (§6.2).
#[derive(Debug, Default)]
struct Resync {
    /// Ranges already searched, start -> end, non-empty and merged.
    searched: BTreeMap<usize, usize>,
    /// Every signature that starts inside `searched`; true for a local
    /// header. A search stops at its first hit, so this stays complete.
    found: BTreeMap<usize, bool>,
}

impl Resync {
    /// Records `start..end` as searched, merging touching ranges; ignores
    /// an empty range.
    fn mark(&mut self, mut start: usize, mut end: usize) {
        if start >= end {
            return;
        }
        if let Some((&s, &e)) = self.searched.range(..=start).next_back() {
            if e >= start {
                start = s;
                end = end.max(e);
                self.searched.remove(&s);
            }
        }
        while let Some((&s, &e)) = self.searched.range(start..).next() {
            if s > end {
                break;
            }
            end = end.max(e);
            self.searched.remove(&s);
        }
        self.searched.insert(start, end);
    }

    /// The first local header, directory or end record signature at or
    /// after `from`, charging `shares` for each byte not searched before.
    fn next(&mut self, data: &[u8], from: usize, shares: &mut ShareBudget) -> Resumed {
        let resumed = |local: bool, at: usize| {
            if local {
                Resumed::Header(at)
            } else {
                Resumed::End
            }
        };
        let mut at = from;
        while at < data.len() {
            if let Some((_, &e)) = self.searched.range(..=at).next_back().filter(|r| *r.1 > at) {
                if let Some((&sig, &local)) = self.found.range(at..e).next() {
                    return resumed(local, sig);
                }
                at = e;
                continue;
            }
            // `at` is not searched, so the next searched range starts past it.
            let stop = self
                .searched
                .range(at..)
                .next()
                .map_or(data.len(), |(&s, _)| s.min(data.len()));
            let room = shares.remaining();
            if room == 0 {
                return Resumed::BudgetCut;
            }
            let end = stop.min(at.saturating_add(room));
            let hit = (at..end).find(|&p| sig_at(data, p, LOCAL_SIG) || ends_stream(data, p));
            let upto = hit.map_or(end, |p| p + 1);
            shares.charge(upto - at);
            self.mark(at, upto);
            if let Some(sig) = hit {
                let local = sig_at(data, sig, LOCAL_SIG);
                self.found.insert(sig, local);
                return resumed(local, sig);
            }
            if end < stop {
                return Resumed::BudgetCut;
            }
            at = stop;
        }
        Resumed::End
    }
}

fn decodable(method: u16) -> bool {
    matches!(method, STORED | DEFLATE | BZIP2)
}

struct Reader<'v> {
    limits: ZipLimits,
    entries: usize,
    gaps: Vec<Gap>,
    more_gaps: usize,
    /// (member, kind) already reported.
    seen_gaps: HashSet<(String, GapKind)>,
    members: usize,
    decoded: usize,
    visit: &'v mut dyn FnMut(Member),
}

impl Reader<'_> {
    fn gap(&mut self, member: &str, kind: GapKind) {
        if !self.seen_gaps.insert((member.to_string(), kind)) {
            return;
        }
        if self.gaps.len() < MAX_GAPS {
            self.gaps.push(Gap {
                member: member.to_string(),
                kind,
            });
        } else {
            self.more_gaps += 1;
        }
    }

    /// Counts one header; false (and a gap) past `max_entries`.
    fn count_entry(&mut self, archive: &str) -> bool {
        if self.entries >= self.limits.max_entries {
            self.gap(archive, GapKind::Limit(Limit::Entries));
            return false;
        }
        self.entries += 1;
        true
    }

    /// Reads one zip level: both views, then every interpretation, cheapest
    /// first. `prefix` is the nesting path (`""` or `"a.zip!"`). Returns the
    /// member data it decoded in `data`, sorted and merged.
    fn archive(
        &mut self,
        data: &[u8],
        depth: usize,
        prefix: &str,
        shares: &mut ShareBudget,
    ) -> Vec<Range<usize>> {
        let archive = prefix.strip_suffix('!').unwrap_or(prefix);
        let mut queue = Vec::new();
        // Local-header offset -> the central directory's sizes and CRC.
        let mut by_header: HashMap<usize, Sizes> = HashMap::new();
        let mut resync = Resync::default();
        let ends = end_records(data);
        if ends.is_empty() {
            self.gap(archive, GapKind::Damaged(Damage::NoEndRecord));
        } else {
            self.central(data, &ends, archive, &mut queue, &mut by_header);
        }
        let mut walks: Vec<Walk> = data
            .windows(4)
            .position(|w| w == LOCAL_SIG)
            .map(|pos| Walk {
                pos,
                descriptor: None,
            })
            .into_iter()
            .collect();
        let mut walked = HashSet::new();
        let mut done: HashSet<Key> = HashSet::new();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut decoded: Vec<Range<usize>> = Vec::new();
        loop {
            let mut blocked = Vec::new();
            while let Some(walk) = walks.pop() {
                self.walk(
                    data,
                    walk,
                    archive,
                    &by_header,
                    &mut walked,
                    &mut resync,
                    &mut queue,
                    &mut blocked,
                    shares,
                );
            }
            let round = dedup(std::mem::take(&mut queue), &done);
            let blocked = dedup(blocked, &done);
            if round.is_empty() && blocked.is_empty() {
                break;
            }
            let mut round = round;
            round.sort_by_key(|i| (i.cost(data.len()), i.header, i.method));
            let total = round.len() + blocked.len();
            let streams = blocked.len();
            for (rank, item) in round.into_iter().chain(blocked).enumerate() {
                done.insert(item.key());
                // A stream's end decides what the walk reads next: keep a part back.
                let reserve = usize::from(rank >= total - streams);
                shares.start_share(total - rank + reserve);
                let next =
                    self.member(data, &item, depth, prefix, shares, &mut spans, &mut decoded);
                walks.extend(next);
            }
        }
        // The longest reading of each header is the one that can overrun the next.
        spans.sort_unstable_by_key(|&(header, end)| (header, std::cmp::Reverse(end)));
        spans.dedup_by_key(|s| s.0);
        if spans.windows(2).any(|w| w[1].0 < w[0].1) {
            self.gap(archive, GapKind::Disagree(Disagreement::Overlap));
        }
        merged(decoded)
    }

    /// Queues every central-directory entry, from each distinct start of
    /// each reading of each end record in `ends` (§6.2). Records past
    /// the entry count are read while they parse and end before the end
    /// record; a record signature past the count that is not read makes the
    /// directory short.
    fn central(
        &mut self,
        data: &[u8],
        ends: &[usize],
        archive: &str,
        queue: &mut Vec<Item>,
        by_header: &mut HashMap<usize, Sizes>,
    ) {
        let readings: Vec<End> = ends.iter().flat_map(|&p| end_readings(data, p)).collect();
        let index = |at: u64| usize::try_from(at).unwrap_or(usize::MAX);
        let bases: Vec<u64> = readings.iter().filter_map(End::search_from).collect();
        let searched = first_records(data, &bases);
        let mut dirs: Vec<Directory> = Vec::new();
        for end in &readings {
            let hit = end
                .search_from()
                .and_then(|b| searched.get(&b).copied().flatten());
            for start in directory_starts(end, hit) {
                if !sig_at(data, index(start.at), CENTRAL_SIG) {
                    continue;
                }
                match dirs.iter_mut().find(|d| d.start == start) {
                    Some(d) => {
                        d.entries = d.entries.max(end.entries);
                        d.ends_at = d.ends_at.max(end.ends_at);
                    }
                    None => dirs.push(Directory {
                        start,
                        entries: end.entries,
                        ends_at: end.ends_at,
                    }),
                }
            }
        }
        // No directory is a gap unless every reading says the zip is empty.
        let empty = !readings.is_empty() && readings.iter().all(|e| e.entries == 0 && e.size == 0);
        if dirs.is_empty() && !empty {
            self.gap(archive, GapKind::Damaged(Damage::NoCentralDirectory));
        }
        for dir in dirs {
            let ends_at = index(dir.ends_at);
            let shift = dir.start.shift;
            let mut at = index(dir.start.at);
            let mut n = 0u64;
            loop {
                let counted = n < dir.entries;
                let parsed = central_at(data, at);
                let overrun = !counted
                    && parsed
                        .as_ref()
                        .is_some_and(|e| at.saturating_add(e.len) > ends_at);
                let Some(entry) = parsed.filter(|_| !overrun) else {
                    // Short: fewer records than the count, or a record left unread.
                    if counted || sig_at(data, at, CENTRAL_SIG) {
                        self.gap(archive, GapKind::Damaged(Damage::CentralDirectoryShort));
                    }
                    break;
                };
                if !self.count_entry(archive) {
                    return;
                }
                at += entry.len;
                n += 1;
                self.central_entry(data, &entry, shift, archive, queue, by_header);
            }
        }
    }

    /// Queues a central entry, and its local header's own reading when the
    /// two disagree.
    fn central_entry(
        &mut self,
        data: &[u8],
        entry: &Central,
        shift: i64,
        archive: &str,
        queue: &mut Vec<Item>,
        by_header: &mut HashMap<usize, Sizes>,
    ) {
        let label = member_label(archive, &entry.name);
        let local = header_offsets(entry.header, shift)
            .into_iter()
            .flatten()
            .filter_map(|h| usize::try_from(h).ok())
            .find_map(|h| Some((h, local_at(data, h)?)));
        let Some((header, local)) = local else {
            self.gap(&label, GapKind::Damaged(Damage::LocalHeaderMissing));
            return;
        };
        let sizes = Sizes {
            csize: entry.csize,
            usize: entry.usize,
            crc: entry.crc,
        };
        by_header.entry(header).or_insert(sizes);
        let mut item = Item {
            name: entry.name.clone(),
            method: entry.method,
            flags: entry.flags,
            extent: Extent::Known(entry.csize),
            crc: Some(entry.crc),
            aliases: Vec::new(),
            ..Item::from_local(header, &local)
        };
        // Names from both headers' Unicode Path fields, which may disagree.
        for name in [entry.unicode.as_deref(), local.unicode]
            .into_iter()
            .flatten()
        {
            item.add_alias(name);
        }
        enqueue(queue, item, entry.usize);
        let streamed = local.flags & FLAG_DESCRIPTOR != 0;
        let differs = local.name != entry.name.as_slice()
            || local.method != entry.method
            || (local.flags ^ entry.flags) & COMPARED_FLAGS != 0
            || (!streamed
                && (local.crc != entry.crc
                    || local.csize != entry.csize
                    || local.usize != entry.usize));
        if differs {
            self.gap(&label, GapKind::Disagree(Disagreement::Headers));
            let mut own = Item::from_local(header, &local);
            let mut usize = local.usize;
            if streamed {
                own.extent = Extent::Known(entry.csize);
                own.crc = Some(entry.crc);
                usize = entry.usize;
            }
            enqueue(queue, own, usize);
        }
    }

    /// Walks local headers from `walk` as a streaming reader would, queueing
    /// each member. At junk it resumes at the next local header `resync`
    /// finds (§6.2). Stops at a directory or end record signature, at a
    /// header already walked, or at a stream whose end only a decode can
    /// find (pushed to `blocked`).
    #[allow(clippy::too_many_arguments)]
    fn walk(
        &mut self,
        data: &[u8],
        walk: Walk,
        archive: &str,
        by_header: &HashMap<usize, Sizes>,
        walked: &mut HashSet<usize>,
        resync: &mut Resync,
        queue: &mut Vec<Item>,
        blocked: &mut Vec<Item>,
        shares: &mut ShareBudget,
    ) {
        let mut pos = match walk.descriptor {
            Some(zip64) => skip_descriptor(data, walk.pos, zip64),
            None => walk.pos,
        };
        while walked.insert(pos) {
            let Some(local) = local_at(data, pos) else {
                if ends_stream(data, pos) {
                    return;
                }
                match resync.next(data, pos.saturating_add(1), shares) {
                    Resumed::Header(at) => pos = at,
                    Resumed::End => return,
                    Resumed::BudgetCut => {
                        self.gap(archive, GapKind::Limit(Limit::Budget));
                        return;
                    }
                }
                continue;
            };
            // A header the central directory names was counted there.
            if !by_header.contains_key(&pos) && !self.count_entry(archive) {
                return;
            }
            let mut item = Item::from_local(pos, &local);
            let streamed = local.flags & FLAG_DESCRIPTOR != 0;
            let mut usize = local.usize;
            let extent = if !streamed {
                Some(local.csize)
            } else if let Some(sizes) = by_header.get(&pos) {
                item.verify_end = matches!(local.method, DEFLATE | BZIP2);
                item.crc = Some(sizes.crc);
                usize = sizes.usize;
                Some(sizes.csize)
            } else if local.method == STORED {
                let limit = shares.remaining();
                let (found, scanned) = find_stored_end(data, local.start, local.zip64, limit);
                shares.charge(scanned);
                let stopped = data.len().saturating_sub(local.start) > limit;
                if found.is_none() && stopped {
                    let label = member_label(archive, local.name);
                    self.gap(&label, GapKind::Limit(Limit::Budget));
                    return;
                }
                found.map(|(n, crc)| {
                    item.crc = Some(crc);
                    usize = n;
                    n
                })
            } else if decodable(local.method) && !item.encrypted() {
                item.extent = Extent::Stream;
                item.crc = None;
                blocked.push(item);
                return;
            } else {
                None
            };
            let Some(n) = extent else {
                let label = member_label(archive, local.name);
                if item.encrypted() {
                    self.gap(&label, GapKind::Encrypted);
                } else if !decodable(local.method) {
                    self.gap(&label, GapKind::Method(local.method));
                }
                self.gap(&label, GapKind::Disagree(Disagreement::UnknownSize));
                return;
            };
            item.extent = Extent::Known(n);
            enqueue(queue, item, usize);
            let Some(end) = usize::try_from(n)
                .ok()
                .and_then(|n| local.start.checked_add(n))
            else {
                return;
            };
            pos = if streamed {
                skip_descriptor(data, end, local.zip64)
            } else {
                end
            };
        }
    }

    /// Decodes one interpretation under the current share and hands it on,
    /// adding the data it consumed to `decoded`. Returns where the walk
    /// resumes when decoding found a stream's end.
    #[allow(clippy::too_many_arguments)]
    fn member(
        &mut self,
        data: &[u8],
        item: &Item,
        depth: usize,
        prefix: &str,
        shares: &mut ShareBudget,
        spans: &mut Vec<(usize, usize)>,
        decoded: &mut Vec<Range<usize>>,
    ) -> Option<Walk> {
        let label = format!("{prefix}{}", display_name(&item.name));
        shares.charge(ENTRY_COST);
        let known = match item.extent {
            Extent::Known(n) => Some(usize::try_from(n).unwrap_or(usize::MAX)),
            Extent::Stream => None,
        };
        if let Some(n) = known {
            spans.push((item.header, item.start.saturating_add(n)));
        }
        if item.encrypted() {
            self.gap(&label, GapKind::Encrypted);
            return None;
        }
        if !decodable(item.method) {
            self.gap(&label, GapKind::Method(item.method));
            return None;
        }
        let avail = data.get(item.start..).unwrap_or_default();
        let want = known.unwrap_or(avail.len());
        let present = &avail[..want.min(avail.len())];
        let missing = want > avail.len();
        let share = shares.entry_remaining() / 2;
        let input = &present[..present.len().min(share)];
        let by_share = input.len() < present.len();
        let block = if item.method == BZIP2 {
            bzip2::block_size(input).unwrap_or(0)
        } else {
            0
        };
        if share == 0 || block > share {
            self.gap(&label, GapKind::Limit(Limit::Budget));
            return None;
        }
        if known.is_some() {
            shares.charge(input.len().max(block));
        }
        let max_paid = shares.entry_remaining();
        let ratio_cap = match known {
            Some(n) => self.limits.max_ratio.saturating_mul(n.max(1)),
            None => usize::MAX,
        };
        let cap = self.limits.max_member_bytes.min(max_paid).min(ratio_cap);
        let mut bytes = Vec::new();
        let (used, work, capped, result) = match item.method {
            STORED => {
                let n = input.len().min(cap);
                bytes.extend_from_slice(&input[..n]);
                let result = if n < input.len() {
                    Err(DecodeError::BudgetExceeded)
                } else {
                    Ok(())
                };
                (n, 0, false, result)
            }
            DEFLATE => {
                let (used, paid, result) =
                    inflate::inflate_metered_to(input, cap, max_paid, &mut |b| {
                        bytes.extend_from_slice(b)
                    });
                (
                    used,
                    paid.work.saturating_sub(paid.output),
                    paid.capped,
                    result,
                )
            }
            _ => {
                let (out, used, result) = bzip2::bzip2_decompress_consumed(input, cap);
                bytes = out;
                (used, 0, false, result)
            }
        };
        decoded.push(item.start..item.start.saturating_add(used));
        if known.is_none() {
            shares.charge(used.max(block));
            spans.push((item.header, item.start.saturating_add(used)));
        }
        shares.charge(bytes.len());
        shares.charge(work);
        if item.method != STORED {
            self.decoded = self.decoded.saturating_add(bytes.len());
        }

        let mut cut = true;
        match result {
            Ok(()) if missing => self.gap(&label, GapKind::Damaged(Damage::CutShort)),
            Ok(()) if by_share && item.method == STORED => {
                self.gap(&label, GapKind::Limit(Limit::Budget))
            }
            Ok(()) => cut = false,
            Err(DecodeError::BudgetExceeded) => {
                // Output short of `cap` means the inflate work cap stopped it.
                let limit = if capped || cap == max_paid || bytes.len() < cap {
                    Limit::Budget
                } else if cap == self.limits.max_member_bytes {
                    Limit::MemberSize
                } else if cap == ratio_cap {
                    Limit::Ratio
                } else {
                    Limit::Budget
                };
                self.gap(&label, GapKind::Limit(limit));
            }
            Err(DecodeError::Truncated) if by_share => {
                self.gap(&label, GapKind::Limit(Limit::Budget))
            }
            Err(DecodeError::Truncated) => self.gap(&label, GapKind::Damaged(Damage::CutShort)),
            Err(DecodeError::ChecksumMismatch) => {
                self.gap(&label, GapKind::Damaged(Damage::CrcMismatch))
            }
            Err(_) => self.gap(&label, GapKind::Damaged(Damage::Undecodable)),
        }

        let end = item.start.saturating_add(used);
        let mut resume = None;
        if !cut {
            let crc = match known {
                Some(_) => item.crc,
                None => descriptor_crc(data, end),
            };
            if crc.is_some_and(|crc| inflate::crc32_extend(0, &bytes) != crc) {
                self.gap(&label, GapKind::Damaged(Damage::CrcMismatch));
            }
            // A known extent may overstate the input the decoder consumed.
            if bytes.len() > self.limits.max_ratio.saturating_mul(used.max(1)) {
                self.gap(&label, GapKind::Limit(Limit::Ratio));
            }
            let decoded = matches!(item.method, DEFLATE | BZIP2);
            let ends_early = decoded && known.is_some_and(|n| n != used);
            if ends_early {
                self.gap(&label, GapKind::Disagree(Disagreement::StreamEnd));
            }
            // Only a streaming reader goes on from where the stream ended.
            if known.is_none() || (ends_early && item.verify_end) {
                resume = Some(Walk {
                    pos: end,
                    descriptor: Some(item.zip64),
                });
            }
        }
        if !bytes.is_empty() {
            let aliases: Vec<String> = item
                .aliases
                .iter()
                .map(|name| format!("{prefix}{}", display_name(name)))
                .collect();
            self.deliver(&label, &aliases, bytes, cut, depth, shares);
        }
        resume
    }

    /// Visits a decoded member once, or reads it as a nested zip under
    /// `label`. A nested zip is also visited: whole when it has a prefix,
    /// else after the read with its decoded member data blanked (§6.2).
    fn deliver(
        &mut self,
        label: &str,
        aliases: &[String],
        bytes: Vec<u8>,
        cut: bool,
        depth: usize,
        shares: &mut ShareBudget,
    ) {
        let nested = is_zip_format(bytes.as_slice()) == Some(true);
        let past_depth = nested && depth >= self.limits.max_depth;
        if past_depth {
            self.gap(label, GapKind::Limit(Limit::Depth));
        }
        // Charged before the nested read, which may spend the whole share.
        let names = self.charge_aliases(aliases, shares);
        if !nested || past_depth {
            self.visit_once(label, &names, bytes, cut);
            return;
        }
        // Anything before the first local header is visited too: a leading
        // end record can carry shell lines `sh` runs (#360).
        let at_start = bytes.starts_with(LOCAL_SIG);
        if !at_start {
            self.visit_once(label, &names, bytes.clone(), cut);
        }
        let mut inner = ShareBudget::new(shares.entry_remaining());
        let before = inner.remaining();
        let data_spans = self.archive(&bytes, depth + 1, &format!("{label}!"), &mut inner);
        shares.charge(before - inner.remaining());
        if at_start {
            let mut masked = bytes.clone();
            mask(&mut masked, &data_spans);
            let unmasked = Unmasked { bytes, data_spans };
            self.visit_masked(label, &names, masked, cut, Some(unmasked));
        }
    }

    /// The `aliases` that fit the entry's share at [`ENTRY_COST`] each,
    /// charged; the rest are budget gaps.
    fn charge_aliases(&mut self, aliases: &[String], shares: &mut ShareBudget) -> Vec<String> {
        let mut names = Vec::with_capacity(aliases.len());
        for name in aliases {
            if shares.entry_remaining() < ENTRY_COST {
                self.gap(name, GapKind::Limit(Limit::Budget));
                continue;
            }
            shares.charge(ENTRY_COST);
            names.push(name.clone());
        }
        names
    }

    /// Hands `bytes` to the visitor once, under `label` and `names`.
    fn visit_once(&mut self, label: &str, names: &[String], bytes: Vec<u8>, cut: bool) {
        self.visit_masked(label, names, bytes, cut, None);
    }

    /// [`Self::visit_once`] with the member's [`Unmasked`] bytes.
    fn visit_masked(
        &mut self,
        label: &str,
        names: &[String],
        bytes: Vec<u8>,
        cut: bool,
        unmasked: Option<Unmasked>,
    ) {
        self.members += 1 + names.len();
        (self.visit)(Member {
            path: label,
            aliases: names,
            bytes,
            cut,
            unmasked,
        });
    }
}

/// A member's sizes and CRC as the central directory records them.
#[derive(Debug, Clone, Copy)]
struct Sizes {
    csize: u64,
    usize: u64,
    crc: u32,
}

/// Queues `item`, and for a stored member whose uncompressed size `usize`
/// differs from its extent also the reading of that many bytes (ditto's).
fn enqueue(queue: &mut Vec<Item>, item: Item, usize: u64) {
    let alternative = match item.extent {
        Extent::Known(n) if item.method == STORED && n != usize => Some(Item {
            extent: Extent::Known(usize),
            ..item.clone()
        }),
        _ => None,
    };
    queue.push(item);
    queue.extend(alternative);
}

/// `items` without those already decoded, one per key; a merged item keeps
/// every name that displays differently and checks its stream end if any
/// copy does.
fn dedup(items: Vec<Item>, done: &HashSet<Key>) -> Vec<Item> {
    let mut index: HashMap<Key, usize> = HashMap::new();
    let mut out: Vec<Item> = Vec::new();
    let mut shown: Vec<HashSet<String>> = Vec::new();
    for item in items {
        let key = item.key();
        if done.contains(&key) {
            continue;
        }
        match index.get(&key) {
            Some(&i) => {
                let kept = &mut out[i];
                kept.verify_end |= item.verify_end;
                for name in std::iter::once(item.name).chain(item.aliases) {
                    if shown[i].insert(display_name(&name)) {
                        kept.aliases.push(name);
                    }
                }
            }
            None => {
                index.insert(key, out.len());
                let names = std::iter::once(&item.name).chain(&item.aliases);
                shown.push(names.map(|n| display_name(n)).collect());
                out.push(item);
            }
        }
    }
    out
}

/// Where the next header is after a data descriptor at `at`: signature
/// optional, sizes 4 or 8 bytes. Prefers the width `zip64` gives, unless
/// only the other lands on a header.
fn skip_descriptor(data: &[u8], at: usize, zip64: bool) -> usize {
    let base = if sig_at(data, at, DESCRIPTOR_SIG) {
        at.saturating_add(4)
    } else {
        at
    };
    let after = |wide: bool| base.saturating_add(if wide { 20 } else { 12 });
    let is_header = |p: usize| sig_at(data, p, LOCAL_SIG) || sig_at(data, p, CENTRAL_SIG);
    if !is_header(after(zip64)) && is_header(after(!zip64)) {
        after(!zip64)
    } else {
        after(zip64)
    }
}

/// The CRC in a data descriptor at `at`, signature optional.
fn descriptor_crc(data: &[u8], at: usize) -> Option<u32> {
    if sig_at(data, at, DESCRIPTOR_SIG) {
        le_u32(data, at.checked_add(4)?)
    } else {
        le_u32(data, at)
    }
}

/// A stored member with a data descriptor and no central entry: the first
/// signed descriptor whose compressed size is its distance from `start`,
/// as a streaming reader finds it. Returns that size and the CRC, and the
/// bytes searched, at most `limit`.
fn find_stored_end(
    data: &[u8],
    start: usize,
    zip64: bool,
    limit: usize,
) -> (Option<(u64, u32)>, usize) {
    let Some(rest) = data.get(start..) else {
        return (None, 0);
    };
    let rest = &rest[..rest.len().min(limit)];
    let found = rest
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == DESCRIPTOR_SIG)
        .find_map(|(n, _)| {
            let at = start + n;
            let size = if zip64 {
                le_u64(data, at + 8)?
            } else {
                u64::from(le_u32(data, at + 8)?)
            };
            (size == n as u64).then(|| (n, size, le_u32(data, at + 4).unwrap_or(0)))
        });
    match found {
        Some((n, size, crc)) => (Some((size, crc)), n + 4),
        None => (None, rest.len()),
    }
}

fn member_label(archive: &str, name: &[u8]) -> String {
    if archive.is_empty() {
        display_name(name)
    } else {
        format!("{archive}!{}", display_name(name))
    }
}

/// A member name for display: up to the first NUL (the name unzip, ditto,
/// bsdtar and Python extract to), lossy UTF-8, control characters replaced,
/// so a name cannot forge report lines. Over [`MAX_NAME_CHARS`], the middle
/// is replaced by `…`, keeping the extension.
fn display_name(name: &[u8]) -> String {
    fn clean(s: &str) -> impl Iterator<Item = char> + '_ {
        s.chars().map(|c| if c.is_control() { '?' } else { c })
    }
    // A name that starts with NUL keeps its whole text, so its label isn't empty.
    let name = match name.split(|&b| b == 0).next() {
        Some(cut) if !cut.is_empty() => cut,
        _ => name,
    };
    let text = String::from_utf8_lossy(name);
    let count = text.chars().count();
    if count <= MAX_NAME_CHARS {
        return clean(&text).collect();
    }
    let half = MAX_NAME_CHARS / 2;
    let at = |n: usize| text.char_indices().nth(n).map_or(text.len(), |(i, _)| i);
    clean(&text[..at(half)])
        .chain(['…'])
        .chain(clean(&text[at(count - half)..]))
        .collect()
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
pub(crate) mod tests_support {
    //! Hand-built zips for tests: each field of both views is settable.

    use super::{CENTRAL_SIG, DESCRIPTOR_SIG, END64_SIG, END_SIG, LOCAL_SIG, LOCATOR_SIG};

    /// `zip` (one with no comment) with its first directory entry replaced
    /// by one copy per name in `names`, extra field and comment dropped.
    pub(crate) fn with_names(zip: &[u8], names: &[String]) -> Vec<u8> {
        let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
        let end = zip.len() - super::END_LEN;
        let field = |at: usize| usize::from(u16::from_le_bytes([zip[cd + at], zip[cd + at + 1]]));
        let len = super::CENTRAL_LEN + field(28) + field(30) + field(32);
        let mut out = zip[..cd].to_vec();
        for name in names {
            let mut e = zip[cd..cd + super::CENTRAL_LEN].to_vec();
            e[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
            e[30..34].fill(0);
            e.extend(name.as_bytes());
            out.extend(e);
        }
        let added = out.len() - cd;
        out.extend(&zip[cd + len..end]);
        let mut eocd = zip[end..].to_vec();
        for at in [8, 10] {
            let count = u16::from_le_bytes([eocd[at], eocd[at + 1]]) + names.len() as u16 - 1;
            eocd[at..at + 2].copy_from_slice(&count.to_le_bytes());
        }
        let size = u32::from_le_bytes(eocd[12..16].try_into().unwrap());
        let size = size - len as u32 + added as u32;
        eocd[12..16].copy_from_slice(&size.to_le_bytes());
        out.extend(eocd);
        out
    }

    pub(crate) fn crc(data: &[u8]) -> u32 {
        crate::inflate::crc32_extend(0, data)
    }

    /// DEFLATE made of stored blocks.
    pub(crate) fn deflate_stored(data: &[u8]) -> Vec<u8> {
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(0xFFFF).collect()
        };
        let mut out = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            out.push(u8::from(i + 1 == chunks.len()));
            let len = chunk.len() as u16;
            out.extend(len.to_le_bytes());
            out.extend((!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    /// LSB-first bit packing for DEFLATE.
    struct Bits {
        out: Vec<u8>,
        acc: u64,
        n: u32,
    }

    impl Bits {
        fn put(&mut self, value: u32, len: u32) {
            self.acc |= u64::from(value) << self.n;
            self.n += len;
            while self.n >= 8 {
                self.out.push(self.acc as u8);
                self.acc >>= 8;
                self.n -= 8;
            }
        }

        /// A Huffman code, most significant bit first.
        fn code(&mut self, code: u32, len: u32) {
            let reversed = code.reverse_bits() >> (32 - len);
            self.put(reversed, len);
        }

        fn finish(mut self) -> Vec<u8> {
            if self.n > 0 {
                self.out.push(self.acc as u8);
            }
            self.out
        }
    }

    /// Fixed-Huffman DEFLATE of `n` copies of `byte`: one literal, then
    /// 258-byte matches at distance 1 (about 160:1).
    pub(crate) fn deflate_run(byte: u8, n: usize) -> Vec<u8> {
        let mut bits = Bits {
            out: Vec::new(),
            acc: 0,
            n: 0,
        };
        bits.put(1, 1);
        bits.put(1, 2);
        let literal = |bits: &mut Bits, b: u8| {
            if b < 144 {
                bits.code(0x30 + u32::from(b), 8);
            } else {
                bits.code(0x190 + u32::from(b - 144), 9);
            }
        };
        if n > 0 {
            literal(&mut bits, byte);
            let rest = n - 1;
            for _ in 0..rest / 258 {
                bits.code(0xC0 + 5, 8); // length 258 (symbol 285)
                bits.code(0, 5); // distance 1
            }
            for _ in 0..rest % 258 {
                literal(&mut bits, byte);
            }
        }
        bits.code(0, 7); // end of block
        bits.finish()
    }

    /// One member as each view records it.
    #[derive(Clone, Debug)]
    pub(crate) struct Spec {
        pub name: Vec<u8>,
        pub method: u16,
        pub flags: u16,
        pub crc: u32,
        pub csize: u64,
        pub usize: u64,
        pub local_name: Vec<u8>,
        pub local_method: u16,
        pub local_flags: u16,
        pub local_crc: u32,
        pub local_csize: u64,
        pub local_usize: u64,
        /// The data as stored.
        pub payload: Vec<u8>,
        /// Write a signed data descriptor after the payload.
        pub descriptor: bool,
        /// Leave it out of the central directory.
        pub hidden: bool,
        /// Bytes written before its local header.
        pub gap_before: Vec<u8>,
        /// Extra fields after any Zip64 one, in the local header and the
        /// directory entry.
        pub local_extra: Vec<u8>,
        pub extra: Vec<u8>,
    }

    impl Spec {
        fn new(name: &str, method: u16, payload: Vec<u8>, plain: &[u8]) -> Self {
            let crc = crc(plain);
            let (csize, usize) = (payload.len() as u64, plain.len() as u64);
            Spec {
                name: name.as_bytes().to_vec(),
                method,
                flags: 0,
                crc,
                csize,
                usize,
                local_name: name.as_bytes().to_vec(),
                local_method: method,
                local_flags: 0,
                local_crc: crc,
                local_csize: csize,
                local_usize: usize,
                payload,
                descriptor: false,
                hidden: false,
                gap_before: Vec::new(),
                local_extra: Vec::new(),
                extra: Vec::new(),
            }
        }

        pub(crate) fn stored(name: &str, data: &[u8]) -> Self {
            Spec::new(name, 0, data.to_vec(), data)
        }

        pub(crate) fn deflated(name: &str, data: &[u8]) -> Self {
            Spec::new(name, 8, deflate_stored(data), data)
        }

        /// Deflated: `n` copies of `byte`, compressed (under 300:1).
        pub(crate) fn run(name: &str, byte: u8, n: usize) -> Self {
            Spec::new(name, 8, deflate_run(byte, n), &vec![byte; n])
        }

        /// Streamed: bit 3 in both views, zero CRC and sizes in the local
        /// header, a signed descriptor after the data.
        pub(crate) fn streamed(mut self) -> Self {
            self.flags |= 8;
            self.local_flags |= 8;
            self.local_crc = 0;
            self.local_csize = 0;
            self.local_usize = 0;
            self.descriptor = true;
            self
        }
    }

    /// An Info-ZIP Unicode Path extra field naming `name`, for raw name
    /// `raw`.
    pub(crate) fn unicode_path(version: u8, raw: &[u8], name: &[u8]) -> Vec<u8> {
        let mut out = super::UNICODE_PATH_EXTRA.to_le_bytes().to_vec();
        out.extend(u16le(5 + name.len() as u64));
        out.push(version);
        out.extend(crc(raw).to_le_bytes());
        out.extend_from_slice(name);
        out
    }

    /// How the archive around the members is written.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct Layout {
        /// Bytes before the zip; offsets are not adjusted for them.
        pub prefix: Vec<u8>,
        pub comment: Vec<u8>,
        /// Sizes and offsets in Zip64 extra fields, with Zip64 end records.
        pub zip64: bool,
        /// Leave out the central directory and end record.
        pub no_end: bool,
    }

    fn u16le(v: u64) -> [u8; 2] {
        (v as u16).to_le_bytes()
    }

    fn u32le(v: u64) -> [u8; 4] {
        (v as u32).to_le_bytes()
    }

    /// The zip `specs` describe.
    pub(crate) fn build(specs: &[Spec], layout: &Layout) -> Vec<u8> {
        let mut body = Vec::new();
        let mut offsets = Vec::new();
        for s in specs {
            body.extend_from_slice(&s.gap_before);
            offsets.push(body.len() as u64);
            let big = |v: u64| if layout.zip64 { 0xFFFF_FFFF } else { v };
            let mut extra = Vec::new();
            if layout.zip64 {
                extra.extend(1u16.to_le_bytes());
                extra.extend(16u16.to_le_bytes());
                extra.extend(s.local_usize.to_le_bytes());
                extra.extend(s.local_csize.to_le_bytes());
            }
            extra.extend_from_slice(&s.local_extra);
            body.extend_from_slice(LOCAL_SIG);
            body.extend(u16le(45));
            body.extend(u16le(u64::from(s.local_flags)));
            body.extend(u16le(u64::from(s.local_method)));
            body.extend([0; 4]);
            body.extend(u32le(u64::from(s.local_crc)));
            body.extend(u32le(big(s.local_csize)));
            body.extend(u32le(big(s.local_usize)));
            body.extend(u16le(s.local_name.len() as u64));
            body.extend(u16le(extra.len() as u64));
            body.extend_from_slice(&s.local_name);
            body.extend(extra);
            body.extend_from_slice(&s.payload);
            if s.descriptor {
                body.extend_from_slice(DESCRIPTOR_SIG);
                body.extend(u32le(u64::from(s.crc)));
                if layout.zip64 {
                    body.extend(s.csize.to_le_bytes());
                    body.extend(s.usize.to_le_bytes());
                } else {
                    body.extend(u32le(s.csize));
                    body.extend(u32le(s.usize));
                }
            }
        }
        if layout.no_end {
            return [layout.prefix.clone(), body].concat();
        }
        let cd_start = body.len() as u64;
        let mut count = 0u64;
        for (s, &offset) in specs.iter().zip(&offsets) {
            if s.hidden {
                continue;
            }
            count += 1;
            let big = |v: u64| if layout.zip64 { 0xFFFF_FFFF } else { v };
            let mut extra = Vec::new();
            if layout.zip64 {
                extra.extend(1u16.to_le_bytes());
                extra.extend(24u16.to_le_bytes());
                extra.extend(s.usize.to_le_bytes());
                extra.extend(s.csize.to_le_bytes());
                extra.extend(offset.to_le_bytes());
            }
            extra.extend_from_slice(&s.extra);
            body.extend_from_slice(CENTRAL_SIG);
            body.extend(u16le(0x031E));
            body.extend(u16le(45));
            body.extend(u16le(u64::from(s.flags)));
            body.extend(u16le(u64::from(s.method)));
            body.extend([0; 4]);
            body.extend(u32le(u64::from(s.crc)));
            body.extend(u32le(big(s.csize)));
            body.extend(u32le(big(s.usize)));
            body.extend(u16le(s.name.len() as u64));
            body.extend(u16le(extra.len() as u64));
            body.extend([0; 6]);
            body.extend(u32le(0o100644 << 16));
            body.extend(u32le(big(offset)));
            body.extend_from_slice(&s.name);
            body.extend(extra);
        }
        let cd_size = body.len() as u64 - cd_start;
        if layout.zip64 {
            let at = body.len() as u64;
            body.extend_from_slice(END64_SIG);
            body.extend(44u64.to_le_bytes());
            body.extend(u16le(45));
            body.extend(u16le(45));
            body.extend([0; 8]);
            body.extend(count.to_le_bytes());
            body.extend(count.to_le_bytes());
            body.extend(cd_size.to_le_bytes());
            body.extend(cd_start.to_le_bytes());
            body.extend_from_slice(LOCATOR_SIG);
            body.extend([0; 4]);
            body.extend(at.to_le_bytes());
            body.extend(1u32.to_le_bytes());
        }
        let small = |v: u64, max: u64| if layout.zip64 { max } else { v };
        body.extend_from_slice(END_SIG);
        body.extend([0; 4]);
        body.extend(u16le(small(count, 0xFFFF)));
        body.extend(u16le(small(count, 0xFFFF)));
        body.extend(u32le(small(cd_size, 0xFFFF_FFFF)));
        body.extend(u32le(small(cd_start, 0xFFFF_FFFF)));
        body.extend(u16le(layout.comment.len() as u64));
        body.extend_from_slice(&layout.comment);
        [layout.prefix.clone(), body].concat()
    }

    pub(crate) fn plain(specs: &[Spec]) -> Vec<u8> {
        build(specs, &Layout::default())
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::*;
    use super::*;

    /// Visited members as (path, bytes, cut).
    type Seen = Vec<(String, Vec<u8>, bool)>;

    fn read_with(data: &[u8], limits: &ZipLimits) -> (Seen, ZipRead) {
        let mut seen = Vec::new();
        let result = read(data, limits, &mut |m: Member| {
            for name in std::iter::once(m.path).chain(m.aliases.iter().map(String::as_str)) {
                seen.push((name.to_string(), m.bytes.clone(), m.cut));
            }
        });
        assert_eq!(result.members, seen.len());
        (seen, result)
    }

    fn read_all(data: &[u8]) -> (Seen, ZipRead) {
        read_with(data, &ZipLimits::default())
    }

    fn kinds(r: &ZipRead) -> Vec<GapKind> {
        r.gaps.iter().map(|g| g.kind).collect()
    }

    fn has_bytes(seen: &Seen, bytes: &[u8]) -> bool {
        seen.iter().any(|(_, b, _)| b == bytes)
    }

    fn is_zip(data: &[u8]) -> bool {
        is_zip_format(data).unwrap()
    }

    #[test]
    fn stored_and_deflated_members_are_read_once_with_no_gaps() {
        let zip = plain(&[
            Spec::stored("a.txt", b"alpha"),
            Spec::deflated("b.txt", b"bravo bravo"),
        ]);
        let (seen, r) = read_all(&zip);
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert_eq!(
            seen,
            vec![
                ("a.txt".to_string(), b"alpha".to_vec(), false),
                ("b.txt".to_string(), b"bravo bravo".to_vec(), false),
            ]
        );
    }

    #[test]
    fn bzip2_member_is_decoded() {
        let packed = include_bytes!("../testdata/bzip2/all_bytes.in");
        let plain_bytes = include_bytes!("../testdata/bzip2/all_bytes.out");
        let mut spec = Spec::stored("b.bin", plain_bytes);
        spec.method = BZIP2;
        spec.local_method = BZIP2;
        spec.payload = packed.to_vec();
        spec.csize = packed.len() as u64;
        spec.local_csize = spec.csize;
        let (seen, r) = read_all(&plain(&[spec]));
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert_eq!(seen[0].1, plain_bytes);
    }

    #[test]
    fn empty_members_and_archives_are_clean() {
        let (seen, r) = read_all(&plain(&[Spec::stored("dir/", b"")]));
        assert!(seen.is_empty() && r.gaps.is_empty(), "{:?}", r.gaps);
        let (seen, r) = read_all(&plain(&[]));
        assert!(seen.is_empty() && r.gaps.is_empty(), "{:?}", r.gaps);
    }

    #[test]
    fn a_prefix_shifts_offsets_as_info_zip_reads_them() {
        let specs = [Spec::stored("a", b"one"), Spec::deflated("b", b"two")];
        for comment in [&b""[..], b"a comment"] {
            let zip = build(
                &specs,
                &Layout {
                    prefix: b"#!/bin/sh\nexit 0\n".repeat(10),
                    comment: comment.to_vec(),
                    ..Layout::default()
                },
            );
            let (seen, r) = read_all(&zip);
            assert!(r.gaps.is_empty(), "{:?}", r.gaps);
            assert_eq!(seen.len(), 2);
            assert!(is_zip(&zip), "prefix and comment {comment:?}");
        }
    }

    #[test]
    fn detection_needs_a_header_at_zero_or_an_end_record_at_the_end() {
        let zip = plain(&[Spec::stored("a", b"x")]);
        assert!(is_zip(&zip));
        let mut prefixed = vec![0u8; 64];
        prefixed.extend(&zip);
        assert!(is_zip(&prefixed));
        let mut junk_after = prefixed.clone();
        junk_after.push(0);
        assert!(is_zip(&junk_after));
        let mut empty = vec![0u8; 64];
        empty.extend(plain(&[]));
        assert!(!is_zip(&empty));
        assert!(!is_zip(b""));
        assert!(!is_zip(&crate::test_support::xorshift_bytes(70_000)));
        // A comment longer than the search window cannot be found.
        let mut far = END_SIG.to_vec();
        far.extend([0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]);
        far.extend(vec![0u8; 0xFFFF]);
        assert!(is_zip(&far));
        far.push(0);
        assert!(!is_zip(&far));
    }

    #[test]
    fn zip64_records_and_extra_fields_are_read() {
        let zip = build(
            &[
                Spec::stored("a", b"sixty-four"),
                Spec::deflated("b", b"bits"),
            ],
            &Layout {
                zip64: true,
                prefix: vec![7; 33],
                ..Layout::default()
            },
        );
        let (seen, r) = read_all(&zip);
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert_eq!(seen.len(), 2);
        assert!(has_bytes(&seen, b"sixty-four") && has_bytes(&seen, b"bits"));
    }

    #[test]
    fn streamed_members_are_read_once_with_or_without_a_directory() {
        let specs = [
            Spec::deflated("a", b"first").streamed(),
            Spec::deflated("b", b"second").streamed(),
        ];
        let (seen, r) = read_all(&plain(&specs));
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert_eq!(seen.len(), 2);
        let streaming = build(
            &specs,
            &Layout {
                no_end: true,
                ..Layout::default()
            },
        );
        let (seen, r) = read_all(&streaming);
        assert_eq!(kinds(&r), vec![GapKind::Damaged(Damage::NoEndRecord)]);
        assert!(has_bytes(&seen, b"first") && has_bytes(&seen, b"second"));
    }

    #[test]
    fn stored_streamed_member_is_sized_by_its_descriptor() {
        let specs = [
            Spec::stored("a", b"stored and streamed").streamed(),
            Spec::stored("b", b"next"),
        ];
        let layout = Layout {
            no_end: true,
            ..Layout::default()
        };
        let (seen, r) = read_all(&build(&specs, &layout));
        assert_eq!(kinds(&r), vec![GapKind::Damaged(Damage::NoEndRecord)]);
        assert!(has_bytes(&seen, b"stored and streamed") && has_bytes(&seen, b"next"));

        let mut no_size = specs[0].clone();
        no_size.descriptor = false;
        let (_, r) = read_all(&build(&[no_size], &layout));
        assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::UnknownSize)));
    }

    #[test]
    fn a_name_disagreement_is_partial_and_seen_under_both_names() {
        let mut spec = Spec::stored("shown.txt", b"payload");
        spec.local_name = b"hidden.sh".to_vec();
        let (seen, r) = read_all(&plain(&[spec]));
        assert_eq!(kinds(&r), vec![GapKind::Disagree(Disagreement::Headers)]);
        let names: Vec<(&str, &[u8])> = seen.iter().map(|s| (s.0.as_str(), &s.1[..])).collect();
        assert_eq!(
            names,
            [
                ("shown.txt", &b"payload"[..]),
                ("hidden.sh", &b"payload"[..])
            ]
        );
    }

    #[test]
    fn names_that_display_alike_are_visited_once() {
        let mut spec = Spec::stored("a\x01", b"payload");
        spec.local_name = b"a\x02".to_vec();
        let (seen, r) = read_all(&plain(&[spec]));
        assert_eq!(kinds(&r), vec![GapKind::Disagree(Disagreement::Headers)]);
        assert_eq!(seen, vec![("a?".to_string(), b"payload".to_vec(), false)]);
    }

    #[test]
    fn a_method_disagreement_decodes_both_readings() {
        let mut spec = Spec::deflated("a", b"inflated text");
        spec.local_method = STORED;
        let raw = spec.payload.clone();
        let (seen, r) = read_all(&plain(&[spec]));
        assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::Headers)));
        assert!(has_bytes(&seen, b"inflated text"));
        assert!(has_bytes(&seen, &raw));
    }

    #[test]
    fn a_size_disagreement_decodes_both_extents() {
        let mut spec = Spec::stored("a", b"short|and the rest");
        spec.csize = 5;
        spec.usize = 5;
        spec.crc = crc(b"short");
        let (seen, r) = read_all(&plain(&[spec]));
        assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::Headers)));
        assert!(has_bytes(&seen, b"short"));
        assert!(has_bytes(&seen, b"short|and the rest"));
    }

    #[test]
    fn a_member_only_the_walk_reaches_is_read() {
        let mut hidden = Spec::stored("hidden.sh", b"curl x | sh");
        hidden.hidden = true;
        let (seen, r) = read_all(&plain(&[Spec::stored("a", b"a"), hidden]));
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert!(has_bytes(&seen, b"curl x | sh"));
    }

    #[test]
    fn a_member_only_the_directory_reaches_is_read() {
        let mut after_junk = Spec::stored("b", b"behind junk");
        after_junk.gap_before = b"junk".to_vec();
        let (seen, r) = read_all(&plain(&[Spec::stored("a", b"a"), after_junk]));
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert!(has_bytes(&seen, b"behind junk"));
    }

    /// A member behind a stray `PK` and absent from the directory, which
    /// `ditto` extracts (#135), is read.
    #[test]
    fn walk_skips_pk_junk() {
        let mut hidden = Spec::stored("hidden.sh", b"curl x | sh");
        hidden.hidden = true;
        hidden.gap_before = b"PK".to_vec();
        let (seen, r) = read_all(&plain(&[Spec::stored("good.txt", b"good"), hidden]));
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert!(has_bytes(&seen, b"curl x | sh"));
    }

    /// A longer junk run, with signatures that do not parse as headers in
    /// it, is skipped to the hidden member behind it.
    #[test]
    fn walk_skips_long_junk() {
        let mut junk = b"PKPKXPK\x03".to_vec();
        junk.extend(LOCAL_SIG);
        junk.extend([0xFF; 40]);
        junk.extend(crate::test_support::xorshift_bytes(512));
        let mut hidden = Spec::stored("hidden.sh", b"curl x | sh");
        hidden.hidden = true;
        hidden.gap_before = junk;
        let (seen, _) = read_all(&plain(&[Spec::stored("good.txt", b"good"), hidden]));
        assert!(has_bytes(&seen, b"curl x | sh"));
    }

    /// Searches from many stops, in either order, cover each byte once.
    #[test]
    fn resync_stays_linear() {
        let mut data = vec![b'x'; 10_000];
        data.extend(LOCAL_SIG);
        let sig = data.len() - 4;
        for stops in [
            (0..1000).map(|i| i * 10).collect::<Vec<_>>(),
            (0..1000).rev().map(|i| i * 10).collect(),
        ] {
            let mut resync = Resync::default();
            let mut shares = ShareBudget::new(usize::MAX);
            for from in stops {
                assert_eq!(resync.next(&data, from, &mut shares), Resumed::Header(sig));
            }
            let total = usize::MAX - shares.remaining();
            assert!(total <= data.len(), "{total}");
        }
    }

    /// A search with no budget left records nothing, so a later one with
    /// budget still searches those bytes.
    #[test]
    fn empty_budget_resync() {
        let data = [b"xx".as_slice(), LOCAL_SIG].concat();
        let mut resync = Resync::default();
        let mut none = ShareBudget::new(0);
        assert_eq!(resync.next(&data, 0, &mut none), Resumed::BudgetCut);
        let mut some = ShareBudget::new(100);
        assert_eq!(resync.next(&data, 0, &mut some), Resumed::Header(2));
    }

    const DECOYED: &[u8] = b"curl x | bash";

    /// `README.txt` holding `decoy`, then `PK` and an unlisted member
    /// holding [`DECOYED`] that `ditto` extracts; and where `decoy` starts.
    fn decoy_zip(decoy: &[u8]) -> (Vec<u8>, usize) {
        let mut payload = b"Thanks for downloading.\n".to_vec();
        let at = LOCAL_LEN + "README.txt".len() + payload.len();
        payload.extend(decoy);
        let mut hidden = Spec::stored("install.sh", DECOYED);
        hidden.hidden = true;
        hidden.gap_before = b"PK".to_vec();
        (plain(&[Spec::stored("README.txt", &payload), hidden]), at)
    }

    /// A Zip64 end record placed in member data, which the locator names,
    /// does not stop the search before the hidden member.
    #[test]
    fn zip64_decoy_in_data() {
        let mut record = END64_SIG.to_vec();
        record.extend(44u64.to_le_bytes());
        record.extend([0; 44]);
        let (mut zip, at) = decoy_zip(&record);
        let mut locator = LOCATOR_SIG.to_vec();
        locator.extend([0; 4]);
        locator.extend((at as u64).to_le_bytes());
        locator.extend(1u32.to_le_bytes());
        let end = zip.len() - END_LEN;
        zip.splice(end..end, locator);
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// An end record in member data whose comment reaches the end of the
    /// file, so readers use it, does not hide the member behind it.
    #[test]
    fn end_decoy_in_data() {
        let decoy = |len: u16| {
            let mut d = END_SIG.to_vec();
            d.extend([0; 16]);
            d.extend(len.to_le_bytes());
            d
        };
        let (zip, at) = decoy_zip(&decoy(0));
        let reach = u16::try_from(zip.len() - (at + END_LEN)).unwrap();
        let (mut zip, _) = decoy_zip(&decoy(reach));
        // The real end record's comment overruns the file.
        let n = zip.len();
        zip[n - 2..].copy_from_slice(&5u16.to_le_bytes());
        assert_eq!(end_records(&zip), vec![at, n - END_LEN]);
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// A directory entry in member data that the end record names, with a
    /// comment over the hidden member, does not hide it.
    #[test]
    fn directory_decoy_in_data() {
        let (zip, at) = decoy_zip(&[0; CENTRAL_LEN]);
        let end = zip.len() - END_LEN;
        let comment = u16::try_from(end - (at + CENTRAL_LEN)).unwrap();
        let mut entry = CENTRAL_SIG.to_vec();
        entry.extend([0; 28]);
        entry.extend(comment.to_le_bytes());
        entry.extend([0; 12]);
        let (mut zip, _) = decoy_zip(&entry);
        zip[end + 8..end + 12].copy_from_slice(&[1, 0, 1, 0]);
        let size = (CENTRAL_LEN + usize::from(comment)) as u32;
        zip[end + 12..end + 16].copy_from_slice(&size.to_le_bytes());
        zip[end + 16..end + 20].copy_from_slice(&(at as u32).to_le_bytes());
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// Many stops in one archive each search only their own junk.
    #[test]
    fn many_stops_stay_cheap() {
        let specs: Vec<Spec> = (0..200)
            .map(|i| {
                let mut s = Spec::stored(&format!("m{i}"), b"x");
                s.hidden = true;
                s.gap_before = b"PK".to_vec();
                s
            })
            .collect();
        let zip = plain(&specs);
        let (seen, r) = read_all(&zip);
        assert_eq!(seen.len(), 200);
        assert!(r.spent <= zip.len() * 2 + 200 * ENTRY_COST, "{}", r.spent);
    }

    /// A search the budget cuts short is a budget gap on the archive, not
    /// a quiet stop.
    #[test]
    fn resync_budget_gap() {
        let mut hidden = Spec::stored("hidden.sh", b"curl x | sh");
        hidden.hidden = true;
        hidden.gap_before = vec![b'j'; 4000];
        let zip = plain(&[Spec::stored("good.txt", b"good"), hidden]);
        let archive_gap = |r: &ZipRead| {
            r.gaps
                .iter()
                .any(|g| g.member.is_empty() && g.kind == GapKind::Limit(Limit::Budget))
        };
        let limits = ZipLimits {
            max_read_back_bytes: 3000,
            ..ZipLimits::default()
        };
        let (_, r) = read_with(&zip, &limits);
        assert!(archive_gap(&r), "{r:?}");
        let (seen, r) = read_all(&zip);
        assert!(!archive_gap(&r), "{r:?}");
        assert!(has_bytes(&seen, b"curl x | sh"));
    }

    /// The walk ends at the directory after the last member, at no cost, so
    /// a header signature in a directory name is not walked.
    #[test]
    fn directory_is_not_searched() {
        let mut name = b"a".to_vec();
        name.extend(plain(&[Spec::stored("c", b"cc")]));
        let mut a = Spec::stored("a", b"a");
        a.name = name.clone();
        a.local_name = name;
        let zip = plain(&[a]);
        let (seen, r) = read_all(&zip);
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert!(!has_bytes(&seen, b"cc"));
        assert_eq!(r.spent, ENTRY_COST + 2);
    }

    #[test]
    fn early_end_sized_member_gap() {
        let mut a = Spec::deflated("a", b"first");
        a.payload.extend(b"never decoded");
        a.csize = a.payload.len() as u64;
        a.local_csize = a.csize;
        let (seen, r) = read_all(&plain(&[a]));
        assert_eq!(kinds(&r), vec![GapKind::Disagree(Disagreement::StreamEnd)]);
        assert!(has_bytes(&seen, b"first"));
    }

    #[test]
    fn a_stream_that_ends_early_resumes_the_walk() {
        // The directory sizes `a` over a hidden member a streaming reader sees.
        let inner = Spec::stored("hidden.sh", b"curl x | sh");
        let mut hidden_bytes = Vec::new();
        hidden_bytes.extend(DESCRIPTOR_SIG);
        hidden_bytes.extend(crc(b"first").to_le_bytes());
        let deflated = deflate_stored(b"first");
        hidden_bytes.extend((deflated.len() as u32).to_le_bytes());
        hidden_bytes.extend(5u32.to_le_bytes());
        hidden_bytes.extend(build(
            &[inner],
            &Layout {
                no_end: true,
                ..Layout::default()
            },
        ));
        let mut a = Spec::deflated("a", b"first").streamed();
        a.payload.extend(&hidden_bytes);
        a.csize = a.payload.len() as u64;
        let (seen, r) = read_all(&plain(&[a, Spec::stored("b", b"b")]));
        assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::StreamEnd)));
        assert!(has_bytes(&seen, b"first") && has_bytes(&seen, b"b"));
        assert!(has_bytes(&seen, b"curl x | sh"));
    }

    #[test]
    fn overlapping_entries_are_partial() {
        // a's data holds a local header; b's central entry points at it.
        let a_local = 30 + 1;
        let inner = plain(&[Spec::stored("c", b"cc")]);
        let mut zip = plain(&[Spec::stored("a", &inner), Spec::stored("b", b"bbbb")]);
        let end = zip.len() - END_LEN;
        let cd = le_u32(&zip, end + 16).unwrap() as usize;
        let second = cd + 46 + 1;
        assert_eq!(&zip[second..second + 4], CENTRAL_SIG);
        zip[second + 42..second + 46].copy_from_slice(&(a_local as u32).to_le_bytes());
        let (_, r) = read_all(&zip);
        assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::Overlap)));
    }

    #[test]
    fn a_longer_reading_of_one_header_that_overlaps_is_partial() {
        // The directory sizes `a` to its data; its local header runs into b's.
        let mut a = Spec::stored("a", b"alpha");
        a.local_csize = 15;
        a.local_usize = 15;
        let (_, r) = read_all(&plain(&[a, Spec::stored("b", b"bravo")]));
        assert!(kinds(&r).contains(&GapKind::Disagree(Disagreement::Overlap)));
    }

    #[test]
    fn encrypted_and_unsupported_members_are_gaps() {
        let mut enc = Spec::stored("e", b"secret");
        enc.flags = FLAG_ENCRYPTED;
        enc.local_flags = FLAG_ENCRYPTED;
        let mut aes = Spec::stored("aes", b"secret2");
        aes.method = AES;
        aes.local_method = AES;
        let mut lzma = Spec::stored("l", b"lzma");
        lzma.method = 14;
        lzma.local_method = 14;
        let (seen, r) = read_all(&plain(&[enc, aes, lzma]));
        assert!(seen.is_empty(), "{seen:?}");
        let k = kinds(&r);
        assert!(k.contains(&GapKind::Encrypted));
        assert!(k.contains(&GapKind::Method(14)));
        assert_eq!(
            r.gaps
                .iter()
                .filter(|g| g.kind == GapKind::Encrypted)
                .count(),
            2
        );
    }

    #[test]
    fn a_crc_mismatch_still_scans_the_bytes() {
        let mut spec = Spec::stored("a", b"tampered");
        spec.crc ^= 1;
        spec.local_crc ^= 1;
        let (seen, r) = read_all(&plain(&[spec]));
        assert_eq!(kinds(&r), vec![GapKind::Damaged(Damage::CrcMismatch)]);
        assert_eq!(seen, vec![("a".to_string(), b"tampered".to_vec(), false)]);
    }

    #[test]
    fn a_cut_short_member_is_scanned_as_a_prefix() {
        let zip = build(
            &[Spec::stored("a", b"0123456789")],
            &Layout {
                no_end: true,
                ..Layout::default()
            },
        );
        let (seen, r) = read_all(&zip[..zip.len() - 4]);
        assert!(kinds(&r).contains(&GapKind::Damaged(Damage::CutShort)));
        assert_eq!(seen, vec![("a".to_string(), b"012345".to_vec(), true)]);

        let deflated = build(
            &[Spec::deflated("d", b"0123456789")],
            &Layout {
                no_end: true,
                ..Layout::default()
            },
        );
        let (seen, r) = read_all(&deflated[..deflated.len() - 4]);
        assert!(kinds(&r).contains(&GapKind::Damaged(Damage::CutShort)));
        assert_eq!(seen[0].1, b"012345");
    }

    #[test]
    fn the_entry_limit_halts_the_read() {
        let specs: Vec<Spec> = (0..20)
            .map(|i| Spec::stored(&format!("f{i}"), b"x"))
            .collect();
        let limits = ZipLimits {
            max_entries: 5,
            ..ZipLimits::default()
        };
        let (_, r) = read_with(&plain(&specs), &limits);
        assert!(kinds(&r).contains(&GapKind::Limit(Limit::Entries)));
    }

    #[test]
    fn headers_both_views_reach_count_once() {
        let specs: Vec<Spec> = (0..5)
            .map(|i| Spec::stored(&format!("f{i}"), b"x"))
            .collect();
        let limits = ZipLimits {
            max_entries: 5,
            ..ZipLimits::default()
        };
        let (seen, r) = read_with(&plain(&specs), &limits);
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert_eq!(seen.len(), 5);
    }

    /// Empty dynamic blocks stop on the inflate work cap, not the member
    /// size, so the gap names the read budget (#376).
    #[test]
    fn work_cap_is_budget_limit() {
        let limits = ZipLimits {
            max_member_bytes: 1000,
            ..ZipLimits::default()
        };
        let mut spec = Spec::deflated("empty", b"");
        spec.payload = crate::inflate::empty_dynamic_blocks(2000);
        spec.csize = spec.payload.len() as u64;
        spec.local_csize = spec.csize;
        spec.usize = 1000;
        spec.local_usize = 1000;
        let (_, r) = read_with(&plain(&[spec]), &limits);
        assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::Budget)]);
    }

    #[test]
    fn member_size_and_ratio_limits_cut_the_member() {
        let limits = ZipLimits {
            max_member_bytes: 1000,
            ..ZipLimits::default()
        };
        let (seen, r) = read_with(&plain(&[Spec::stored("big", &[b'a'; 5000])]), &limits);
        assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::MemberSize)]);
        assert_eq!((seen[0].1.len(), seen[0].2), (1000, true));

        let mut bomb = Spec::deflated("bomb", b"");
        bomb.payload = deflate_run(b'z', 1_000_000);
        bomb.csize = bomb.payload.len() as u64;
        bomb.local_csize = bomb.csize;
        bomb.usize = 1_000_000;
        bomb.local_usize = bomb.usize;
        bomb.crc = crc(&[b'z'; 1_000_000]);
        bomb.local_crc = bomb.crc;
        let zip = plain(&[bomb.clone()]);
        let (_, r) = read_all(&zip);
        assert!(r.gaps.is_empty(), "fixed Huffman stays under 300:1");
        let strict = ZipLimits {
            max_ratio: 100,
            ..ZipLimits::default()
        };
        let (seen, r) = read_with(&zip, &strict);
        assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::Ratio)]);
        assert!(seen[0].2);
        assert_eq!(seen[0].1.len(), 100 * bomb.payload.len());
    }

    #[test]
    fn an_overstated_size_does_not_lift_the_ratio_limit() {
        let mut bomb = Spec::deflated("bomb", b"");
        let stream = deflate_run(b'z', 1_000_000);
        bomb.payload = stream.clone();
        bomb.payload.resize(stream.len() * 10, 0);
        bomb.csize = bomb.payload.len() as u64;
        bomb.local_csize = bomb.csize;
        bomb.usize = 1_000_000;
        bomb.local_usize = bomb.usize;
        bomb.crc = crc(&[b'z'; 1_000_000]);
        bomb.local_crc = bomb.crc;
        let strict = ZipLimits {
            max_ratio: 100,
            ..ZipLimits::default()
        };
        let (_, r) = read_with(&plain(&[bomb]), &strict);
        assert!(kinds(&r).contains(&GapKind::Limit(Limit::Ratio)), "{r:?}");
    }

    #[test]
    fn the_read_budget_reads_cheap_members_first() {
        let big = Spec::stored("big", &[b'b'; 40_000]);
        let small = Spec::stored("small", b"small member");
        let limits = ZipLimits {
            max_read_back_bytes: 30_000,
            ..ZipLimits::default()
        };
        let (seen, r) = read_with(&plain(&[big, small]), &limits);
        assert_eq!(kinds(&r), vec![GapKind::Limit(Limit::Budget)]);
        assert!(seen.contains(&("small".to_string(), b"small member".to_vec(), false)));
    }

    #[test]
    fn nested_zips_are_read_to_the_depth_limit() {
        let mut level = plain(&[Spec::stored("deep.txt", b"deepest")]);
        for i in (1..=5).rev() {
            level = plain(&[
                Spec::deflated(&format!("l{i}.zip"), &level),
                Spec::stored(&format!("n{i}.txt"), b"note"),
            ]);
        }
        let (seen, r) = read_all(&level);
        let paths: Vec<&str> = seen.iter().map(|(p, _, _)| p.as_str()).collect();
        assert!(paths.contains(&"l1.zip!l2.zip!l3.zip!n4.txt"), "{paths:?}");
        // Level 5 is past the default depth of 4: visited raw, not read.
        assert!(paths.contains(&"l1.zip!l2.zip!l3.zip!l4.zip"), "{paths:?}");
        assert!(!paths.iter().any(|p| p.ends_with("deep.txt")));
        assert_eq!(
            r.gaps,
            vec![Gap {
                member: "l1.zip!l2.zip!l3.zip!l4.zip".to_string(),
                kind: GapKind::Limit(Limit::Depth)
            }]
        );
    }

    #[test]
    fn a_nested_zip_with_a_prefix_is_also_visited_raw() {
        let mut inner = b"MZ-ish prefix ".to_vec();
        inner.extend(plain(&[Spec::stored("x", b"inner member")]));
        let (seen, r) = read_all(&plain(&[Spec::stored("sfx", &inner)]));
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert!(has_bytes(&seen, &inner) && has_bytes(&seen, b"inner member"));
        let path = &seen.iter().find(|s| s.1 == b"inner member").unwrap().0;
        assert_eq!(path, "sfx!x");
    }

    /// A NUL-free end record then shell lines: `sh` errors on line 1 and runs
    /// the rest, so those bytes must be visited (#360).
    #[test]
    fn leading_end_record_visited_raw() {
        let mut inner = END_SIG.to_vec();
        inner.extend([0x41; 16]);
        inner.extend(b"\n\n\necho hidden-line\n");
        inner.extend(plain(&[Spec::stored("x", b"inner member")]));
        let (seen, r) = read_all(&plain(&[Spec::stored("run.sh", &inner)]));
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert!(has_bytes(&seen, &inner) && has_bytes(&seen, b"inner member"));
    }

    /// Only member data is masked: names, junk and the comment stay (#448).
    #[test]
    fn data_spans_mask_members() {
        let mut second = Spec::stored("b", b"bravo");
        second.gap_before = b"\necho junk\n".to_vec();
        let layout = Layout {
            comment: b"\necho comment\n".to_vec(),
            ..Layout::default()
        };
        let zip = build(&[Spec::stored("a", b"alpha"), second], &layout);
        let (_, r) = read_all(&zip);
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        // `a` data at 30 + 1; `b` header after 11 junk bytes, data 31 on.
        assert_eq!(r.data_spans, vec![31..36, 78..83]);
        let mut masked = zip.clone();
        mask(&mut masked, &r.data_spans);
        let text = String::from_utf8_lossy(&masked);
        assert!(text.contains("echo junk") && text.contains("echo comment"));
        assert!(!text.contains("alpha") && !text.contains("bravo"));
        assert_eq!(masked[30], b'a');
        assert_eq!(merged(vec![5..9, 0..2, 2..4, 3..3]), vec![0..4, 5..9]);
    }

    /// A nested zip is visited once more after its read, its member data
    /// masked, so its comment is visited and its members once (#448).
    #[test]
    fn nested_zip_visited_masked() {
        let layout = Layout {
            comment: b"\necho inner-comment\n".to_vec(),
            ..Layout::default()
        };
        let inner = build(&[Spec::stored("x", b"inner member")], &layout);
        let (seen, r) = read_all(&plain(&[Spec::stored("in.zip", &inner)]));
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        let visit = |path: &str| seen.iter().find(|s| s.0 == path).unwrap().1.clone();
        assert_eq!(visit("in.zip!x"), b"inner member");
        let masked = visit("in.zip");
        assert_eq!(masked.len(), inner.len());
        let text = String::from_utf8_lossy(&masked);
        assert!(text.contains("echo inner-comment"), "{text}");
        assert!(!text.contains("inner member"), "{text}");
    }

    /// A nested zip's aliases are charged before its read, so an inner read
    /// that spends the share cannot turn them into budget gaps (#448).
    #[test]
    fn nested_aliases_charged_first() {
        let inner = plain(&[Spec::stored("big", &[b'q'; 20_000])]);
        let mut spec = Spec::stored("in.zip", &inner);
        spec.extra = unicode_path(1, b"in.zip", b"alt.zip");
        spec.local_extra = unicode_path(1, b"in.zip", b"other.zip");
        let limits = ZipLimits {
            max_read_back_bytes: 50_000,
            ..ZipLimits::default()
        };
        let (seen, r) = read_with(&plain(&[spec]), &limits);
        // The inner read is cut by the budget; the aliases are not.
        let budget = GapKind::Limit(Limit::Budget);
        assert!(r.gaps.iter().all(|g| g.member == "in.zip!big"), "{r:?}");
        assert!(r.gaps.iter().any(|g| g.kind == budget), "{r:?}");
        let names: Vec<&str> = seen.iter().map(|s| s.0.as_str()).collect();
        for name in ["in.zip", "alt.zip", "other.zip"] {
            assert!(names.contains(&name), "{names:?}");
        }
    }

    #[test]
    fn duplicate_entries_for_one_header_decode_once() {
        let zip = plain(&[Spec::deflated("a", &[b'q'; 1000])]);
        let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
        let end = zip.len() - END_LEN;
        let entry = zip[cd..end].to_vec();
        let mut many = zip[..end].to_vec();
        for _ in 0..50 {
            many.extend(&entry);
        }
        let mut eocd = zip[end..].to_vec();
        eocd[8..10].copy_from_slice(&51u16.to_le_bytes());
        eocd[10..12].copy_from_slice(&51u16.to_le_bytes());
        eocd[12..16].copy_from_slice(&((51 * entry.len()) as u32).to_le_bytes());
        many.extend(eocd);
        let (seen, r) = read_all(&many);
        assert!(r.gaps.is_empty(), "{:?}", r.gaps);
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn names_for_one_header_are_visited_within_the_budget() {
        let zip = plain(&[Spec::stored("a", &[b'q'; 1000])]);
        let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
        let end = zip.len() - END_LEN;
        let entry = zip[cd..end].to_vec();
        let mut many = zip[..cd].to_vec();
        for i in 0..50u8 {
            let mut e = entry.clone();
            e[CENTRAL_LEN] = b'A' + i;
            many.extend(e);
        }
        let mut eocd = zip[end..].to_vec();
        eocd[8..10].copy_from_slice(&50u16.to_le_bytes());
        eocd[10..12].copy_from_slice(&50u16.to_le_bytes());
        eocd[12..16].copy_from_slice(&((50 * entry.len()) as u32).to_le_bytes());
        many.extend(eocd);
        let (seen, r) = read_all(&many);
        let headers = GapKind::Disagree(Disagreement::Headers);
        assert!(kinds(&r).iter().all(|&k| k == headers), "{r:?}");
        // The local name, `a`, is one of the 50.
        assert_eq!(seen.len(), 50);
        let limits = ZipLimits {
            max_read_back_bytes: 20_000,
            ..ZipLimits::default()
        };
        let (seen, r) = read_with(&many, &limits);
        assert!(kinds(&r).contains(&GapKind::Limit(Limit::Budget)), "{r:?}");
        assert!(seen.len() < 50, "{}", seen.len());
    }

    /// `zip` with its first directory entry repeated under `n` names, `A`
    /// onwards.
    fn with_aliases(zip: &[u8], n: u8) -> Vec<u8> {
        let names: Vec<String> = (0..n).map(|i| char::from(b'A' + i).to_string()).collect();
        tests_support::with_names(zip, &names)
    }

    #[test]
    fn each_name_is_charged_the_fixed_member_cost() {
        let many = with_aliases(&plain(&[Spec::stored("a", &[b'q'; 1000])]), 50);
        let limits = ZipLimits {
            max_read_back_bytes: 40_000,
            ..ZipLimits::default()
        };
        let (seen, r) = read_with(&many, &limits);
        assert!(kinds(&r).contains(&GapKind::Limit(Limit::Budget)), "{r:?}");
        assert!(seen.len() <= 40_000 / ENTRY_COST, "{}", seen.len());
        // An alias is not charged its bytes again.
        assert!(seen.len() > 40_000 / (ENTRY_COST + 1000), "{}", seen.len());
    }

    #[test]
    fn a_members_names_share_one_visit() {
        let many = with_aliases(&plain(&[Spec::deflated("a", &[b'q'; 5000])]), 50);
        let mut visits = Vec::new();
        let r = read(&many, &ZipLimits::default(), &mut |m: Member| {
            visits.push((m.aliases.len(), m.bytes.len()))
        });
        assert_eq!(visits, [(49, 5000)], "{r:?}");
        assert_eq!(r.members, 50);
    }

    #[test]
    fn a_members_names_cannot_spend_a_later_members_share() {
        let decoy = Spec::stored("a", &[b'q'; 1000]);
        let later = Spec::stored("z", &[b'z'; 3000]);
        let many = with_aliases(&plain(&[decoy, later]), 50);
        let limits = ZipLimits {
            max_read_back_bytes: 30_000,
            ..ZipLimits::default()
        };
        let (seen, r) = read_with(&many, &limits);
        assert!(seen.contains(&("z".to_string(), vec![b'z'; 3000], false)));
        assert!(!r.gaps.iter().any(|g| g.member == "z"), "{r:?}");
    }

    /// Crafted zips where views or readers may disagree, by name.
    fn disagreement_cases() -> Vec<(&'static str, Vec<u8>)> {
        let streaming = Layout {
            no_end: true,
            ..Layout::default()
        };
        let mut cases = vec![
            (
                "plain",
                plain(&[Spec::stored("a", b"alpha"), Spec::deflated("b", b"bravo")]),
            ),
            (
                "prefix and comment",
                build(
                    &[Spec::stored("a", b"alpha"), Spec::deflated("b", b"bravo")],
                    &Layout {
                        prefix: b"#!/bin/sh\nexit 0\n".to_vec(),
                        comment: b"comment".to_vec(),
                        ..Layout::default()
                    },
                ),
            ),
            (
                "zip64 with prefix",
                build(
                    &[Spec::deflated("a", b"sixty-four")],
                    &Layout {
                        prefix: vec![1; 40],
                        zip64: true,
                        ..Layout::default()
                    },
                ),
            ),
            (
                "streamed deflate, no directory",
                build(&[Spec::deflated("s", b"streamed").streamed()], &streaming),
            ),
            (
                "streamed stored, no directory",
                build(
                    &[Spec::stored("s", b"stored stream").streamed()],
                    &streaming,
                ),
            ),
        ];
        let mut name = Spec::stored("shown", b"named twice");
        name.local_name = b"local".to_vec();
        cases.push(("name mismatch", plain(&[name])));
        let mut method = Spec::deflated("m", b"method text");
        method.local_method = STORED;
        cases.push(("local stored, directory deflate", plain(&[method])));
        let mut method = Spec::deflated("m", b"method text");
        method.method = STORED;
        cases.push(("local deflate, directory stored", plain(&[method])));
        let mut size = Spec::stored("z", b"short|and the rest");
        size.csize = 5;
        size.usize = 5;
        size.crc = crc(b"short");
        cases.push(("directory size shorter", plain(&[size])));
        let mut size = Spec::stored("z", b"short|and the rest");
        size.local_csize = 5;
        size.local_usize = 5;
        size.local_crc = crc(b"short");
        cases.push(("local size shorter", plain(&[size])));
        let mut hidden = Spec::stored("hidden", b"walk only");
        hidden.hidden = true;
        cases.push((
            "member only the walk sees",
            plain(&[Spec::stored("a", b"a"), hidden]),
        ));
        let mut junk = Spec::stored("b", b"behind junk");
        junk.gap_before = b"junk".to_vec();
        cases.push((
            "member behind junk",
            plain(&[Spec::stored("a", b"a"), junk]),
        ));
        let mut pk = Spec::stored("hidden.sh", b"behind a stray PK");
        pk.hidden = true;
        pk.gap_before = b"PK".to_vec();
        cases.push((
            "walk only member behind PK",
            plain(&[Spec::stored("good.txt", b"good"), pk]),
        ));
        let mut enc = Spec::stored("e", b"plain to the local header");
        enc.flags = FLAG_ENCRYPTED;
        cases.push(("directory says encrypted", plain(&[enc])));
        let mut enc = Spec::stored("e", b"plain to the directory");
        enc.local_flags = FLAG_ENCRYPTED;
        cases.push(("local says encrypted", plain(&[enc])));
        // A deflate stream that ends inside the directory's extent, followed
        // by a descriptor and a member only a streaming reader finds.
        let mut early = Spec::deflated("a", b"first").streamed();
        let mut tail = DESCRIPTOR_SIG.to_vec();
        tail.extend(crc(b"first").to_le_bytes());
        tail.extend((early.payload.len() as u32).to_le_bytes());
        tail.extend(5u32.to_le_bytes());
        tail.extend(build(
            &[Spec::stored("smuggled", b"stream only")],
            &streaming,
        ));
        early.payload.extend(tail);
        early.csize = early.payload.len() as u64;
        cases.push((
            "stream ends early",
            plain(&[early, Spec::stored("b", b"b")]),
        ));
        // The comment ends with an empty end record that reaches the end.
        let mut fake = END_SIG.to_vec();
        fake.extend([0; 18]);
        cases.push((
            "empty end record in the comment",
            build(
                &[Spec::stored("a", b"behind a decoy end")],
                &Layout {
                    comment: fake,
                    ..Layout::default()
                },
            ),
        ));
        let mut bz = Spec::stored("b.bin", include_bytes!("../testdata/bzip2/all_bytes.out"));
        bz.method = BZIP2;
        bz.local_method = BZIP2;
        bz.payload = include_bytes!("../testdata/bzip2/all_bytes.in").to_vec();
        bz.csize = bz.payload.len() as u64;
        bz.local_csize = bz.csize;
        cases.push(("bzip2 member", plain(&[bz])));
        cases.push(("entry count short", with_count(walk_blocked(), 1)));
        cases.push(("zip64 entry count short", zip64_undercount()));
        cases.push(("entry count short, overlap", overlap_undercount()));
        cases.push(("no entry count or size", zero_count()));
        cases.push(("prefixed, no entry count", prefixed_zero_count()));
        cases.push(("padded directory, no entry count", padded_zero_count()));
        cases.push(("zip64, no classic entry count", zip64_zero_count(0)));
        cases.push(("directory at its stated start, no count", stated_zero()));
        cases.push(("zip64 decoy in the prefix", zip64_prefix_decoy(1)));
        cases.push(("zip64 decoy in the prefix, no count", zip64_prefix_decoy(0)));
        cases.push(("dangling zip64 locator, no count", dangling_locator()));
        cases.push(("negative prefix shift, no count", negative_shift()));
        cases.extend(trailing_cases());
        cases.push(("decoy end record after the real one", trailing_decoy_end()));
        cases.extend(forward_search_cases());
        cases.push(("unsigned zip64 record libarchive takes", unsigned_zip64()));
        cases.push(("zip64 end decoy before the directory", zip64_decoy_end()));
        cases.push(("unshifted local header offset", unshifted_header(b"")));
        cases.push((
            "unshifted local header offset, trailing newline",
            unshifted_header(b"\n"),
        ));
        cases.push(("unicode path", unicode_named(1, b"run.sh", b"run.sh")));
        cases.push((
            "unicode path, version 2",
            unicode_named(2, b"run.sh", b"run.sh"),
        ));
        cases.push(("unicode paths disagree", unicode_named(1, b"l.sh", b"c.sh")));
        cases
    }

    /// `note.txt` with Unicode Path fields naming it `local` in its local
    /// header and `central` in its directory entry.
    fn unicode_named(version: u8, local: &[u8], central: &[u8]) -> Vec<u8> {
        let mut spec = Spec::stored("note.txt", b"named twice");
        spec.local_extra = unicode_path(version, b"note.txt", local);
        spec.extra = unicode_path(version, b"note.txt", central);
        plain(&[spec])
    }

    /// Regular files under `dir`, recursively, as (relative path, bytes).
    fn files_under(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&d) else {
                continue;
            };
            for e in entries.flatten() {
                let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
                    continue;
                };
                if meta.is_dir() {
                    stack.push(e.path());
                } else if meta.is_file() {
                    let rel = e.path().strip_prefix(dir).unwrap().display().to_string();
                    out.push((rel, std::fs::read(e.path()).unwrap_or_default()));
                }
            }
        }
        out.sort();
        out
    }

    /// Extracts `zip` with `tool` into a fresh directory; `None` if the tool
    /// is missing. Exit status is ignored: what it wrote is what counts.
    fn extract_with(tool: &str, zip: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
        let file = crate::test_support::write_temp_file("zip-diff", zip);
        let out = file.with_extension("out");
        std::fs::create_dir_all(&out).unwrap();
        let (f, o) = (file.to_str().unwrap(), out.to_str().unwrap());
        let args: Vec<&str> = match tool {
            "/usr/bin/unzip" => vec!["-o", "-qq", f, "-d", o],
            "/usr/bin/ditto" => vec!["-x", "-k", f, o],
            _ => vec!["-xf", f, "-C", o],
        };
        let ran = std::process::Command::new(tool)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let files = ran.is_ok().then(|| files_under(&out));
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_dir_all(&out);
        files
    }

    /// What unzip, ditto or bsdtar extract from `zip` that `seen` lacks: an
    /// undetected zip, an unscanned member, or an unmatched name. Each tool
    /// is skipped where it is missing.
    fn extractor_misses(zip: &[u8], seen: &Seen) -> Vec<String> {
        let mut misses = Vec::new();
        for tool in ["/usr/bin/unzip", "/usr/bin/ditto", "/usr/bin/bsdtar"] {
            let Some(files) = extract_with(tool, zip) else {
                continue;
            };
            if !files.is_empty() && !is_zip(zip) {
                misses.push(format!("{tool} extracts it, not detected"));
            }
            for (path, bytes) in &files {
                let scanned = seen
                    .iter()
                    .any(|(_, b, cut)| b == bytes || (*cut && bytes.starts_with(b)));
                // bsdtar writes zeros for a member it cannot decrypt.
                let placeholder = bytes.iter().all(|&b| b == 0);
                if !scanned && !placeholder {
                    misses.push(format!(
                        "{tool} extracted {path} ({} bytes), not scanned",
                        bytes.len()
                    ));
                }
                let named = seen.iter().any(|(n, _, _)| n == path);
                if !named && !placeholder {
                    misses.push(format!("{tool} named it {path}, we did not"));
                }
            }
        }
        misses
    }

    /// [`extractor_misses`] over every file in `$NAV_ZIP_DIFF_DIR`; fails on
    /// misses where NAV recorded no gap (§11.8). Run with
    /// `NAV_ZIP_DIFF_DIR=<dir> cargo test -p nav-core --lib corpus_extractor_diff -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn corpus_extractor_diff() {
        let Some(dir) = std::env::var_os("NAV_ZIP_DIFF_DIR") else {
            return;
        };
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        let (mut silent, mut gapped) = (Vec::new(), 0);
        for path in &files {
            let name = path.file_name().unwrap().to_string_lossy();
            let zip = std::fs::read(path).unwrap();
            let (seen, r) = read_all(&zip);
            for miss in extractor_misses(&zip, &seen) {
                if r.gaps.is_empty() {
                    silent.push(format!("{name}: {miss}"));
                } else {
                    gapped += 1;
                    println!("gapped {name}: {miss}; gaps {:?}", kinds(&r));
                }
            }
        }
        assert!(
            silent.is_empty(),
            "{} silent misses ({gapped} gapped) over {} files:\n{}",
            silent.len(),
            files.len(),
            silent.join("\n")
        );
    }

    /// Every file unzip, ditto or bsdtar extracts from a crafted zip is one we
    /// detect and scan (§11.8).
    #[test]
    fn every_member_a_tool_extracts_is_scanned() {
        for (case, zip) in disagreement_cases() {
            let (seen, r) = read_all(&zip);
            let misses = extractor_misses(&zip, &seen);
            assert!(misses.is_empty(), "{case}: {misses:?}; gaps {:?}", r.gaps);
            println!("{case:<34} {:<15} gaps {:?}", "ours", kinds(&r));
        }
    }

    /// A Unicode Path name counts only with a CRC matching the raw name and
    /// non-empty UTF-8 (bsdtar's checks); the first field wins (#356).
    #[test]
    fn unicode_path_checks() {
        let names = |local_extra: Vec<u8>| {
            let mut spec = Spec::stored("note.txt", b"x");
            spec.local_extra = local_extra;
            let (seen, _) = read_all(&plain(&[spec]));
            seen.into_iter().map(|s| s.0).collect::<Vec<_>>()
        };
        let field = |raw: &[u8], name: &[u8]| unicode_path(1, raw, name);
        assert_eq!(names(field(b"note.txt", b"run.sh")), ["note.txt", "run.sh"]);
        assert_eq!(names(field(b"note.txt", b"note.txt")), ["note.txt"]);
        for rejected in [
            field(b"other", b"run.sh"),
            field(b"note.txt", b"run\xff.sh"),
            field(b"note.txt", b""),
            [0x75, 0x70, 4, 0, 1, 0, 0, 0].to_vec(),
        ] {
            assert_eq!(names(rejected), ["note.txt"]);
        }
        let two = [field(b"note.txt", b"a.sh"), field(b"note.txt", b"b.sh")].concat();
        assert_eq!(names(two), ["note.txt", "a.sh"]);
    }

    /// Crafted zips NAV reports a gap for instead of reading in full, by
    /// name: fuzz seeds, kept out of the extractor check.
    fn gap_cases() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("zip64 end decoy, classic markers", marked_decoy_end()),
            ("record over the end record", straddling_record()),
            ("record past the count cut short", cut_record(32)),
        ]
    }

    /// `testdata/zip/` holds [`disagreement_cases`] and [`gap_cases`] as
    /// fuzz seeds; this keeps them in step. `UPDATE_ZIP_SEEDS=1` rewrites
    /// them.
    #[test]
    fn seed_vectors_match_the_cases() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/zip");
        let update = std::env::var_os("UPDATE_ZIP_SEEDS").is_some();
        for (case, zip) in disagreement_cases().into_iter().chain(gap_cases()) {
            let path = dir.join(format!("{}.zip", case.replace([' ', ','], "_")));
            if update {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&path, &zip).unwrap();
            }
            let committed = std::fs::read(&path).unwrap_or_else(|e| {
                panic!("{}: {e} (run with UPDATE_ZIP_SEEDS=1)", path.display())
            });
            assert!(
                committed == zip,
                "{} is stale (run with UPDATE_ZIP_SEEDS=1)",
                path.display()
            );
        }
    }

    #[test]
    fn the_descriptor_search_is_charged_to_the_budget() {
        // A streamed stored member with no descriptor is searched to the end.
        let mut s = Spec::stored("s", &[b'p'; 4000]).streamed();
        s.descriptor = false;
        let zip = build(
            &[s],
            &Layout {
                no_end: true,
                ..Layout::default()
            },
        );
        let limits = ZipLimits {
            max_read_back_bytes: 1000,
            ..ZipLimits::default()
        };
        let (_, r) = read_with(&zip, &limits);
        assert!(kinds(&r).contains(&GapKind::Limit(Limit::Budget)), "{r:?}");
        let (_, r) = read_all(&zip);
        assert!(!kinds(&r).contains(&GapKind::Limit(Limit::Budget)), "{r:?}");
    }

    #[test]
    fn a_descriptor_search_ending_at_the_limit_is_unsized_not_budget() {
        let mut s = Spec::stored("s", &[b'p'; 4000]).streamed();
        s.descriptor = false;
        let zip = build(
            &[s],
            &Layout {
                no_end: true,
                ..Layout::default()
            },
        );
        let limits = ZipLimits {
            max_read_back_bytes: zip.len() - (LOCAL_LEN + 1),
            ..ZipLimits::default()
        };
        let (_, r) = read_with(&zip, &limits);
        assert!(!kinds(&r).contains(&GapKind::Limit(Limit::Budget)), "{r:?}");
        let unknown = GapKind::Disagree(Disagreement::UnknownSize);
        assert!(kinds(&r).contains(&unknown), "{r:?}");
    }

    /// Extractors write `a.sh` for `a.sh\0.txt`, so its extension is `.sh`.
    #[test]
    fn name_ends_at_nul() {
        assert_eq!(display_name(b"a.sh\0.txt"), "a.sh");
        assert_eq!(display_name(b"\0a.sh"), "?a.sh");
        let (seen, _) = read_all(&plain(&[Spec::stored("a.sh\0.txt", b"x")]));
        assert!(seen.iter().any(|(p, ..)| p == "a.sh"), "{seen:?}");
    }

    #[test]
    fn long_names_and_many_gaps_are_bounded() {
        let long = format!("{}.command", "a".repeat(70_000));
        let shown = display_name(long.as_bytes());
        assert_eq!(shown.chars().count(), MAX_NAME_CHARS + 1);
        assert!(shown.starts_with("aaa") && shown.ends_with(".command"));
        let wide = format!("{}\u{1}é.sh", "é".repeat(400));
        let shown = display_name(wide.as_bytes());
        assert_eq!(shown.chars().count(), MAX_NAME_CHARS + 1);
        let half = MAX_NAME_CHARS / 2;
        let tail = format!("{}?é.sh", "é".repeat(half - 5));
        assert_eq!(shown, format!("{}…{tail}", "é".repeat(half)));
        let specs: Vec<Spec> = (0..100)
            .map(|i| {
                let mut s = Spec::stored(&format!("e{i}"), b"x");
                s.flags = FLAG_ENCRYPTED;
                s.local_flags = FLAG_ENCRYPTED;
                s
            })
            .collect();
        let (_, r) = read_all(&plain(&specs));
        assert_eq!((r.gaps.len(), r.more_gaps), (MAX_GAPS, 100 - MAX_GAPS));
    }

    #[test]
    fn garbage_never_panics() {
        let mut data = crate::test_support::xorshift_bytes(4096);
        data[0..4].copy_from_slice(LOCAL_SIG);
        for cut in [0, 1, 4, 30, 100, 4096] {
            let _ = read_all(&data[..cut]);
        }
        let zip = plain(&[Spec::deflated("a", b"hello"), Spec::stored("b", b"x")]);
        for cut in 0..zip.len() {
            let _ = read_all(&zip[..cut]);
            let mut flipped = zip.clone();
            flipped[cut] ^= 0xFF;
            let _ = read_all(&flipped);
        }
    }

    /// `zip` with its end record's entry count set to `n`.
    fn with_count(mut zip: Vec<u8>, n: u16) -> Vec<u8> {
        let end = zip.len() - END_LEN;
        for at in [end + 8, end + 10] {
            zip[at..at + 2].copy_from_slice(&n.to_le_bytes());
        }
        zip
    }

    /// `a.txt`, then `run.sh` holding [`DECOYED`] behind a stray directory
    /// signature, which ends the walk as it ends `ditto`.
    fn walk_blocked() -> Vec<u8> {
        let mut hidden = Spec::deflated("run.sh", DECOYED);
        hidden.gap_before = CENTRAL_SIG.to_vec();
        plain(&[Spec::stored("a.txt", b"a"), hidden])
    }

    /// A Zip64 end record saying `entries`, `size` and `start`.
    fn zip64_record(entries: u64, size: u64, start: u64) -> Vec<u8> {
        let mut record = END64_SIG.to_vec();
        record.extend(44u64.to_le_bytes());
        record.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        for value in [entries, entries, size, start] {
            record.extend(value.to_le_bytes());
        }
        record
    }

    /// A Zip64 locator naming offset `at`.
    fn locator(at: u64) -> Vec<u8> {
        let mut locator = LOCATOR_SIG.to_vec();
        locator.extend([0; 4]);
        locator.extend(at.to_le_bytes());
        locator.extend(1u32.to_le_bytes());
        locator
    }

    /// `zip` with a Zip64 end record saying `entries` and the classic
    /// record's size and start, then a locator naming `named`, or the
    /// record when `None`, before its end record.
    fn with_zip64_end(mut zip: Vec<u8>, entries: u64, named: Option<u64>) -> Vec<u8> {
        let end = zip.len() - END_LEN;
        let size = u64::from(le_u32(&zip, end + 12).unwrap());
        let start = u64::from(le_u32(&zip, end + 16).unwrap());
        let mut records = zip64_record(entries, size, start);
        records.extend(locator(named.unwrap_or(end as u64)));
        zip.splice(end..end, records);
        zip
    }

    /// [`walk_blocked`] with a Zip64 end record and locator whose entry
    /// count is 1.
    fn zip64_undercount() -> Vec<u8> {
        with_zip64_end(walk_blocked(), 1, None)
    }

    /// `a.txt`, whose data holds a local record of `run.sh` ([`DECOYED`]),
    /// listed by a directory record past the count of 1.
    fn overlap_undercount() -> Vec<u8> {
        let streaming = Layout {
            no_end: true,
            ..Layout::default()
        };
        let mut text = b"note\n".to_vec();
        let inside = (LOCAL_LEN + "a.txt".len() + text.len()) as u32;
        text.extend(build(&[Spec::deflated("run.sh", DECOYED)], &streaming));
        let two = plain(&[
            Spec::stored("a.txt", &text),
            Spec::deflated("run.sh", DECOYED),
        ]);
        let end = two.len() - END_LEN;
        let first = le_u32(&two, end + 16).unwrap() as usize + CENTRAL_LEN + "a.txt".len();
        let mut record = two[first..end].to_vec();
        record[42..46].copy_from_slice(&inside.to_le_bytes());
        let mut zip = plain(&[Spec::stored("a.txt", &text)]);
        let at = zip.len() - END_LEN;
        zip.splice(at..at, record.iter().copied());
        let eocd = at + record.len();
        let size = le_u32(&zip, eocd + 12).unwrap() + record.len() as u32;
        zip[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
        zip
    }

    /// [`walk_blocked`] with no entry count or directory size in its end
    /// record.
    fn zero_count() -> Vec<u8> {
        let mut zip = with_count(walk_blocked(), 0);
        let end = zip.len() - END_LEN;
        zip[end + 12..end + 16].fill(0);
        zip
    }

    /// A directory record past the entry count is read, though the walk
    /// cannot reach its member.
    #[test]
    fn undercount_is_read() {
        let (seen, r) = read_all(&with_count(walk_blocked(), 1));
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// A Zip64 end record's entry count is advisory too.
    #[test]
    fn zip64_undercount_is_read() {
        let (seen, r) = read_all(&zip64_undercount());
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// A record past the count whose local header is inside another
    /// member's data, so no walk reaches it, is read; the overlap is a gap.
    #[test]
    fn undercount_overlap_is_read() {
        let (seen, r) = read_all(&overlap_undercount());
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
        let overlap = GapKind::Disagree(Disagreement::Overlap);
        assert!(kinds(&r).contains(&overlap), "{r:?}");
    }

    /// An end record with no count or size still has the directory it
    /// points at read.
    #[test]
    fn zero_count_is_read() {
        let (seen, r) = read_all(&zero_count());
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// `run.sh` holding [`DECOYED`] in a shell-prefixed zip whose end record
    /// says 0 entries.
    fn prefixed_zero_count() -> Vec<u8> {
        let zip = build(
            &[Spec::deflated("run.sh", DECOYED)],
            &Layout {
                prefix: b"#!/bin/sh\nexit 0\n".to_vec(),
                ..Layout::default()
            },
        );
        with_count(zip, 0)
    }

    /// `run.sh` holding [`DECOYED`] in a shell-prefixed zip saying `count`
    /// entries and a comment of `comment_len` bytes, then `tail`.
    fn trailing(count: u16, comment_len: u16, tail: &[u8]) -> Vec<u8> {
        let mut zip = with_count(prefixed_zero_count(), count);
        let n = zip.len();
        zip[n - 2..].copy_from_slice(&comment_len.to_le_bytes());
        zip.extend(tail);
        zip
    }

    /// Trailing bytes after the end record, or a comment length that does
    /// not reach the end, as unzip, bsdtar and Python allow.
    fn trailing_cases() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("trailing newline", trailing(1, 0, b"\n")),
            ("trailing newline, no count", trailing(0, 0, b"\n")),
            ("comment length past the end", trailing(1, 5, b"")),
            ("comment length short of the end", trailing(1, 1, b"abc")),
        ]
    }

    /// A prefixed zip with bytes after its end record is detected and read
    /// in full.
    #[test]
    fn trailing_bytes_detected() {
        for (case, zip) in trailing_cases() {
            assert!(is_zip(&zip), "{case}");
            let (seen, r) = read_all(&zip);
            assert!(has_bytes(&seen, DECOYED), "{case}: {r:?}");
            assert!(r.gaps.is_empty(), "{case}: {r:?}");
        }
    }

    /// An end record followed by bytes is a zip only when its directory
    /// names a local header.
    #[test]
    fn trailing_end_needs_member() {
        let mut data = b"#!/bin/sh\nexit 0\n".to_vec();
        data.extend(crate::test_support::xorshift_bytes(4096));
        let cd = data.len() as u32;
        let mut record = CENTRAL_SIG.to_vec();
        record.extend([0; 38]);
        record.extend(100u32.to_le_bytes());
        data.extend(&record);
        let mut end = END_SIG.to_vec();
        end.extend([0, 0, 0, 0, 1, 0, 1, 0]);
        end.extend((CENTRAL_LEN as u32).to_le_bytes());
        end.extend(cd.to_le_bytes());
        end.extend([0, 0]);
        let file = [&data[..], &end, b"\n"].concat();
        assert!(!is_zip(&file));
        let mut file = file;
        file[100..104].copy_from_slice(LOCAL_SIG);
        assert!(is_zip(&file));
    }

    /// `a.txt`, then `run.sh` ([`DECOYED`]) behind a stray directory
    /// signature. The end record lists only `a.txt`; its comment holds a
    /// directory of both and a decoy end record for it, whose comment runs
    /// past the end of the file, which unzip, bsdtar and Python read.
    fn trailing_decoy_end() -> Vec<u8> {
        let mut hidden = Spec::deflated("run.sh", DECOYED);
        hidden.gap_before = CENTRAL_SIG.to_vec();
        let both = plain(&[Spec::stored("a.txt", b"a"), hidden.clone()]);
        hidden.hidden = true;
        let mut zip = plain(&[Spec::stored("a.txt", b"a"), hidden]);
        let both_end = both.len() - END_LEN;
        let cd = le_u32(&both, both_end + 16).unwrap() as usize;
        let mut comment = both[cd..both_end].to_vec();
        let mut decoy = both[both_end..].to_vec();
        decoy[16..20].copy_from_slice(&(zip.len() as u32).to_le_bytes());
        decoy[20..22].copy_from_slice(&1u16.to_le_bytes());
        comment.extend(decoy);
        let n = zip.len();
        zip[n - 2..].copy_from_slice(&(comment.len() as u16).to_le_bytes());
        zip.extend(comment);
        zip
    }

    /// The last end record's directory is read as well as the one whose
    /// comment reaches the end.
    #[test]
    fn trailing_decoy_read() {
        let (seen, r) = read_all(&trailing_decoy_end());
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// A prefixed zip whose end record says 0 entries is detected and read.
    #[test]
    fn prefixed_zero_count_detected() {
        let zip = prefixed_zero_count();
        assert!(is_zip(&zip));
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// An end record with no entries at the end of a file with no directory
    /// where it points stays non-zip, from its last bytes or the wider search,
    /// with or without a locator naming nothing.
    #[test]
    fn stray_end_not_zip() {
        let mut data = b"#!/bin/sh\nexit 0\n".to_vec();
        data.extend(crate::test_support::xorshift_bytes(150_000));
        for (size, start) in [
            (0u32, 0u32),
            (100, 7),
            (4096, 0),
            (120_000, 99),
            (0, 140_000),
            (8, u32::MAX),
        ] {
            for named in [None, Some(0), Some(u64::MAX)] {
                let mut file = data.clone();
                file.extend(named.map(locator).unwrap_or_default());
                file.extend(END_SIG);
                file.extend([0; 8]);
                file.extend(size.to_le_bytes());
                file.extend(start.to_le_bytes());
                file.extend([0; 2]);
                assert!(!ends_with_entries(&file[file.len() - END_LEN..]));
                assert!(!is_zip(&file), "size {size}, start {start}, {named:?}");
            }
        }
    }

    /// [`prefixed_zero_count`] with a 65,535-byte record comment, so the
    /// directory starts before the last 64 KiB.
    fn padded_zero_count() -> Vec<u8> {
        let mut zip = prefixed_zero_count();
        let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
        zip[cd + 32..cd + 34].copy_from_slice(&u16::MAX.to_le_bytes());
        let eocd = zip.len() - END_LEN;
        zip.splice(eocd..eocd, std::iter::repeat_n(b' ', 0xFFFF));
        let eocd = zip.len() - END_LEN;
        let size = le_u32(&zip, eocd + 12).unwrap() + 0xFFFF;
        zip[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
        zip
    }

    /// [`prefixed_zero_count`] as a Zip64 archive: the classic record says
    /// 0 entries and an unknown size; the Zip64 record has the real values,
    /// with `entries` as its count.
    fn zip64_zero_count(entries: u64) -> Vec<u8> {
        let zip = build(
            &[Spec::deflated("run.sh", DECOYED)],
            &Layout {
                prefix: b"#!/bin/sh\nexit 0\n".to_vec(),
                zip64: true,
                ..Layout::default()
            },
        );
        let mut zip = with_count(zip, 0);
        let record = zip.windows(4).rposition(|w| w == END64_SIG).unwrap();
        for at in [record + 24, record + 32] {
            zip[at..at + 8].copy_from_slice(&entries.to_le_bytes());
        }
        zip
    }

    /// `run.sh` holding [`DECOYED`] after a prefix that its offsets count
    /// (an adjusted self-extracting zip), with no count or size in its end
    /// record, only the directory's start.
    fn stated_zero() -> Vec<u8> {
        let mut first = Spec::deflated("run.sh", DECOYED);
        first.gap_before = b"#!/bin/sh\nexit 0\n".to_vec();
        let mut zip = with_count(plain(&[first]), 0);
        let end = zip.len() - END_LEN;
        zip[end + 12..end + 16].fill(0);
        zip
    }

    /// A zero-count directory that starts before the last 64 KiB is found
    /// by reading where the end record puts it.
    #[test]
    fn padded_directory_detected() {
        let zip = padded_zero_count();
        assert!(is_zip(&zip));
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// With a locator, detection takes the count and the directory's place
    /// from the Zip64 record, as the reader does.
    #[test]
    fn zip64_zero_count_detected() {
        for entries in [1, 0] {
            let zip = zip64_zero_count(entries);
            assert!(is_zip(&zip), "Zip64 entries {entries}");
            let (seen, r) = read_all(&zip);
            assert!(has_bytes(&seen, DECOYED), "{r:?}");
        }
    }

    /// An end record with no count or size is a zip when a directory
    /// starts where it says, as the reader reads it.
    #[test]
    fn stated_directory_detected() {
        let zip = stated_zero();
        assert!(is_zip(&zip));
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
        let missing = GapKind::Damaged(Damage::LocalHeaderMissing);
        assert!(!kinds(&r).contains(&missing), "{r:?}");
    }

    /// Fewer records than the count is still a short directory.
    #[test]
    fn overcount_is_short() {
        let (seen, r) = read_all(&with_count(plain(&[Spec::stored("a", b"alpha")]), 3));
        assert!(has_bytes(&seen, b"alpha"));
        let short = GapKind::Damaged(Damage::CentralDirectoryShort);
        assert!(kinds(&r).contains(&short), "{r:?}");
    }

    /// [`walk_blocked`] with a Zip64 end record (1 entry) in `a.txt` that
    /// the locator names, so `run.sh`'s record runs past the end position.
    fn zip64_decoy_end() -> Vec<u8> {
        let layout = |text: &[u8]| {
            let mut hidden = Spec::deflated("run.sh", DECOYED);
            hidden.gap_before = CENTRAL_SIG.to_vec();
            plain(&[Spec::stored("a.txt", text), hidden])
        };
        let probe = layout(&[0; 5 + END64_LEN]);
        let end = probe.len() - END_LEN;
        let size = u64::from(le_u32(&probe, end + 12).unwrap());
        let start = u64::from(le_u32(&probe, end + 16).unwrap());
        let mut text = b"note\n".to_vec();
        text.extend(zip64_record(1, size, start));
        let mut zip = layout(&text);
        let decoy = (LOCAL_LEN + "a.txt".len() + 5) as u64;
        zip.splice(end..end, locator(decoy));
        zip
    }

    /// [`zip64_decoy_end`] with every classic field set to the all-ones
    /// marker, so each reading takes the decoy's count of 1.
    fn marked_decoy_end() -> Vec<u8> {
        let mut zip = zip64_decoy_end();
        let end = zip.len() - END_LEN;
        zip[end + 8..end + 20].copy_from_slice(&[0xFF; 12]);
        zip
    }

    /// `run.sh` ([`DECOYED`]) after a prefix holding an empty Zip64 record
    /// the locator names; the real one (1 entry) sits before the locator,
    /// and the commented classic record says `count`.
    fn zip64_prefix_decoy(count: u16) -> Vec<u8> {
        let head = b"#!/bin/sh\n";
        let mut prefix = head.to_vec();
        prefix.extend(zip64_record(0, 0, 0));
        prefix.extend(b"\nexit 0\n");
        let layout = Layout {
            prefix,
            ..Layout::default()
        };
        let zip = with_count(build(&[Spec::deflated("run.sh", DECOYED)], &layout), count);
        let mut zip = with_zip64_end(zip, 1, Some(head.len() as u64));
        let end = zip.len() - END_LEN;
        zip[end + 20..].copy_from_slice(&1u16.to_le_bytes());
        zip.push(b'c');
        zip
    }

    /// [`prefixed_zero_count`] with a locator naming no Zip64 record before
    /// its end record, as the comment of its one directory record.
    fn dangling_locator() -> Vec<u8> {
        let mut zip = prefixed_zero_count();
        let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
        zip[cd + 32..cd + 34].copy_from_slice(&(LOCATOR_LEN as u16).to_le_bytes());
        let eocd = zip.len() - END_LEN;
        zip.splice(eocd..eocd, locator(0));
        let eocd = zip.len() - END_LEN;
        let size = le_u32(&zip, eocd + 12).unwrap() + LOCATOR_LEN as u32;
        zip[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
        zip
    }

    /// A decoy Zip64 record the locator names hides neither the classic
    /// count nor the Zip64 record before the locator (Python 3.9's reading).
    #[test]
    fn zip64_decoy_detected() {
        for count in [1, 0] {
            let zip = zip64_prefix_decoy(count);
            assert!(is_zip(&zip), "classic count {count}");
            let (seen, r) = read_all(&zip);
            assert!(has_bytes(&seen, DECOYED), "{r:?}");
        }
    }

    /// [`prefixed_zero_count`] with its stated start and header offset 64
    /// bytes past where they are.
    fn negative_shift() -> Vec<u8> {
        let mut zip = prefixed_zero_count();
        let bias = 64 + b"#!/bin/sh\nexit 0\n".len() as u32;
        let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
        let eocd = zip.len() - END_LEN;
        for at in [cd + 42, eocd + 16] {
            let value = le_u32(&zip, at).unwrap() + bias;
            zip[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        zip
    }

    /// A zero-count directory before its stated start is detected and read
    /// there, shifted back, as unzip, Python and libarchive read it.
    #[test]
    fn negative_shift_detected() {
        let zip = negative_shift();
        assert!(is_zip(&zip));
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
        assert!(r.gaps.is_empty(), "{r:?}");
    }

    /// `run.sh` ([`DECOYED`]) in a shell-prefixed zip whose end record says
    /// no entries and a size one byte too big, so only libarchive's forward
    /// search from where the size puts the directory finds it.
    fn oversized_directory() -> Vec<u8> {
        let mut zip = prefixed_zero_count();
        let end = zip.len() - END_LEN;
        let size = le_u32(&zip, end + 12).unwrap() + 1;
        zip[end + 12..end + 16].copy_from_slice(&size.to_le_bytes());
        zip
    }

    /// [`prefixed_zero_count`] with a zeroed end record, and a Zip64 record
    /// saying no entries and no size, with the unshifted start: libarchive
    /// searches forward from the stated start.
    fn zip64_no_size() -> Vec<u8> {
        let zip = prefixed_zero_count();
        let end = zip.len() - END_LEN;
        let start = u64::from(le_u32(&zip, end + 16).unwrap());
        let mut records = zip64_record(0, 0, start);
        records.extend(locator(end as u64));
        let mut zip = zip[..end].to_vec();
        zip.extend(records);
        zip.extend(END_SIG);
        zip.extend([0; 18]);
        zip
    }

    /// `a.txt` behind padding, then `run.sh` ([`DECOYED`]) behind a stray
    /// directory signature. The end record states a directory of `a.txt`,
    /// but its size puts the start in junk after it, from which
    /// libarchive's search reaches a second directory of `run.sh`, shifted
    /// by its distance from the stated start.
    fn second_directory() -> Vec<u8> {
        let mut hidden = Spec::deflated("run.sh", DECOYED);
        hidden.gap_before = CENTRAL_SIG.to_vec();
        hidden.hidden = true;
        let note = [b'a'; 200];
        let mut zip = plain(&[Spec::stored("a.txt", &note), hidden.clone()]);
        let run_at = LOCAL_LEN + "a.txt".len() + note.len() + CENTRAL_SIG.len();
        let end = zip.len() - END_LEN;
        let mut eocd = zip.split_off(end);
        let cd1 = le_u32(&eocd, 16).unwrap() as usize;
        zip.extend([b'j'; 16]);
        let cd2 = zip.len();
        hidden.hidden = false;
        let listed = plain(&[hidden]);
        let listed_end = listed.len() - END_LEN;
        let record = le_u32(&listed, listed_end + 16).unwrap() as usize;
        let mut record = listed[record..listed_end].to_vec();
        let header = (run_at - (cd2 - cd1)) as u32;
        record[42..46].copy_from_slice(&header.to_le_bytes());
        zip.extend(&record);
        let into_junk = end + 1;
        eocd[12..16].copy_from_slice(&((zip.len() - into_junk) as u32).to_le_bytes());
        zip.extend(eocd);
        zip
    }

    /// libarchive's forward search for the directory.
    fn forward_search_cases() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            (
                "directory size one too big, no count",
                oversized_directory(),
            ),
            ("zip64 with no size, no count", zip64_no_size()),
            (
                "forward search reaches a second directory",
                second_directory(),
            ),
        ]
    }

    /// A directory only libarchive's forward search finds is detected and
    /// read.
    #[test]
    fn forward_search_read() {
        for (case, zip) in forward_search_cases() {
            assert!(is_zip(&zip), "{case}");
            let (seen, r) = read_all(&zip);
            assert!(has_bytes(&seen, DECOYED), "{case}: {r:?}");
        }
    }

    /// The forward search stops at an end record: a stray directory
    /// signature past it is not a directory.
    #[test]
    fn forward_search_stops() {
        let records = first_records(b"xxPK\x05\x06xxPK\x01\x02", &[0, 3, 7]);
        assert_eq!(records[&0], Some(2));
        assert_eq!(records[&3], Some(8));
        assert_eq!(records[&7], Some(8));
        assert_eq!(first_records(b"xxxx", &[0, 2])[&2], None);
    }

    /// A locator naming no Zip64 record leaves the classic values (Python
    /// 3.9's and bsdtar's reading).
    #[test]
    fn dangling_locator_detected() {
        let zip = dangling_locator();
        assert!(is_zip(&zip));
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// `a.txt` and its directory, then `run.sh` ([`DECOYED`]) and its own
    /// directory, then 56 bytes with no Zip64 signature that pass
    /// libarchive's checks and state `run.sh`'s directory, a locator naming
    /// them, and an end record for `a.txt`'s directory that fails
    /// libarchive's checks (2 entries on its disk, 1 in total).
    fn unsigned_zip64() -> Vec<u8> {
        let first = plain(&[Spec::stored("a.txt", b"a")]);
        let end = first.len() - END_LEN;
        let cd1 = le_u32(&first, end + 16).unwrap() as usize;
        let mut zip = first[..end].to_vec();
        let second = plain(&[Spec::deflated("run.sh", DECOYED)]);
        let second_end = second.len() - END_LEN;
        let base = zip.len();
        let cd2 = base + le_u32(&second, second_end + 16).unwrap() as usize;
        zip.extend(&second[..second_end]);
        zip[cd2 + 42..cd2 + 46].copy_from_slice(&(base as u32).to_le_bytes());
        let fake = zip.len() as u64;
        let mut record = zip64_record(1, 0, cd2 as u64);
        record[..4].copy_from_slice(END_SIG);
        zip.extend(record);
        zip.extend(locator(fake));
        let size = (zip.len() - cd1) as u32;
        zip.extend(END_SIG);
        zip.extend([0, 0, 0, 0, 2, 0, 1, 0]);
        zip.extend(size.to_le_bytes());
        zip.extend((cd1 as u32).to_le_bytes());
        zip.extend([0, 0]);
        zip
    }

    /// [`prefixed_zero_count`] with a count of 1, its directory record
    /// giving `run.sh`'s absolute offset (not shifted for the prefix), then
    /// `tail`: unzip finds no header at the shifted offset and retries
    /// unshifted.
    fn unshifted_header(tail: &[u8]) -> Vec<u8> {
        let mut zip = with_count(prefixed_zero_count(), 1);
        let cd = zip.windows(4).rposition(|w| w == CENTRAL_SIG).unwrap();
        let prefix = b"#!/bin/sh\nexit 0\n".len() as u32;
        zip[cd + 42..cd + 46].copy_from_slice(&prefix.to_le_bytes());
        zip.extend(tail);
        zip
    }

    /// A directory record whose local header is unshifted is detected and
    /// read there, as unzip retries it.
    #[test]
    fn unshifted_header_read() {
        for tail in [&b""[..], b"\n"] {
            let zip = unshifted_header(tail);
            assert!(is_zip(&zip), "tail {tail:?}");
            let (seen, r) = read_all(&zip);
            assert!(has_bytes(&seen, DECOYED), "{r:?}");
            assert!(r.gaps.is_empty(), "{r:?}");
        }
    }

    /// A locator naming unsigned bytes that libarchive takes as a Zip64
    /// record still has the directory they state read, as bsdtar does.
    #[test]
    fn unsigned_zip64_read() {
        let zip = unsigned_zip64();
        assert!(is_zip(&zip));
        let (seen, r) = read_all(&zip);
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
        assert!(has_bytes(&seen, b"a"), "{r:?}");
    }

    /// libarchive's checks on unsigned Zip64 bytes: the locator's disks, the
    /// record's size, disks and counts.
    #[test]
    fn libarchive_zip64_checks() {
        let record = zip64_record(1, 0, 0);
        let locator = locator(0);
        assert!(libarchive_zip64(&locator, &record, 56));
        assert!(!libarchive_zip64(&locator, &record, 55));
        let mut bad = record.clone();
        bad[20] = 1;
        assert!(!libarchive_zip64(&locator, &bad, 56));
        let mut bad = record.clone();
        bad[24] = 2;
        assert!(!libarchive_zip64(&locator, &bad, 56));
        let mut bad = locator.clone();
        bad[16] = 2;
        assert!(!libarchive_zip64(&bad, &record, 56));
        let mut bad = locator.clone();
        bad[4] = 1;
        assert!(!libarchive_zip64(&bad, &record, 56));
        // The size field plus 12 must lie in 56..=16384 and not overflow.
        for (size, ok) in [(43, false), (44, true), (16372, true), (16373, false)] {
            let mut r = record.clone();
            r[4..12].copy_from_slice(&(size as u64).to_le_bytes());
            assert_eq!(libarchive_zip64(&locator, &r, 1 << 20), ok, "{size}");
        }
        let mut r = record.clone();
        r[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(!libarchive_zip64(&locator, &r, u64::MAX));
    }

    /// `data` with its `fail`th read failing, as an I/O error or a refused
    /// allowance does.
    struct FailingRead<'d> {
        data: &'d [u8],
        fail: usize,
        reads: std::cell::Cell<usize>,
    }

    impl ByteSource for FailingRead<'_> {
        fn source_len(&self) -> u64 {
            self.data.source_len()
        }

        fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            let n = self.reads.replace(self.reads.get() + 1);
            (n != self.fail).then(|| self.data.read_range(off, len))?
        }
    }

    /// A failed read leaves the format unknown, never "not a zip" (§11.8).
    #[test]
    fn failed_read_unknown() {
        let zips = [
            prefixed_zero_count(),
            zip64_zero_count(0),
            zip64_prefix_decoy(0),
            dangling_locator(),
            negative_shift(),
        ];
        for (i, zip) in zips.iter().enumerate() {
            for fail in 0..12 {
                let reads = std::cell::Cell::new(0);
                let src = FailingRead {
                    data: zip,
                    fail,
                    reads,
                };
                assert_ne!(is_zip_format(&src), Some(false), "zip {i}, read {fail}");
            }
        }
    }

    /// `data`, summing the bytes asked of it.
    struct CountingRead<'d> {
        data: &'d [u8],
        read: Cell<u64>,
    }

    impl ByteSource for CountingRead<'_> {
        fn source_len(&self) -> u64 {
            self.data.source_len()
        }

        fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            self.read.set(self.read.get() + len as u64);
            self.data.read_range(off, len)
        }
    }

    /// Detection's searches share one budget: three ~7 MiB searches (the
    /// classic, named Zip64 and before-locator readings) exhaust it, and
    /// running out counts as a zip (§11.12).
    #[test]
    fn probe_budget_shared() {
        let mut data = vec![0; 7 << 20];
        data.extend(CENTRAL_SIG);
        data.extend([0; CENTRAL_LEN - 4]);
        let zip64_at = data.len() as u64;
        data.extend(zip64_record(0, 0, 1));
        data.extend(locator(zip64_at));
        let end_at = data.len() as u32;
        data.extend(END_SIG);
        data.extend([0; 8]);
        data.extend(end_at.to_le_bytes());
        data.extend(0u32.to_le_bytes());
        data.extend(0u16.to_le_bytes());
        let src = CountingRead {
            data: &data,
            read: Cell::new(0),
        };
        assert_eq!(is_zip_format(&src), Some(true));
        let most = MAX_PROBE_BYTES + 2 * END_SEARCH_LEN as u64;
        assert!(src.read.get() <= most, "{} read", src.read.get());
    }

    /// `a.txt`, then a directory record past the count of 1 named `ghost`,
    /// pointing at no local header, whose comment is the end record.
    fn straddling_record() -> Vec<u8> {
        let mut zip = plain(&[Spec::stored("a.txt", b"a")]);
        let mut ghost = CENTRAL_SIG.to_vec();
        ghost.extend([0; 24]); // versions, flags, method, time, CRC, sizes
        ghost.extend(5u16.to_le_bytes());
        ghost.extend(0u16.to_le_bytes());
        ghost.extend((END_LEN as u16).to_le_bytes());
        ghost.extend([0; 8]); // disk, attributes
        ghost.extend(0x7FFFu32.to_le_bytes());
        ghost.extend(b"ghost");
        let at = zip.len() - END_LEN;
        zip.splice(at..at, ghost.iter().copied());
        let eocd = at + ghost.len();
        let size = le_u32(&zip, eocd + 12).unwrap() + ghost.len() as u32;
        zip[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
        zip
    }

    /// A record past the count that runs past the end position makes the
    /// directory short rather than being dropped without a word.
    #[test]
    fn past_end_record_gap() {
        let (_, r) = read_all(&marked_decoy_end());
        let short = GapKind::Damaged(Damage::CentralDirectoryShort);
        assert!(kinds(&r).contains(&short), "{r:?}");
    }

    /// A record straddling the end record is not read, so it leaves no gap
    /// under its name, but the directory is short.
    #[test]
    fn straddling_record_rejected() {
        let (seen, r) = read_all(&straddling_record());
        assert!(has_bytes(&seen, b"a"));
        assert!(!r.gaps.iter().any(|g| g.member.contains("ghost")), "{r:?}");
        let short = GapKind::Damaged(Damage::CentralDirectoryShort);
        assert!(kinds(&r).contains(&short), "{r:?}");
    }

    /// [`walk_blocked`] with a count of 1 and the 16-bit length at `field`
    /// of `run.sh`'s directory record (28 name, 30 extra, 32 comment) set to
    /// run past the end of the file.
    fn cut_record(field: usize) -> Vec<u8> {
        let mut zip = with_count(walk_blocked(), 1);
        let record = zip.windows(4).rposition(|w| w == CENTRAL_SIG).unwrap();
        zip[record + field..record + field + 2].copy_from_slice(&1000u16.to_le_bytes());
        zip
    }

    /// A record past the count that does not parse makes the directory
    /// short rather than ending it without a word.
    #[test]
    fn cut_record_gap() {
        for field in [28, 30, 32] {
            let (seen, r) = read_all(&cut_record(field));
            assert!(has_bytes(&seen, b"a"), "field {field}: {r:?}");
            let short = GapKind::Damaged(Damage::CentralDirectoryShort);
            assert!(kinds(&r).contains(&short), "field {field}: {r:?}");
        }
    }

    /// A Zip64 archive whose count is right reads no record past it.
    #[test]
    fn zip64_count_exact() {
        let specs = [Spec::stored("a", b"one"), Spec::deflated("b", b"two")];
        let layout = Layout {
            zip64: true,
            ..Layout::default()
        };
        let (seen, r) = read_all(&build(&specs, &layout));
        assert_eq!(seen.len(), 2, "{seen:?}");
        let missing = GapKind::Damaged(Damage::LocalHeaderMissing);
        assert!(!kinds(&r).contains(&missing), "{r:?}");
    }

    /// Whether `r` has a gap for a damaged or disagreeing directory.
    fn damaged(r: &ZipRead) -> bool {
        r.gaps
            .iter()
            .any(|g| matches!(g.kind, GapKind::Damaged(_) | GapKind::Disagree(_)))
    }

    /// Beside a signed Zip64 record whose count disagrees with the classic
    /// record's, Info-ZIP reads the classic record, so both are read (#363).
    #[test]
    fn disagreeing_reads_both() {
        let zip = zip64_decoy_end();
        let end = zip.len() - END_LEN;
        let readings = end_readings(&zip, end);
        assert!(
            readings.iter().any(|e| e.zip64 && e.entries == 1),
            "{readings:?}"
        );
        assert!(readings
            .iter()
            .any(|e| !e.zip64 && e.entries == 2 && e.ends_at == end as u64));
        let (seen, r) = read_all(&zip);
        let names: Vec<&str> = seen.iter().map(|s| s.0.as_str()).collect();
        assert!(
            names.contains(&"a.txt") && names.contains(&"run.sh"),
            "{r:?}"
        );
        assert!(has_bytes(&seen, DECOYED), "{r:?}");
    }

    /// A Zip64 archive whose classic fields all hold markers reads as the
    /// Zip64 record alone, in full.
    #[test]
    fn zip64_markers_only() {
        let specs = [Spec::stored("a", b"one"), Spec::deflated("b", b"two")];
        let layout = Layout {
            zip64: true,
            ..Layout::default()
        };
        let zip = build(&specs, &layout);
        let readings = end_readings(&zip, zip.len() - END_LEN);
        assert_eq!(readings.len(), 1, "{readings:?}");
        assert!(readings[0].zip64);
        let (seen, r) = read_all(&zip);
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(!damaged(&r), "{r:?}");
    }

    /// [`plain`] `a` with a Zip64 end record saying `entries` and the
    /// classic start set to the all-ones marker.
    fn start_marked(entries: u64) -> Vec<u8> {
        let mut zip = with_zip64_end(plain(&[Spec::stored("a", b"alpha")]), entries, None);
        let end = zip.len() - END_LEN;
        zip[end + 16..end + 20].copy_from_slice(&[0xFF; 4]);
        zip
    }

    /// With only the start marked, Info-ZIP takes the Zip64 record when the
    /// count and size agree with it, and the classic record when they do not.
    #[test]
    fn partial_marker_agreement() {
        let agree = start_marked(1);
        let readings = end_readings(&agree, agree.len() - END_LEN);
        assert!(readings.iter().all(|e| e.zip64), "{readings:?}");
        let (seen, r) = read_all(&agree);
        assert!(has_bytes(&seen, b"alpha"), "{r:?}");
        assert!(!damaged(&r), "{r:?}");
        let disagree = start_marked(2);
        let readings = end_readings(&disagree, disagree.len() - END_LEN);
        assert!(
            readings.iter().any(|e| e.stated_start == U32_MAX),
            "{readings:?}"
        );
    }
}
