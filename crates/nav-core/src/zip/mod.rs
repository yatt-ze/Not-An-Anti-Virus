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
pub(crate) mod tests_support;

#[cfg(test)]
mod tests;
