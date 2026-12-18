//! Finding the end records and where the central directory starts.

use std::cell::Cell;
use std::collections::HashMap;

use crate::formats::source::ByteSource;

use super::resync::ends_stream;
use super::{
    le_u16, le_u32, le_u64, sig_at, END64_LEN, END64_SIG, END_LEN, END_SEARCH_LEN, END_SIG,
    LOCATOR_LEN, LOCATOR_SIG, U16_MAX, U32_MAX,
};

/// Start offsets of `PK\x05\x06` in the last [`END_SEARCH_LEN`] bytes of
/// `data`, nearest the end first.
pub(super) fn end_candidates(data: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let last = data.len().checked_sub(END_LEN);
    let first = data.len().saturating_sub(END_SEARCH_LEN);
    last.into_iter()
        .flat_map(move |last| (first..=last).rev())
        .filter(move |&p| sig_at(data, p, END_SIG))
}

/// Where the end record at `pos` says its comment ends.
pub(super) fn comment_end(data: &[u8], pos: usize) -> Option<usize> {
    let len = le_u16(data, pos + 20)?;
    Some(pos + END_LEN + usize::from(len))
}

/// The end records readers use: the last one whose comment ends at the end
/// of the data, and the last one at all (unzip, Python and libarchive,
/// which allow trailing bytes). At most two.
pub(super) fn end_records(data: &[u8]) -> Vec<usize> {
    let reaching = end_candidates(data).find(|&p| comment_end(data, p) == Some(data.len()));
    let last = end_candidates(data).next().filter(|&p| Some(p) != reaching);
    reaching.into_iter().chain(last).collect()
}

/// What the end records say about the central directory.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct End {
    /// Where the central directory says it starts, before any prefix shift.
    pub(super) stated_start: u64,
    pub(super) size: u64,
    pub(super) entries: u64,
    /// Where the central directory actually ends: the (Zip64) end record.
    pub(super) ends_at: u64,
    pub(super) zip64: bool,
}

impl End {
    /// Where libarchive starts its search for the directory: the stated
    /// start for a Zip64 record, else where the size puts it.
    pub(super) fn search_from(&self) -> Option<u64> {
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
pub(super) fn libarchive_zip64(locator: &[u8], record: &[u8], room: u64) -> bool {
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
pub(super) fn end_readings(data: &[u8], pos: usize) -> Vec<End> {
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
pub(super) fn classic_end(record: &[u8], pos: u64) -> Option<End> {
    Some(End {
        entries: u64::from(le_u16(record, 10)?),
        size: u64::from(le_u32(record, 12)?),
        stated_start: u64::from(le_u32(record, 16)?),
        ends_at: pos,
        zip64: false,
    })
}

/// The values of the Zip64 end record `record`, which is at `at`.
pub(super) fn zip64_end(record: &[u8], at: u64) -> Option<End> {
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
pub(super) struct Start {
    pub(super) at: u64,
    /// Added to each record's local-header offset.
    pub(super) shift: i64,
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
pub(super) struct Directory {
    pub(super) start: Start,
    pub(super) entries: u64,
    pub(super) ends_at: u64,
}

/// Where readers look for `end`'s central directory, each shifted by its
/// distance from the stated start: where the size puts it before the end
/// record (Info-ZIP, Python), the stated start, and `searched`, the first
/// record signature libarchive's search reaches ([`End::search_from`]).
/// Distinct; a caller still checks each for a directory signature.
pub(super) fn directory_starts(end: &End, searched: Option<u64>) -> Vec<Start> {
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
pub(super) fn first_records(data: &[u8], bases: &[u64]) -> HashMap<u64, Option<u64>> {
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

/// Bytes one [`is_zip_format`](super::is_zip_format) call reads across all its [`next_record`]
/// searches and `detect::names_local_header` records (§11.12).
pub(super) const MAX_PROBE_BYTES: u64 = 8 << 20;

/// What [`next_record`] reached.
pub(super) enum Search {
    Found(u64),
    NotFound,
    /// The budget ran out before a signature.
    TooFar,
}

/// The first directory or end record signature at or after `from` in
/// `src`, as [`first_records`] finds it in memory, each chunk charged to
/// `budget`. `None` if a read fails.
pub(super) fn next_record<S: ByteSource + ?Sized>(
    src: &S,
    from: u64,
    budget: &Cell<u64>,
) -> Option<Search> {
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
