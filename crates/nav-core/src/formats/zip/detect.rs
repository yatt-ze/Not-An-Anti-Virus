//! Sniffing whether a source is ZIP-format.

use std::borrow::Cow;
use std::cell::Cell;

use crate::formats::source::ByteSource;

use super::locate::{
    classic_end, comment_end, directory_starts, end_candidates, libarchive_zip64, next_record,
    zip64_end, End, Search, Start, MAX_PROBE_BYTES,
};
use super::record::central_at;
use super::{
    le_u16, le_u64, sig_at, CENTRAL_LEN, CENTRAL_SIG, END64_LEN, END64_SIG, END_LEN,
    END_SEARCH_LEN, END_SIG, LOCAL_SIG, LOCATOR_LEN, LOCATOR_SIG,
};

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
pub(super) fn header_offsets(header: u64, shift: i64) -> [Option<u64>; 2] {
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
pub(super) fn ends_with_entries(last: &[u8]) -> bool {
    sig_at(last, 0, END_SIG)
        && last.len() == END_LEN
        && le_u16(last, 20) == Some(0)
        && le_u16(last, 10) != Some(0)
}
