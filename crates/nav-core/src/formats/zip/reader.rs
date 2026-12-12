//! The walk over both views that decodes each member once.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use crate::engine::budget::ShareBudget;
use crate::formats::decode::DecodeError;
use crate::formats::{bzip2, inflate};

use super::detect::{header_offsets, is_zip_format};
use super::locate::{directory_starts, end_readings, end_records, first_records, Directory, End};
use super::record::{central_at, local_at, Central, Local};
use super::{
    le_u32, le_u64, mask, merged, sig_at, Damage, Disagreement, Gap, GapKind, Limit, Member,
    Unmasked, ZipLimits, ZipRead, AES, BZIP2, CENTRAL_SIG, COMPARED_FLAGS, DEFLATE, DESCRIPTOR_SIG,
    END64_SIG, END_SIG, ENTRY_COST, FLAG_DESCRIPTOR, FLAG_ENCRYPTED, FLAG_STRONG_ENCRYPTION,
    LOCAL_SIG, MAX_GAPS, MAX_NAME_CHARS, STORED,
};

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
pub(super) fn ends_stream(data: &[u8], at: usize) -> bool {
    [CENTRAL_SIG, END_SIG, END64_SIG]
        .iter()
        .any(|sig| sig_at(data, at, sig))
}

/// What a resync search reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Resumed {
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
pub(super) struct Resync {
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
    pub(super) fn next(&mut self, data: &[u8], from: usize, shares: &mut ShareBudget) -> Resumed {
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
pub(super) fn display_name(name: &[u8]) -> String {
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
