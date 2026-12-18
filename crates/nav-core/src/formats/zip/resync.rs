use std::collections::BTreeMap;

use crate::formats::budget::ShareBudget;

use super::{sig_at, CENTRAL_SIG, END64_SIG, END_SIG, LOCAL_SIG};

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
