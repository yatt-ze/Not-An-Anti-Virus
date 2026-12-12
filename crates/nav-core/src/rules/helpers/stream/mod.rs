//! One streaming pass over a truncated file, shared by `suspicious-strings`
//! and `high-entropy-content` so bytes past the held prefix are read once
//! (§11.12, #53).

use std::ops::Range;

use crate::engine::context::ScanContext;
use crate::rules::helpers::entropy::TextEntropy;
use crate::rules::helpers::macho_ranges::streamed_ranges;
use crate::rules::helpers::text_scan::{self, Hits};

/// What the shared pass produced: the strings `Hits`, and one entropy
/// accumulator per Mach-O range that extends past the prefix.
pub(crate) struct SharedStream {
    hits: Hits,
    delivered: bool,
    ranges: Vec<RangeFeed>,
}

struct RangeFeed {
    range: Range<u64>,
    acc: TextEntropy,
    fed_to: u64,
}

impl SharedStream {
    /// The strings result: its hits and whether the whole file was delivered.
    pub(crate) fn strings(&self) -> (Hits, bool) {
        (self.hits.clone(), self.delivered)
    }

    /// The accumulator for `range`, only if every byte of it was fed. `None`
    /// for an unknown or partly fed range: the caller must stream it itself.
    pub(crate) fn entropy(&self, range: &Range<u64>) -> Option<TextEntropy> {
        self.ranges
            .iter()
            .find(|f| f.range == *range && f.fed_to == range.end)
            .map(|f| f.acc.clone())
    }
}

/// The cached shared pass for `ctx`, or `None` when it doesn't apply: strings
/// wouldn't stream the file, or no entropy range lies past the prefix. Each
/// rule then streams on its own. Whichever rule asks first runs the pass.
pub(crate) fn shared_stream(ctx: &ScanContext) -> Option<&SharedStream> {
    ctx.shared_stream_cache.get_or_init(|| run(ctx)).as_ref()
}

fn run(ctx: &ScanContext) -> Option<SharedStream> {
    if !text_scan::streams_truncated(ctx) {
        return None;
    }
    let held = ctx.content.as_ref()?.len() as u64;
    let mut ranges: Vec<RangeFeed> = streamed_ranges(ctx)?
        .into_iter()
        .filter(|range| range.end > held)
        .map(|range| RangeFeed {
            fed_to: range.start,
            acc: TextEntropy::new(),
            range,
        })
        .collect();
    if ranges.is_empty() {
        return None;
    }

    let mut hits = Hits::for_ctx(ctx);
    let mut first = true;
    let mut prev_end = 0u64;
    let delivered = ctx.for_each_window_at(
        0..ctx.file_len?,
        text_scan::STREAM_OVERLAP,
        |start, window, is_last| {
            text_scan::scan_window(window, first, is_last, &mut hits);
            first = false;
            let end = start + window.len() as u64;
            // Bytes before `prev_end` are carry, already fed.
            for feed in &mut ranges {
                let (lo, hi) = (prev_end.max(feed.range.start), end.min(feed.range.end));
                if lo < hi && lo == feed.fed_to {
                    let from = (lo - start) as usize;
                    feed.acc.feed(&window[from..from + (hi - lo) as usize]);
                    feed.fed_to = hi;
                }
            }
            prev_end = end;
        },
    );
    Some(SharedStream {
        hits,
        delivered,
        ranges,
    })
}

#[cfg(test)]
mod tests;
