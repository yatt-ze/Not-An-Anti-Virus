//! Byte-entropy measurement: whole-range Shannon, and Miller-Madow over 64 KiB
//! windows (§5.2).

/// Block size for window scoring: a window is two consecutive blocks (64 KiB,
/// stride one block), aligned to the start of the scored range.
pub(crate) const WINDOW_BLOCK_BYTES: usize = 32 * 1024;

/// Accumulates a `__TEXT` range's whole-range histogram and the highest
/// Miller–Madow entropy over its 64 KiB windows ([`WINDOW_BLOCK_BYTES`]).
/// Results do not depend on how the bytes are split across `feed` calls.
#[derive(Clone)]
pub(crate) struct TextEntropy {
    counts: [u64; 256],
    len: u64,
    block: [u64; 256],
    block_len: usize,
    prev: Option<[u64; 256]>,
    max_window: Option<f64>,
}

impl TextEntropy {
    pub(crate) fn new() -> Self {
        Self {
            counts: [0; 256],
            len: 0,
            block: [0; 256],
            block_len: 0,
            prev: None,
            max_window: None,
        }
    }

    pub(crate) fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let take = bytes.len().min(WINDOW_BLOCK_BYTES - self.block_len);
            let (head, rest) = bytes.split_at(take);
            for &b in head {
                self.block[b as usize] += 1;
            }
            self.block_len += take;
            self.len += take as u64;
            bytes = rest;
            if self.block_len == WINDOW_BLOCK_BYTES {
                self.score_window();
                for (c, b) in self.counts.iter_mut().zip(self.block.iter()) {
                    *c += *b;
                }
                self.prev = Some(self.block);
                self.block = [0; 256];
                self.block_len = 0;
            }
        }
    }

    /// Score the previous block plus the current (possibly partial) one.
    fn score_window(&mut self) {
        let Some(prev) = &self.prev else { return };
        let mut window = *prev;
        for (w, b) in window.iter_mut().zip(self.block.iter()) {
            *w += *b;
        }
        let total = WINDOW_BLOCK_BYTES as u64 + self.block_len as u64;
        let e = miller_madow_entropy(&window, total);
        self.max_window = Some(self.max_window.map_or(e, |m| m.max(e)));
    }

    /// Returns the whole-range histogram, its length, and the best window
    /// entropy (`None` under two blocks).
    pub(crate) fn finish(mut self) -> ([u64; 256], u64, Option<f64>) {
        if self.block_len > 0 {
            if self.len >= 2 * WINDOW_BLOCK_BYTES as u64 {
                self.score_window();
            }
            for (c, b) in self.counts.iter_mut().zip(self.block.iter()) {
                *c += *b;
            }
        }
        let max_window = if self.len >= 2 * WINDOW_BLOCK_BYTES as u64 {
            self.max_window
        } else {
            None
        };
        (self.counts, self.len, max_window)
    }
}

pub(crate) fn shannon_entropy(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    entropy_from_histogram(&counts, data.len() as u64)
}

/// Shannon entropy (bits/byte) of a byte distribution given as a 256-bucket
/// histogram plus its total count — the shared core [`shannon_entropy`] and
/// the streamed Mach-O path both use, so they can't disagree.
pub(crate) fn entropy_from_histogram(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let len = total as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// [`entropy_from_histogram`] plus the Miller-Madow bias correction
/// `(K - 1) / (2 N ln 2)` (K distinct values seen, N samples): plug-in
/// entropy reads low on small samples, so a short packed `__text` would
/// otherwise miss the packed tier.
pub(crate) fn miller_madow_entropy(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let distinct = counts.iter().filter(|&&c| c > 0).count() as f64;
    entropy_from_histogram(counts, total)
        + (distinct - 1.0) / (2.0 * total as f64 * std::f64::consts::LN_2)
}

#[cfg(test)]
mod tests;
