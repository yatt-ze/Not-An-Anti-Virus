//! High-entropy content detection — a weak generic signal on its own (§5.1).
//!
//! Structure-aware, not whole-file (§5.2):
//! - **Mach-O**: scores the `__TEXT` code section as a whole, and its 64 KiB
//!   windows for a packed region inside otherwise ordinary code (a window
//!   alone only reaches the elevated tier). Also scores 64 KiB windows of
//!   payload-shaped regions elsewhere in the image (see [`PayloadRegion`]).
//! - **script/text**: scores the whole content first (weight 15), then a
//!   base64-encoded payload's *decoded* bytes (weight 8, corroboration-only
//!   — see [`BASE64_PAYLOAD_WEIGHT`]). Base64 of plain text decodes to low
//!   entropy and is deliberately not this rule's signal (issue #35). In a
//!   well-formed, whole PNG the raw check skips compressed chunk payloads.
//! - **any other opaque binary**: not scored — expected to be high-entropy.

use std::ops::Range;

use crate::engine::context::ScanContext;
use crate::engine::source::ByteSource;
use crate::formats::base64;
use crate::formats::macho;
use crate::formats::png;
use crate::formats::textclass::{classify_text, TextClass, BINARY_MAGICS, MIN_SAMPLE_BYTES};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::entropy::{
    miller_madow_entropy, shannon_entropy, TextEntropy, WINDOW_BLOCK_BYTES,
};
use crate::rules::helpers::macho_ranges::{
    budgeted_ranges, payload_regions, PayloadRegion, PAYLOAD_CORROBORATING_WEIGHT,
};
use crate::rules::{Rule, RuleOutcome};

/// Entry gate (bits/byte, max 8.0) for the script/text and base64 paths and
/// for the elevated `__TEXT` tier; packed `__TEXT` needs
/// [`TEXT_PACKED_THRESHOLD`].
pub(super) const ENTROPY_THRESHOLD: f64 = 7.0;

/// `__TEXT` entropy at or above this is treated as packed/encrypted code
/// (full weight); see §5.2.
const TEXT_PACKED_THRESHOLD: f64 = 7.5;

/// Weight of a `__TEXT` section from [`ENTROPY_THRESHOLD`] up to
/// [`TEXT_PACKED_THRESHOLD`] (dense SIMD code, partial packing), or with a
/// window at or above it: corroboration-only (§5.2).
pub(super) const TEXT_ELEVATED_WEIGHT: i32 = 4;

/// Weight of a whole `__TEXT` section at or above [`TEXT_PACKED_THRESHOLD`].
pub(super) const TEXT_PACKED_WEIGHT: i32 = 15;

/// A payload region's window entropy needs at least this to fire.
const PAYLOAD_WINDOW_THRESHOLD: f64 = TEXT_PACKED_THRESHOLD;

/// A base64 run shorter than this (alphabet characters, `=` and line breaks
/// not counted) is too small to be a meaningful embedded payload rather than
/// an incidental alnum-only token.
pub(super) const MIN_BASE64_RUN: usize = 1024;

/// A decoded run shorter than this is too small to trust an entropy figure
/// from, mirroring [`MIN_SAMPLE_BYTES`]'s role for the whole-content case.
const MIN_DECODED_BYTES: usize = 768;

/// Consecutive lines sharing this width or more merge into one block if the
/// width is exact and uniform across all of them (e.g. `base64 -b 32`).
/// Below it, a shared width is more likely coincidental (e.g. a dictionary's
/// short one-word-per-line entries).
const MIN_WRAPPED_LINE_LEN: usize = 16;

/// Consecutive lines merge into one block if every one of them is at least
/// this wide, even at uneven widths (e.g. wrapping that varies by a column
/// or two) — real wrapping uses 64 or 76-column lines; a wordlist's entries
/// don't reliably reach this width at all, uniform or not.
const MIN_FREEFORM_LINE_LEN: usize = 48;

/// Corroboration-only (§5.1): a script embedding a compressed/encoded
/// payload as base64 is common in benign software (installers, bundlers),
/// so this alone must not reach Notify — it needs a second signal. Lower
/// than [`EMBEDDED_BLOB_WEIGHT`] and [`TEXT_PACKED_WEIGHT`], which are narrow
/// enough (raw binary in a script, packed Mach-O code) to carry more alone.
pub(super) const BASE64_PAYLOAD_WEIGHT: i32 = 8;

/// Whole-content entropy in a fallback-classified file whose prefix shows
/// binary-container evidence (§5.2). Corroboration-only: media and PDFs
/// look like this, and a spoofed header must only lower a dropper's score.
pub(super) const CONTAINER_BLOB_WEIGHT: i32 = 5;

/// Weight of a raw high-entropy blob in a script/text file (§5.1).
pub(super) const EMBEDDED_BLOB_WEIGHT: i32 = 15;

pub struct HighEntropyRule;

impl Rule for HighEntropyRule {
    fn id(&self) -> &'static str {
        "high-entropy-content"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        self.evaluate_with(ctx, || {
            crate::rules::helpers::apple_anchor::verifies_apple_anchor(ctx, self.id())
        })
    }

    /// Covered when every slice's `__TEXT` and payload regions were scored:
    /// no slice was skipped or has an incomplete segment list walking the
    /// Mach-O itself, no slice's declared range needs bytes past
    /// a non-authoritative capture (§10/§11.8), the combined EOF-clipped
    /// ranges fit `MAX_STREAM_BYTES` with none left out by that cap, ranged
    /// reads actually work here when streaming was needed (§5.2, #45), and
    /// no slice's stream failed partway; a script/text file whose content is
    /// itself unread stays uncovered.
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        let scan = ctx.macho();
        if !scan.images.is_empty() {
            if ctx.marked_incomplete(self.id())
                || scan.skipped_slices > 0
                || scan.images.iter().any(|image| !image.segments_complete)
            {
                return false;
            }
            if declares_range_past_a_non_authoritative_capture(ctx, &scan.images) {
                return false;
            }
            let (included, all_scored) = budgeted_ranges(ctx, &scan.images);
            if !all_scored {
                return false;
            }
            let total: u64 = included
                .iter()
                .map(|(_, range)| range.end - range.start)
                .sum();
            return total == 0 || ctx.supports_ranged_reads();
        }
        if scan.is_macho {
            return false;
        }
        ctx.content
            .as_ref()
            .is_some_and(|content| classify_text(content, &ctx.path) == TextClass::NotText)
    }
}

/// True if any image's declared, *unclipped* `__text` or payload-region
/// range reaches past `ctx.file_len` on a source whose length isn't
/// authoritative (a truncated embedded/container capture, §10/§11.8): real
/// bytes past what this capture holds could still hold it, so
/// `clip_to_file_len` shrinking or emptying the range must not be read as
/// "nothing to score."
fn declares_range_past_a_non_authoritative_capture(
    ctx: &ScanContext,
    images: &[macho::MachOImage],
) -> bool {
    if ctx.source_len_is_authoritative() {
        return false;
    }
    let file_len = ctx.file_len.unwrap_or(0);
    images.iter().any(|image| {
        image.text_range.as_ref().is_some_and(|r| r.end > file_len)
            || payload_regions(ctx, image)
                .iter()
                .any(|r| r.range.end > file_len)
    })
}

impl HighEntropyRule {
    /// `evaluate` with the Apple-anchor check injected; `anchored` runs at
    /// most once, and only when it could change the result (see
    /// [`Self::eval_macho_images_with`]). A Mach-O with no walkable slice is
    /// `NotApplicable`; skipped slices go to `eval_macho_images_with` as
    /// `all_walked = false`.
    pub(super) fn evaluate_with(
        &self,
        ctx: &ScanContext,
        anchored: impl FnOnce() -> bool,
    ) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let content = ctx.content.as_ref().ok_or(RuleOutcome::NotApplicable)?;
        if content.is_empty() || crate::rules::helpers::zip_inspection::scored_through_members(ctx)
        {
            return Ok(None);
        }

        let scan = ctx.macho();
        if !scan.images.is_empty() {
            let all_walked = scan.skipped_slices == 0;
            return self.eval_macho_images_with(ctx, content, &scan.images, all_walked, anchored);
        }
        if scan.is_macho {
            // Mach-O, but no slice could be walked: nothing was scored.
            return Err(RuleOutcome::NotApplicable);
        }

        if let TextClass::Text { container_evidence } = classify_text(content, &ctx.path) {
            let png_rest = container_evidence
                .then(|| outside_png_payloads(ctx, content))
                .flatten();
            let raw = png_rest.as_deref().unwrap_or(content);
            return Ok(self.eval_embedded_payload(content, raw, container_evidence));
        }

        // Opaque non-Mach-O binary: high entropy is expected, so no suspicion.
        Ok(None)
    }

    /// Score every image's `__TEXT` code and payload regions (a fat binary
    /// can hide a packed slice behind a clean one, §5.2) and report the
    /// single strongest — highest weight, then highest entropy. Returns
    /// `NotApplicable` when a range was left unscored (budget), scored
    /// prefix-only (failed stream), an image's segment list is incomplete or
    /// `all_walked` is false (a declared slice wasn't walked), and there is
    /// no weight-15 match (§10/§11.8).
    #[cfg(test)]
    pub(super) fn eval_macho_images(
        &self,
        ctx: &ScanContext,
        content: &[u8],
        images: &[macho::MachOImage],
    ) -> Result<Option<MatchedSignal>, RuleOutcome> {
        self.eval_macho_images_with(ctx, content, images, true, || false)
    }

    /// [`Self::eval_macho_images`] with the Apple-anchor check injected. A
    /// payload region that reaches weight 15 only by non-standard name plus
    /// small `__text` (not writable+executable) is demoted to corroboration
    /// when the file verifies to an Apple anchor (§5.2). `anchored` runs at
    /// most once, and only if the best match is such a region.
    fn eval_macho_images_with(
        &self,
        ctx: &ScanContext,
        content: &[u8],
        images: &[macho::MachOImage],
        all_walked: bool,
        anchored: impl FnOnce() -> bool,
    ) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let (included, all_scored) = budgeted_ranges(ctx, images);
        let mut whole =
            all_walked && all_scored && images.iter().all(|image| image.segments_complete);
        // (entropy, signal, reaches 15 only via name + small text)
        let mut scored_all: Vec<(f64, MatchedSignal, bool)> = Vec::new();
        for (region, range) in included {
            let (scored, complete) = self.eval_macho_range(ctx, content, range, region.as_ref());
            whole &= complete;
            if let Some((entropy, signal)) = scored {
                let name_and_text_only = region
                    .as_ref()
                    .is_some_and(|r| r.is_structural() && !r.writable_executable);
                scored_all.push((entropy, signal, name_and_text_only));
            }
        }
        let pick = |all: &[(f64, MatchedSignal, bool)]| {
            all.iter()
                .enumerate()
                .fold(None::<usize>, |best, (i, (e, s, _))| match best {
                    Some(b) if (all[b].1.weight, all[b].0) >= (s.weight, *e) => Some(b),
                    _ => Some(i),
                })
        };
        let mut best = pick(&scored_all);
        if best.is_some_and(|b| scored_all[b].2) && anchored() {
            for (_, signal, name_and_text_only) in &mut scored_all {
                if *name_and_text_only {
                    signal.weight = PAYLOAD_CORROBORATING_WEIGHT;
                    signal
                        .description
                        .push_str("; signature verifies to an Apple anchor, so corroboration-only");
                }
            }
            best = pick(&scored_all);
        }
        let best = best.map(|b| scored_all.swap_remove(b).1);
        match best {
            None if !whole => Err(RuleOutcome::NotApplicable),
            // A lesser match is corroboration-only, and an unscored or
            // prefix-only range could still hold packed code (§10/§11.8).
            Some(signal) if !whole && signal.weight < TEXT_PACKED_WEIGHT => {
                Err(RuleOutcome::NotApplicable)
            }
            best => Ok(best),
        }
    }

    /// Score one range from [`budgeted_ranges`] (EOF-clipped, at most
    /// `MAX_STREAM_BYTES`) as `__text` (`region` `None`) or as that payload
    /// region: read from `content` when resident, else streamed; if the
    /// stream fails, only the part inside `content` is scored and the
    /// failure is recorded. Returns the signal with its entropy (whole-section,
    /// or the window's for the windowed tiers) for comparing slices, and
    /// whether the whole range was scored (`false` after a failed stream).
    fn eval_macho_range(
        &self,
        ctx: &ScanContext,
        content: &[u8],
        range: Range<u64>,
        region: Option<&PayloadRegion>,
    ) -> (Option<(f64, MatchedSignal)>, bool) {
        // Whole range already resident in `content`: score it directly on
        // the slice, no streaming/windowing needed (§5.2).
        if range.end <= content.len() as u64 {
            return (self.macho_signal_from_content(content, range, region), true);
        }

        if let Some(acc) = crate::rules::helpers::stream::shared_stream(ctx)
            .and_then(|shared| shared.entropy(&range))
        {
            return (self.macho_signal(acc, region), true);
        }

        let mut acc = TextEntropy::new();
        let delivered = ctx.for_each_window(range.clone(), 0, |window, _is_last| {
            acc.feed(window);
        });
        if delivered {
            return (self.macho_signal(acc, region), true);
        }
        // The stream failed (or ranged reads are unavailable) — fall back to
        // what the captured prefix can still show rather than discarding a
        // score it would have found there (§10/§11.8).
        ctx.mark_incomplete(self.id());

        (
            self.macho_signal_from_content(content, range, region),
            false,
        )
    }

    /// Score the part of `range` that lies inside `content`, clamped — used
    /// both when the whole range is already held and as the fallback after a
    /// failed stream.
    pub(super) fn macho_signal_from_content(
        &self,
        content: &[u8],
        range: Range<u64>,
        region: Option<&PayloadRegion>,
    ) -> Option<(f64, MatchedSignal)> {
        let start = usize::try_from(range.start)
            .ok()
            .map(|s| s.min(content.len()));
        let end = usize::try_from(range.end)
            .ok()
            .map(|e| e.min(content.len()));
        let text = start.zip(end).and_then(|(s, e)| content.get(s..e))?;
        let mut acc = TextEntropy::new();
        acc.feed(text);
        self.macho_signal(acc, region)
    }

    /// Build the tiered `__TEXT` signal and the entropy it was decided on
    /// from a fully fed accumulator. Needs [`MIN_SAMPLE_BYTES`]; tiers use
    /// bias-corrected entropy (§5.2): whole section at or above
    /// [`TEXT_PACKED_THRESHOLD`] is packed, at or above [`ENTROPY_THRESHOLD`]
    /// is elevated, else a window at or above the packed threshold is
    /// elevated. A payload `region` instead fires on its best window alone
    /// ([`PAYLOAD_WINDOW_THRESHOLD`]), at the region's weight. Shared by the
    /// streamed and resident paths.
    fn macho_signal(
        &self,
        acc: TextEntropy,
        region: Option<&PayloadRegion>,
    ) -> Option<(f64, MatchedSignal)> {
        let (counts, len, max_window) = acc.finish();
        if let Some(region) = region {
            let window = max_window.filter(|&w| w >= PAYLOAD_WINDOW_THRESHOLD)?;
            return Some((
                window,
                MatchedSignal {
                    id: self.id().to_string(),
                    weight: region.weight(),
                    description: region.describe(window),
                    category: self.category(),
                },
            ));
        }
        if len < MIN_SAMPLE_BYTES as u64 {
            return None;
        }
        let entropy = miller_madow_entropy(&counts, len);
        let (weight, shown, description) = if entropy >= TEXT_PACKED_THRESHOLD {
            (
                TEXT_PACKED_WEIGHT,
                entropy,
                format!(
                    "high-entropy __TEXT section — consistent with packed/obfuscated code (entropy: {entropy:.2} bits/byte, bias-corrected, over {len} bytes)"
                ),
            )
        } else if entropy >= ENTROPY_THRESHOLD {
            (
                TEXT_ELEVATED_WEIGHT,
                entropy,
                format!(
                    "elevated __TEXT entropy — dense/SIMD code or partial packing (entropy: {entropy:.2} bits/byte, bias-corrected, over {len} bytes)"
                ),
            )
        } else {
            let window = max_window.filter(|&w| w >= TEXT_PACKED_THRESHOLD)?;
            (
                TEXT_ELEVATED_WEIGHT,
                window,
                format!(
                    "high-entropy region inside __TEXT section — packed payload or embedded data (window entropy: {window:.2} bits/byte over {} KiB; section {entropy:.2} over {len} bytes)",
                    2 * WINDOW_BLOCK_BYTES / 1024
                ),
            )
        };
        Some((
            shown,
            MatchedSignal {
                id: self.id().to_string(),
                weight,
                description,
                category: self.category(),
            },
        ))
    }

    /// Score a script/text file for an embedded high-entropy payload: first
    /// `raw` (raw binary spliced in; the whole content, or a PNG's bytes
    /// outside its compressed chunks), then a qualifying base64-encoded
    /// run's *decoded* bytes anywhere in `content` (module docs above).
    /// Neither path fires on base64 of ordinary text — decoding that yields
    /// low entropy, which is the point.
    fn eval_embedded_payload(
        &self,
        content: &[u8],
        raw: &[u8],
        container_evidence: bool,
    ) -> Option<MatchedSignal> {
        if raw.len() >= MIN_SAMPLE_BYTES {
            let entropy = shannon_entropy(raw);
            if entropy >= ENTROPY_THRESHOLD {
                let (weight, what) = if container_evidence {
                    (
                        CONTAINER_BLOB_WEIGHT,
                        "high-entropy data in a text-headed binary container",
                    )
                } else {
                    (
                        EMBEDDED_BLOB_WEIGHT,
                        "binary data embedded in a script/text file",
                    )
                };
                return Some(MatchedSignal {
                    id: self.id().to_string(),
                    weight,
                    description: format!(
                        "{what} (entropy: {:.1} bits/byte over {} bytes)",
                        entropy,
                        raw.len()
                    ),
                    category: self.category(),
                });
            }
        }
        self.eval_base64_payload(content)
    }

    /// Scan for a base64-encoded high-entropy payload: find maximal runs,
    /// split each into candidate blocks/lines, skip a run confirmed as an
    /// ordinary carrier, and score the first remaining candidate whose
    /// entropy clears the threshold. Every candidate is examined — no work
    /// cap (§5.2).
    fn eval_base64_payload(&self, content: &[u8]) -> Option<MatchedSignal> {
        let mut pos = 0;
        while let Some((run_start, run_end, resume)) = next_base64_run(content, pos) {
            let mut carrier_confirmed = None;
            let mut seg_start = run_start;
            while seg_start < run_end {
                let (seg_end, next_start) = next_base64_segment(content, seg_start, run_end);
                if let Some(signal) = self.try_base64_candidate(
                    content,
                    seg_start,
                    seg_end,
                    run_start,
                    &mut carrier_confirmed,
                ) {
                    return Some(signal);
                }
                seg_start = next_start;
            }
            pos = resume;
        }
        None
    }

    /// Evaluate one candidate byte range as a possible base64 payload.
    /// `carrier_confirmed` is settled by the first candidate long enough to
    /// decode meaningfully — the only point [`Carrier::detect`] runs, on the
    /// text before `run_start` — then applied to the rest of the run (§5.2).
    fn try_base64_candidate(
        &self,
        content: &[u8],
        start: usize,
        end: usize,
        run_start: usize,
        carrier_confirmed: &mut Option<bool>,
    ) -> Option<MatchedSignal> {
        let run = &content[start..end];
        let (decoded, alphabet_len) =
            base64::decode_bounded(run, run.len(), base64::OnInvalid::Stop);
        if alphabet_len < MIN_BASE64_RUN {
            return None;
        }

        let confirmed = *carrier_confirmed.get_or_insert_with(|| {
            let carrier = Carrier::detect(content, run_start);
            !matches!(carrier, Carrier::None)
                && carrier.matches(&decoded[..decoded.len().min(CARRIER_MAGIC_PREFIX_BYTES)])
        });
        if confirmed {
            return None;
        }
        if decoded.len() < MIN_DECODED_BYTES {
            return None;
        }
        let entropy = shannon_entropy(&decoded);
        if entropy < ENTROPY_THRESHOLD {
            return None;
        }
        Some(MatchedSignal {
            id: self.id().to_string(),
            weight: BASE64_PAYLOAD_WEIGHT,
            description: format!(
                "base64-encoded high-entropy payload in a script/text file \
                 (entropy: {:.1} bits/byte over {} decoded bytes) — \
                 possible packed/encrypted stage",
                entropy,
                decoded.len()
            ),
            category: self.category(),
        })
    }
}

/// Find the next base64 candidate segment starting at `seg_start` within
/// `content[..run_end]`: its (exclusive) end, and where to resume scanning.
/// A segment is a single line under both [`MIN_WRAPPED_LINE_LEN`] and
/// [`MIN_FREEFORM_LINE_LEN`], or a maximal block of consecutive lines
/// matching one of those two width rules, optionally with one shorter
/// trailing line (§5.2).
pub(super) fn next_base64_segment(
    content: &[u8],
    seg_start: usize,
    run_end: usize,
) -> (usize, usize) {
    let (first_end, first_next) = next_base64_line(content, seg_start, run_end);
    let first_width = first_end - seg_start;
    let mut uniform_ok = first_width >= MIN_WRAPPED_LINE_LEN;
    let mut freeform_ok = first_width >= MIN_FREEFORM_LINE_LEN;
    if !uniform_ok && !freeform_ok {
        return (first_end, first_next);
    }

    let mut block_end = first_end;
    let mut next = first_next;
    let mut last_width = first_width;
    while next < run_end {
        let (line_end, line_next) = next_base64_line(content, next, run_end);
        let width = line_end - next;
        let still_uniform = uniform_ok && width == first_width;
        let still_freeform = freeform_ok && width >= MIN_FREEFORM_LINE_LEN;
        if !still_uniform && !still_freeform {
            break;
        }
        uniform_ok = still_uniform;
        freeform_ok = still_freeform;
        block_end = line_end;
        next = line_next;
        last_width = width;
    }
    // One optional shorter (or equal) trailing line: the wrap remainder.
    if next < run_end {
        let (line_end, line_next) = next_base64_line(content, next, run_end);
        if line_end - next <= last_width {
            block_end = line_end;
            next = line_next;
        }
    }
    (block_end, next)
}

/// The next line starting at `start` within `content[..run_end]`: its end,
/// with a trailing `\r` (CRLF wrapping) excluded so line width is measured
/// consistently, and where scanning resumes — past the `\n`, or at `run_end`
/// if the line ran to the end of the run with no terminator.
fn next_base64_line(content: &[u8], start: usize, run_end: usize) -> (usize, usize) {
    let mut raw_end = start;
    while raw_end < run_end && content[raw_end] != b'\n' {
        raw_end += 1;
    }
    let next = if raw_end < run_end {
        raw_end + 1
    } else {
        raw_end
    };
    let end = if raw_end > start && content[raw_end - 1] == b'\r' {
        raw_end - 1
    } else {
        raw_end
    };
    (end, next)
}

/// Whether `b` can appear inside a base64 run: alphabet, padding, or a line
/// break (line-wrapped base64 is common and carries no information).
fn is_base64_run_byte(b: u8) -> bool {
    base64::char_value(b).is_some() || b == b'=' || b == b'\r' || b == b'\n'
}

/// Whether `b` continues a run's payload — alphabet or a line break, but not
/// `=`: padding only belongs to a run when it's genuinely trailing (see
/// [`next_base64_run`]).
fn is_base64_payload_byte(b: u8) -> bool {
    base64::char_value(b).is_some() || b == b'\r' || b == b'\n'
}

/// Find the next maximal base64 run at or after `from`: alphabet/line-break
/// bytes, plus a trailing `=` padding block — but only when that padding
/// isn't itself followed by more alphabet bytes (§5.2: an unquoted `P=<b64>`
/// assignment must not fuse the `=` into the payload as false padding).
/// Returns `(run_start, run_end, resume_from)`.
fn next_base64_run(content: &[u8], from: usize) -> Option<(usize, usize, usize)> {
    let len = content.len();
    let mut i = from;
    while i < len && !is_base64_run_byte(content[i]) {
        i += 1;
    }
    if i >= len {
        return None;
    }
    let run_start = i;
    loop {
        while i < len && is_base64_payload_byte(content[i]) {
            i += 1;
        }
        if i < len && content[i] == b'=' {
            let eq_start = i;
            while i < len && content[i] == b'=' {
                i += 1;
            }
            let mut lookahead = i;
            while lookahead < len && (content[lookahead] == b'\r' || content[lookahead] == b'\n') {
                lookahead += 1;
            }
            if lookahead < len && base64::char_value(content[lookahead]).is_some() {
                // Padding followed by more payload: not trailing padding —
                // exclude it, and let the next run start fresh right after it.
                return Some((run_start, eq_start, i));
            }
            // Genuine trailing padding: keep it in the run and keep looking
            // for more payload bytes (there normally are none).
            continue;
        }
        return Some((run_start, i, i));
    }
}

/// How many preceding lines [`find_pem_carrier`] will look back through
/// (header lines and a blank separator) to find a `-----BEGIN ` line.
const PEM_LOOKBACK_LINES: usize = 8;

/// Longest line [`find_pem_carrier`] will consider: PEM armor and header
/// lines are short, so a longer one is neither.
pub(super) const MAX_PEM_LINE_BYTES: usize = 1024;

/// Bytes to search backward from a `;base64,` suffix for a `data:` prefix —
/// mime types are short, so this is generous.
const MAX_MIME_LOOKBACK: usize = 64;

/// What a base64 run is claimed to carry, read once from the text before it:
/// `;base64,` (a data URI) or a nearby `-----BEGIN ` line (PEM armor). Only
/// a claim confirmed by the candidate's *decoded* bytes ([`Carrier::matches`])
/// is actually skipped (§5.2) — a spoofed prefix matches nothing.
enum Carrier {
    None,
    /// The mime type's expected magic bytes, or `None` for an unrecognized
    /// mime (never matches — scored normally).
    DataUri(Option<&'static [u8]>),
    Pem(PemArmor),
}

/// A `-----BEGIN `-armored carrier's shape, as read from its label and
/// header lines.
struct PemArmor {
    /// The label contains `PGP` — an OpenPGP packet, not DER.
    is_pgp: bool,
    /// A `Proc-Type: 4,ENCRYPTED` header — a legacy OpenSSL encrypted key.
    /// Its body is ciphertext with no magic to check.
    is_legacy_encrypted: bool,
}

impl Carrier {
    fn detect(content: &[u8], run_start: usize) -> Carrier {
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
    fn matches(&self, decoded: &[u8]) -> bool {
        match self {
            Carrier::None => false,
            Carrier::DataUri(magic) => magic.is_some_and(|m| decoded.starts_with(m)),
            Carrier::Pem(pem) => pem.matches(decoded),
        }
    }
}

/// Bytes of decoded prefix needed to check any carrier's magic (the longest
/// is 4 bytes) — enough regardless of which candidate settles the check.
const CARRIER_MAGIC_PREFIX_BYTES: usize = 8;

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
/// `None` for one this rule doesn't recognize.
fn data_uri_magic(mime: &[u8]) -> Option<&'static [u8]> {
    BINARY_MAGICS
        .iter()
        .find(|(mimes, _)| mimes.contains(&mime))
        .map(|&(_, magic)| magic)
}

/// `content`'s bytes outside a well-formed PNG's compressed-by-design
/// payloads (§5.2). `None` if `content` is not a well-formed PNG or holds
/// only part of the file.
fn outside_png_payloads(ctx: &ScanContext, content: &[u8]) -> Option<Vec<u8>> {
    if ctx.truncated {
        return None;
    }
    let mut rest = Vec::new();
    let mut at = 0;
    for range in png::compressed_ranges(content)? {
        rest.extend_from_slice(content.get(at..range.start)?);
        at = range.end;
    }
    rest.extend_from_slice(content.get(at..)?);
    Some(rest)
}
