//! Which Mach-O file ranges `high-entropy-content` scores, and the payload
//! regions among them (§5.2, #67), planned once for the rule and the shared
//! stream.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use crate::engine::context::{ScanContext, MAX_STREAM_BYTES};
use crate::formats::macho;

/// Smallest file range a payload region may have, and so the window size
/// it is scored on (§5.2, #67).
pub(crate) const PAYLOAD_MIN_BYTES: u64 = 64 * 1024;

/// Most payload regions measured per file; the rest count as left out (§11.9).
pub(crate) const MAX_PAYLOAD_REGIONS: usize = 4096;

/// Weight of a payload region in a writable+executable segment, or in a
/// non-standard segment beside a much smaller `__text` (§5.2, #67).
pub(crate) const PAYLOAD_STRUCTURAL_WEIGHT: i32 = 15;

/// Weight of a payload region with only one of the three shape qualifiers:
/// corroboration-only (§5.2, #67).
pub(crate) const PAYLOAD_CORROBORATING_WEIGHT: i32 = 4;

/// A region is "small text" shaped when `__text` is under 1/N of its size.
pub(crate) const PAYLOAD_TEXT_RATIO: u64 = 4;

/// Non-executable segments with these names are never measured as payload;
/// an executable one is not exempt (§5.2, #67).
pub(crate) const PAYLOAD_EXCLUDED_SEGMENTS: &[&[u8]] =
    &[b"__PAGEZERO", b"__LINKEDIT", b"__DWARF", b"__LLVM"];

/// Segment names a toolchain emits; any other name is "non-standard".
pub(crate) const STANDARD_SEGMENTS: &[&[u8]] = &[
    b"__PAGEZERO",
    b"__TEXT",
    b"__DATA",
    b"__DATA_CONST",
    b"__DATA_DIRTY",
    b"__AUTH",
    b"__AUTH_CONST",
    b"__OBJC",
    b"__IMPORT",
    b"__LINKEDIT",
    b"__DWARF",
    b"__LLVM",
    b"__CTF",
    b"__RESTRICT",
];

/// A non-`__text` region measured for a packed payload (§5.2, #67).
#[derive(Clone, Debug)]
pub(crate) struct PayloadRegion {
    /// Absolute file range, unclipped; at least [`PAYLOAD_MIN_BYTES`].
    pub(crate) range: Range<u64>,
    /// The segment's `initprot` has both write and execute.
    pub(crate) writable_executable: bool,
    /// The segment name is not a standard one.
    pub(crate) non_standard: bool,
    /// `__text` is under 1/[`PAYLOAD_TEXT_RATIO`] of the region.
    pub(crate) small_text: bool,
    /// Escaped `__SEG` or `__SEG,__sect`, safe to embed in a description.
    pub(crate) label: String,
    /// Length of the image's clipped `__text` outside this region.
    pub(crate) text_len: u64,
}

impl PayloadRegion {
    /// Whether this region's qualifiers can reach
    /// [`PAYLOAD_STRUCTURAL_WEIGHT`].
    pub(crate) fn is_structural(&self) -> bool {
        self.writable_executable || (self.non_standard && self.small_text)
    }

    pub(crate) fn weight(&self) -> i32 {
        if self.is_structural() {
            PAYLOAD_STRUCTURAL_WEIGHT
        } else {
            PAYLOAD_CORROBORATING_WEIGHT
        }
    }

    pub(crate) fn describe(&self, window: f64) -> String {
        let len = self.range.end - self.range.start;
        let kib = PAYLOAD_MIN_BYTES / 1024;
        let measured = format!("window entropy: {window:.2} bits/byte over {kib} KiB");
        let label = &self.label;
        if self.writable_executable {
            format!("high-entropy payload in writable+executable segment {label} ({measured}; segment {len} bytes)")
        } else if self.non_standard {
            format!("high-entropy payload in non-standard segment {label} ({measured}; segment {len} bytes)")
        } else if let Some(ratio) = len.checked_div(self.text_len) {
            format!(
                "high-entropy section {label} {ratio}x the size of __text — consistent with an unpacking stub and payload ({measured}; section {len} bytes)"
            )
        } else {
            format!("high-entropy section {label} with no __text — consistent with an unpacking stub and payload ({measured}; section {len} bytes)")
        }
    }
}

/// Render a raw NUL-padded 16-byte name: stops at the first NUL, and
/// escapes anything but printable ASCII, percent-encoding the description
/// delimiters via [`crate::rules::helpers::shown::push_delimiter`] (names are attacker-controlled).
pub(crate) fn escaped_name(raw: &[u8; 16]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let mut out = String::new();
    for c in String::from_utf8_lossy(&raw[..end]).chars() {
        if crate::rules::helpers::shown::push_delimiter(&mut out, c) {
            continue;
        }
        if (c.is_ascii_graphic() || c == ' ') && c != '"' && c != '\\' {
            out.push(c);
        } else {
            out.extend(c.escape_default());
        }
    }
    out
}

/// The image's regions worth measuring for a packed payload: each of at
/// least [`PAYLOAD_MIN_BYTES`] with at least one shape qualifier — a
/// writable+executable segment, a non-standard segment name, or a `__text`
/// much smaller than the region (§5.2, #67).
pub(crate) fn payload_regions(ctx: &ScanContext, image: &macho::MachOImage) -> Vec<PayloadRegion> {
    // An object file is never loaded; its single unnamed rwx segment is normal.
    if image.filetype == macho::MH_OBJECT {
        return Vec::new();
    }
    // EOF-clipped, and per region minus its overlap with the region: a
    // declared-huge `__text` header must not hide a small stub.
    let text = image
        .text_range
        .clone()
        .map(|r| clip_to_file_len(ctx, r))
        .unwrap_or(0..0);
    let mut out = Vec::new();
    let mut push = |range: &Range<u64>,
                    writable_executable: bool,
                    non_standard: bool,
                    label: &dyn Fn() -> String| {
        let len = range.end - range.start;
        let overlap = text
            .end
            .min(range.end)
            .saturating_sub(text.start.max(range.start));
        let text_len = text.end - text.start - overlap;
        let small_text = text_len.saturating_mul(PAYLOAD_TEXT_RATIO) < len;
        if len >= PAYLOAD_MIN_BYTES && (writable_executable || non_standard || small_text) {
            out.push(PayloadRegion {
                range: range.clone(),
                writable_executable,
                non_standard,
                small_text,
                label: label(),
                text_len,
            });
        }
    };
    for seg in &image.segments {
        if seg.initprot & macho::VM_PROT_EXECUTE == 0
            && PAYLOAD_EXCLUDED_SEGMENTS.iter().any(|n| seg.is_named(n))
        {
            continue;
        }
        let seg_label = || escaped_name(&seg.name);
        let non_standard = !STANDARD_SEGMENTS.iter().any(|n| seg.is_named(n));
        let wx = seg.initprot & (macho::VM_PROT_WRITE | macho::VM_PROT_EXECUTE)
            == (macho::VM_PROT_WRITE | macho::VM_PROT_EXECUTE);
        if wx || non_standard {
            if let Some(range) = &seg.file_range {
                push(range, wx, non_standard, &seg_label);
            }
        } else if seg.sections.is_empty() {
            // A section-less segment that is itself the `__text` fallback.
            if let Some(range) = seg
                .file_range
                .as_ref()
                .filter(|r| image.text_range.as_ref() != Some(*r))
            {
                push(range, false, false, &seg_label);
            }
        } else {
            for sect in &seg.sections {
                let Some(range) = &sect.file_range else {
                    continue;
                };
                if image.text_range.as_ref() == Some(range) {
                    continue;
                }
                let label = || format!("{},{}", seg_label(), escaped_name(&sect.name));
                push(range, false, false, &label);
            }
        }
    }
    out
}

/// One range to score: a `__text` range (`None`) or a payload region.
pub(crate) type Candidate = (Option<PayloadRegion>, Range<u64>);

/// Decide which ranges get scored under one `MAX_STREAM_BYTES` budget for
/// the whole file (§5.2): every image's `__text`, then payload regions that
/// could reach [`PAYLOAD_STRUCTURAL_WEIGHT`], then the other payload
/// regions; each group resident-first and deduped by EOF-clipped absolute
/// range. A range that fits the remaining budget is included whole, else
/// only its resident part (inside `ctx`'s held content) if that fits, else
/// it is skipped. Returns the included candidates (with the clipped or
/// resident range) and whether every non-empty range was included whole.
/// More than [`MAX_PAYLOAD_REGIONS`] distinct payload regions leaves the
/// rest out (`false`). Shared by evaluate and `covers_truncation` so they
/// can't disagree.
pub(crate) fn budgeted_ranges(
    ctx: &ScanContext,
    images: &[macho::MachOImage],
) -> (Vec<Candidate>, bool) {
    let held = ctx.content.as_ref().map_or(0, |c| c.len() as u64);
    let mut seen = HashSet::new();
    let mut texts: Vec<Candidate> = Vec::new();
    // Payload regions deduped by clipped range, keeping the heaviest.
    let mut payloads: Vec<Candidate> = Vec::new();
    let mut payload_index: HashMap<(u64, u64), usize> = HashMap::new();
    let mut capped = false;
    for image in images {
        if let Some(range) = image.text_range.clone() {
            let range = clip_to_file_len(ctx, range);
            if !range.is_empty() && seen.insert((false, range.start, range.end)) {
                texts.push((None, range));
            }
        }
        for region in payload_regions(ctx, image) {
            let range = clip_to_file_len(ctx, region.range.clone());
            if range.is_empty() {
                continue;
            }
            match payload_index.get(&(range.start, range.end)) {
                Some(&i) => {
                    let existing = &mut payloads[i].0;
                    if existing
                        .as_ref()
                        .is_some_and(|e| region.weight() > e.weight())
                    {
                        *existing = Some(region);
                    }
                }
                None if payloads.len() >= MAX_PAYLOAD_REGIONS => capped = true,
                None => {
                    payload_index.insert((range.start, range.end), payloads.len());
                    payloads.push((Some(region), range));
                }
            }
        }
    }
    // Fully resident ranges first, so a decoy that spends the whole budget
    // on streamed bytes can't crowd them out.
    texts.sort_by_key(|(_, range)| range.end > held);
    payloads.sort_by_key(|(region, range)| {
        (
            !region.as_ref().is_some_and(PayloadRegion::is_structural),
            range.end > held,
        )
    });
    for (_, range) in &payloads {
        seen.insert((true, range.start, range.end));
    }
    let mut included = Vec::new();
    let mut total = 0u64;
    let mut all_scored = !capped;
    for (region, range) in texts.into_iter().chain(payloads) {
        let is_payload = region.is_some();
        let remaining = MAX_STREAM_BYTES - total;
        let mut chosen = range.clone();
        if chosen.end - chosen.start > remaining {
            all_scored = false;
            chosen = range.start.min(held)..range.end.min(held);
            if chosen.is_empty()
                || chosen.end - chosen.start > remaining
                || (chosen != range && !seen.insert((is_payload, chosen.start, chosen.end)))
            {
                continue;
            }
        }
        total += chosen.end - chosen.start;
        included.push((region, chosen));
    }
    (included, all_scored)
}

/// The ranges `evaluate` would score for a Mach-O, or `None` when it
/// wouldn't take the Mach-O path (empty/unread content, zip members, no
/// walkable image). Used by the shared stream (§11.12).
pub(crate) fn streamed_ranges(ctx: &ScanContext) -> Option<Vec<Range<u64>>> {
    if ctx.content.as_ref().is_none_or(Vec::is_empty)
        || crate::rules::helpers::zip_inspection::scored_through_members(ctx)
    {
        return None;
    }
    let images = &ctx.macho().images;
    if images.is_empty() {
        return None;
    }
    let (included, _) = budgeted_ranges(ctx, images);
    Some(included.into_iter().map(|(_, range)| range).collect())
}

/// Clip `range`'s end to `ctx`'s real length — tolerates a section size
/// claiming bytes past EOF. Never returns a range with `end < start`.
pub(crate) fn clip_to_file_len(ctx: &ScanContext, range: Range<u64>) -> Range<u64> {
    let file_len = ctx.file_len.unwrap_or(0);
    let end = range.end.min(file_len).max(range.start);
    range.start..end
}
