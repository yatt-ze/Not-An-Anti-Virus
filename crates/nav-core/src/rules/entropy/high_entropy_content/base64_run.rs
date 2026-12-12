use super::{MIN_FREEFORM_LINE_LEN, MIN_WRAPPED_LINE_LEN};
use crate::formats::base64;

/// Find the next base64 candidate segment starting at `seg_start` within
/// `content[..run_end]`: its (exclusive) end, and where to resume scanning.
/// A segment is a single line under both [`MIN_WRAPPED_LINE_LEN`] and
/// [`MIN_FREEFORM_LINE_LEN`], or a maximal block of consecutive lines
/// matching one of those two width rules, optionally with one shorter
/// trailing line (§5.2).
pub(in crate::rules::entropy) fn next_base64_segment(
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
pub(super) fn next_base64_run(content: &[u8], from: usize) -> Option<(usize, usize, usize)> {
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
