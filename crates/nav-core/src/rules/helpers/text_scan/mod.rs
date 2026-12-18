//! The shared single-pass text scan (§5.2): one read of each file feeds
//! `suspicious-strings`, `credential-phish`, `credential-stores`,
//! `quarantine-strip` and `terminal-kill`.

use std::path::Path;
use std::sync::atomic::Ordering;

use crate::engine::context::{ScanContext, MAX_STREAM_BYTES};
use crate::rules::helpers::zip_inspection::MemberRules;
use suspicious_strings::{
    find_needles, scan_cut_lines, scan_patterns, CONTEXT_LOOKBACK, MARKERS, MAX_MARKER_LEN,
    PATTERNS, PATTERN_SPAN,
};

pub(crate) mod credential_phish;
pub(crate) mod quarantine_strip_exec;
pub(crate) mod suspicious_strings;
mod terminal_kill;

/// Streaming overlap: any marker or pattern lands whole, with its left
/// context, in some window.
pub(crate) const STREAM_OVERLAP: usize = if MAX_MARKER_LEN > PATTERN_SPAN + CONTEXT_LOOKBACK {
    MAX_MARKER_LEN
} else {
    PATTERN_SPAN + CONTEXT_LOOKBACK
};

/// Extensions of documentation files, whose commands nothing runs (§5.2, #325).
const DOC_EXTENSIONS: &[&str] = &["md", "markdown", "rst"];

/// Which markers and patterns have matched so far.
#[derive(Clone)]
pub(crate) struct Hits {
    pub(crate) markers: Vec<bool>,
    pub(crate) patterns: [bool; PATTERNS.len()],
    /// Patterns matched on a shell comment line.
    pub(crate) comment_patterns: [bool; PATTERNS.len()],
    /// Whether the line the next window starts in is a comment.
    pub(crate) comment_carry: bool,
    pub(crate) phish: credential_phish::PhishHits,
    pub(crate) strip: quarantine_strip_exec::StripHits,
    pub(crate) kill: terminal_kill::KillHits,
}

impl Hits {
    /// Fresh hits for scanning `ctx`.
    pub(crate) fn for_ctx(ctx: &ScanContext) -> Self {
        Hits {
            strip: quarantine_strip_exec::StripHits::for_ctx(ctx),
            ..Self::new()
        }
    }

    /// Ungated hits (the strip scan always runs); production code uses
    /// [`Self::for_ctx`].
    pub(crate) fn new() -> Self {
        Hits {
            markers: vec![false; MARKERS.len()],
            patterns: [false; PATTERNS.len()],
            comment_patterns: [false; PATTERNS.len()],
            comment_carry: false,
            phish: Default::default(),
            strip: Default::default(),
            kill: Default::default(),
        }
    }
}

/// Scans one window for `MARKERS` and the intent patterns, setting `hits`.
/// `is_first`/`is_last` are forwarded to [`scan_patterns`]; `is_last` also
/// to [`find_needles`].
pub(crate) fn scan_window(bytes: &[u8], is_first: bool, is_last: bool, hits: &mut Hits) {
    find_needles(bytes, is_last, hits);
    scan_patterns(bytes, is_first, is_last, hits);
    credential_phish::scan(bytes, &mut hits.phish);
    quarantine_strip_exec::scan(bytes, is_first, is_last, &mut hits.strip);
    terminal_kill::scan(bytes, is_first, is_last, &mut hits.kill);
}

/// Whether `ctx` reads as documentation: a Markdown or reStructuredText
/// extension, no shebang, and no parsed Mach-O. Unavailable content is not
/// documentation.
pub(crate) fn is_documentation(ctx: &ScanContext) -> bool {
    has_doc_extension(&ctx.path)
        && ctx
            .content
            .as_deref()
            .is_some_and(|c| !c.starts_with(b"#!"))
        && ctx.macho().images.is_empty()
}

pub(crate) fn has_doc_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| DOC_EXTENSIONS.iter().any(|d| d.eq_ignore_ascii_case(e)))
}

/// The memoized scan of `ctx` for markers, patterns and credential-phish
/// needles, with whether all of the file was covered; `None` when the content
/// or length is unavailable. Shared by `suspicious-strings` and
/// `credential-phish` so the file is read once. A zip scored through its
/// members is scanned with their data masked (§6.2); `rules` score those
/// members if this call reads the zip.
pub(crate) fn scan_hits(ctx: &ScanContext, rules: MemberRules) -> Option<&(Hits, bool)> {
    ctx.strings_cache
        .get_or_init(|| run_scan(ctx, rules))
        .as_ref()
}

fn run_scan(ctx: &ScanContext, rules: MemberRules) -> Option<(Hits, bool)> {
    let mut hits = Hits::for_ctx(ctx);
    if streams_truncated(ctx) {
        let file_len = ctx.file_len?;
        let ok = match crate::rules::helpers::stream::shared_stream(ctx) {
            Some(shared) => {
                let (shared_hits, ok) = shared.strings();
                hits = shared_hits;
                ok
            }
            None => {
                let mut first = true;
                ctx.for_each_window(0..file_len, STREAM_OVERLAP, |window, is_last| {
                    scan_window(window, first, is_last, &mut hits);
                    first = false;
                })
            }
        };
        Some((hits, ok))
    } else {
        let masked = crate::rules::helpers::zip_inspection::masked_content(ctx, rules);
        let content = masked.as_deref().or(ctx.content.as_deref())?;
        // `ctx.truncated` means `content` stops short of the real end of
        // input — a bounded marker ending exactly at that cut is
        // inconclusive, not a real end-of-input match (§10/§11.8).
        scan_window(content, true, !ctx.truncated, &mut hits);
        let mut covered = true;
        if let Some(nested) = &ctx.nested_zip {
            let (raw, spans) = (&nested.unmasked.bytes, &nested.unmasked.data_spans);
            let mut budget = nested.cut_budget.load(Ordering::Relaxed);
            covered = scan_cut_lines(raw, spans, &mut budget, &mut hits);
            nested.cut_budget.store(budget, Ordering::Relaxed);
        } else if let (Some(raw), Some(read)) = (
            &ctx.content,
            crate::rules::helpers::zip_inspection::inspection(ctx, rules),
        ) {
            let mut budget = CUT_LINE_BUDGET;
            covered =
                masked.is_none() || scan_cut_lines(raw, &read.data_spans, &mut budget, &mut hits);
        }
        Some((hits, covered))
    }
}

/// Most bytes [`scan_cut_lines`] scans for a zip, about 4,000 full-width
/// edges; its nested zips share a second one (#492).
pub(crate) const CUT_LINE_BUDGET: usize = 64 << 20;

/// Whether `evaluate` can stream `ctx` past the prefix at all: ranged reads
/// are actually possible, and the file is within the streaming cap.
/// Separate from `covers_truncation`, which also requires that a stream
/// actually attempted didn't fail.
pub(crate) fn can_stream(ctx: &ScanContext) -> bool {
    ctx.supports_ranged_reads() && ctx.file_len.is_some_and(|len| len <= MAX_STREAM_BYTES)
}

/// Whether `evaluate` streams the whole file: it is truncated and
/// streamable. A truncated capture is never read as a zip (`zip_inspection`'s
/// `inspect` returns `None` for one), so it is never scored through members.
pub(crate) fn streams_truncated(ctx: &ScanContext) -> bool {
    ctx.truncated && can_stream(ctx)
}

#[cfg(test)]
mod tests;
