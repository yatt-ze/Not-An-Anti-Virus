//! `terminal-kill` (§5.2, #478): `killall Terminal` / `pkill Terminal`, which
//! stealers run to close the window they were launched from. Corroboration
//! only: Terminal-preferences scripts end the same way. Matched on the
//! `suspicious-strings` scan, so the file is read once.

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::text_scan::{can_stream, scan_hits};

const WEIGHT: i32 = 5;

/// Longest run of blanks (space/tab) allowed between tokens.
const MAX_BLANKS: usize = 16;
/// Option tokens (`-9`, `-KILL`) allowed before the process name.
const MAX_OPTIONS: usize = 2;
/// Longest option token after its dash.
const MAX_OPTION_LEN: usize = 8;

/// Longest match in bytes; it must fit in a stream window's overlap.
pub(super) const MAX_MATCH: usize =
    7 + MAX_BLANKS + MAX_OPTIONS * (1 + MAX_OPTION_LEN + MAX_BLANKS) + 1 + "Terminal".len() + 1;
const _: () = assert!(MAX_MATCH < crate::rules::helpers::text_scan::STREAM_OVERLAP);

/// Whether a `killall`/`pkill Terminal` has been seen.
#[derive(Clone, Default)]
pub(crate) struct KillHits {
    pub(super) found: bool,
}

/// Index after the run of one or more blanks at `i`; `None` for none or a
/// run over `MAX_BLANKS`.
fn blanks(b: &[u8], i: usize) -> Option<usize> {
    let n = b
        .get(i..)?
        .iter()
        .take(MAX_BLANKS + 1)
        .take_while(|&&c| c == b' ' || c == b'\t')
        .count();
    (1..=MAX_BLANKS).contains(&n).then_some(i + n)
}

/// `[options] ['"]Terminal` and its right boundary, in the text after the
/// command word. End of buffer is a boundary only when `end_ok`.
fn terminal_target(rest: &[u8], end_ok: bool) -> bool {
    let Some(mut i) = blanks(rest, 0) else {
        return false;
    };
    for _ in 0..MAX_OPTIONS {
        if rest.get(i) != Some(&b'-') {
            break;
        }
        let len = rest[i + 1..]
            .iter()
            .take(MAX_OPTION_LEN + 1)
            .take_while(|c| c.is_ascii_alphanumeric())
            .count();
        if !(1..=MAX_OPTION_LEN).contains(&len) {
            return false;
        }
        let Some(next) = blanks(rest, i + 1 + len) else {
            return false;
        };
        i = next;
    }
    if matches!(rest.get(i), Some(b'\'' | b'"')) {
        i += 1;
    }
    let Some(tail) = rest[i..].strip_prefix(b"Terminal") else {
        return false;
    };
    match tail.first() {
        None => end_ok,
        Some(&c) => !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')),
    }
}

/// Records whether the stream window `bytes` holds the command. Window
/// edges are not word boundaries: a match touching one is judged whole in
/// the neighbouring window, which shares more than `MAX_MATCH` bytes.
pub(crate) fn scan(bytes: &[u8], is_first: bool, is_last: bool, hits: &mut KillHits) {
    if hits.found {
        return;
    }
    let start = usize::from(!is_first);
    for i in start..bytes.len() {
        let word = match bytes[i] {
            b'k' => &b"killall"[..],
            b'p' => &b"pkill"[..],
            _ => continue,
        };
        let rest = &bytes[i..];
        let bounded = i == 0 || {
            let p = bytes[i - 1];
            !(p.is_ascii_alphanumeric() || p == b'_' || p == b'-')
        };
        if bounded && rest.starts_with(word) && terminal_target(&rest[word.len()..], is_last) {
            hits.found = true;
            return;
        }
    }
}

pub struct TerminalKillRule;

impl Rule for TerminalKillRule {
    fn id(&self) -> &'static str {
        "terminal-kill"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    /// Fires on `killall`/`pkill Terminal`. No Apple-signature exclusion: at
    /// weight 5 it cannot reach Notify alone. Skips SIP-protected files
    /// (§5.2, #482).
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let (hits, ok) = scan_hits(ctx).ok_or(RuleOutcome::NotApplicable)?;
        if !ok {
            ctx.mark_incomplete(self.id());
        }
        if !hits.kill.found {
            return if *ok {
                Ok(None)
            } else {
                Err(RuleOutcome::NotApplicable)
            };
        }
        if crate::rules::helpers::sip::sip_protected(ctx) {
            return Ok(None);
        }
        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight: WEIGHT,
            description: "closes Terminal (killall/pkill Terminal), which hides the window the \
                          file was run from"
                .to_string(),
            category: self.category(),
        }))
    }

    /// As `suspicious-strings`: the shared scan streams the whole file.
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        can_stream(ctx) && !ctx.marked_incomplete(self.id())
    }
}
