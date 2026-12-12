//! `terminal-kill` (§5.2, #478): `killall Terminal` / `pkill Terminal`, which
//! stealers run to close the window they were launched from. Corroboration
//! only: Terminal-preferences scripts end the same way. Matched on the
//! `suspicious-strings` scan, so the file is read once.

use super::text_scan::{can_stream, scan_hits};
use super::{Rule, RuleOutcome};
use crate::context::ScanContext;
use crate::model::{MatchedSignal, SignalCategory};

const WEIGHT: i32 = 5;

/// Longest run of blanks (space/tab) allowed between tokens.
const MAX_BLANKS: usize = 16;
/// Option tokens (`-9`, `-KILL`) allowed before the process name.
const MAX_OPTIONS: usize = 2;
/// Longest option token after its dash.
const MAX_OPTION_LEN: usize = 8;

/// Longest match in bytes; it must fit in a stream window's overlap.
const MAX_MATCH: usize =
    7 + MAX_BLANKS + MAX_OPTIONS * (1 + MAX_OPTION_LEN + MAX_BLANKS) + 1 + "Terminal".len() + 1;
const _: () = assert!(MAX_MATCH < super::text_scan::STREAM_OVERLAP);

/// Whether a `killall`/`pkill Terminal` has been seen.
#[derive(Clone, Default)]
pub(super) struct KillHits {
    found: bool,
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
pub(super) fn scan(bytes: &[u8], is_first: bool, is_last: bool, hits: &mut KillHits) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(text: &str) -> bool {
        let ctx = ScanContext::from_embedded_bytes("x.sh", text.as_bytes().to_vec(), false);
        TerminalKillRule
            .evaluate(&ctx)
            .expect("applicable")
            .is_some()
    }

    /// Plain, optioned, quoted, absolute-path and AppleScript forms fire.
    #[test]
    fn forms_fire() {
        assert!(hit("killall Terminal"));
        assert!(hit("killall Terminal\n"));
        assert!(hit("pkill -9 Terminal"));
        assert!(hit("pkill -9  -KILL\tTerminal;"));
        assert!(hit("/usr/bin/killall 'Terminal'"));
        assert!(hit("do shell script \"killall Terminal\""));
        assert!(hit("x\0killall Terminal\0y"));
    }

    /// Longer names, other words and bare text do not fire.
    #[test]
    fn near_misses() {
        assert!(!hit("killall TerminalHelper"));
        assert!(!hit("killall Terminal.app"));
        assert!(!hit("killall Terminal_x"));
        assert!(!hit("mykillall Terminal"));
        assert!(!hit("my-pkill Terminal"));
        assert!(!hit("killall terminal"));
        assert!(!hit("killall Finder"));
        assert!(!hit("pkill -a -b -c Terminal"));
        assert!(!hit("pkill -123456789 Terminal"));
        assert!(!hit("killall    \n Terminal"));
        assert!(!hit("killallTerminal"));
        assert!(!hit("open -a Terminal"));
        assert!(!hit("Terminal"));
    }

    /// Scans `text` as two overlapping windows split at `cut`.
    fn split_hit(text: &[u8], cut: usize) -> bool {
        let mut hits = KillHits::default();
        scan(&text[..cut], true, false, &mut hits);
        scan(
            &text[cut.saturating_sub(MAX_MATCH)..],
            false,
            true,
            &mut hits,
        );
        hits.found
    }

    /// A match straddling a window edge is found; a near miss cut at the
    /// edge is not.
    #[test]
    fn across_windows() {
        let text = b"xx killall Terminal";
        for cut in 1..text.len() {
            assert!(split_hit(text, cut), "cut {cut}");
        }
        for text in [&b"xx killall TerminalHelper"[..], b"mykillall Terminal x"] {
            for cut in 1..text.len() {
                assert!(!split_hit(text, cut), "cut {cut}");
            }
        }
    }
}
