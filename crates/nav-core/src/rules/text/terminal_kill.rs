//! `terminal-kill` (§5.2, #478): `killall Terminal` / `pkill Terminal`, which
//! stealers run to close the window they were launched from. Corroboration
//! only: Terminal-preferences scripts end the same way. Matched on the
//! `suspicious-strings` scan, so the file is read once.

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::text_scan::{can_stream, scan_hits};

const WEIGHT: i32 = 5;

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
