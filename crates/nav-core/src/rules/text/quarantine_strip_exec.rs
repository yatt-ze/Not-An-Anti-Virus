//! `quarantine-strip-exec` (§5.2, #461): one script downloads a file into a
//! temp dir, strips its quarantine, makes it executable and runs it. Matched
//! on the `suspicious-strings` scan, so the file is read once; script text
//! only, never a binary's scattered strings.

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::shown::shown_text;
use crate::rules::helpers::text_scan::quarantine_strip_exec::{is_script_text, RunArgs};
use crate::rules::helpers::text_scan::{can_stream, is_documentation, scan_hits};

/// Weight for a temp-dir target run with no arguments (Notify alone).
const WEIGHT_NO_ARGS: i32 = 15;
/// Weight for a temp-dir target run with arguments.
const WEIGHT_ARGS: i32 = 10;

pub struct QuarantineStripRule;

impl Rule for QuarantineStripRule {
    fn id(&self) -> &'static str {
        "quarantine-strip-exec"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    /// Fires when one script downloads a file into a temp dir, strips its
    /// quarantine, makes it executable and runs that path: 15 with no
    /// arguments, 10 with. Nothing outside a temp dir, nor in a binary or
    /// documentation. Skips SIP-protected files (§5.2, #482).
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let (hits, ok) = scan_hits(ctx).ok_or(RuleOutcome::NotApplicable)?;
        if !ok {
            ctx.mark_incomplete(self.id());
        }
        let hits = &hits.strip;
        let script = !is_documentation(ctx) && is_script_text(ctx);
        // A dropped step could have made a stronger chain than the one found.
        if script && hits.lost() && hits.run != Some(RunArgs::Without) {
            ctx.mark_incomplete(self.id());
            if hits.run.is_none() {
                return Err(RuleOutcome::NotApplicable);
            }
        }
        let Some(args) = hits.run.filter(|_| script) else {
            return if *ok {
                Ok(None)
            } else {
                Err(RuleOutcome::NotApplicable)
            };
        };
        if crate::rules::helpers::sip::sip_protected(ctx) {
            return Ok(None);
        }
        let (weight, run) = match args {
            RunArgs::Without => (WEIGHT_NO_ARGS, "with no arguments"),
            RunArgs::With => (WEIGHT_ARGS, "with arguments"),
        };
        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight,
            description: format!(
                "downloads {}, strips its quarantine, makes it executable and runs it from a temp dir {run}",
                shown_text(&hits.target)
            ),
            category: self.category(),
        }))
    }

    /// As `suspicious-strings`: the shared scan streams the whole file.
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        can_stream(ctx) && !ctx.marked_incomplete(self.id())
    }
}
