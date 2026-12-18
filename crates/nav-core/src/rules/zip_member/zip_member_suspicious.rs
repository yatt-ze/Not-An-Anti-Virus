use super::*;

/// Ceiling on what the member rule contributes; Phase 0a scoring is a plain
/// sum (§12), and many members with weak hits must not add up to an alert.
pub(super) const MAX_ZIP_MEMBER_WEIGHT: i32 = 20;

/// Scores the members of a ZIP-format file with the embedded-content rules,
/// as one signal: each distinct finding counts once, at its strongest
/// member, and the sum is capped (§6.2).
pub struct ZipMemberRule;

impl Rule for ZipMemberRule {
    fn id(&self) -> &'static str {
        "zip-member-suspicious"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    /// A zip that could not be read in full is `uninspected-container`'s to
    /// report, so this rule only ever adds findings.
    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        let Some(inspection) = inspection(ctx) else {
            return Ok(None);
        };
        let total = inspection
            .strongest
            .values()
            .fold(0i32, |sum, &w| sum.saturating_add(w));
        if inspection.findings.is_empty() || total <= 0 {
            return Ok(None);
        }
        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight: total.min(MAX_ZIP_MEMBER_WEIGHT),
            description: inspection.findings.join(MAX_LISTED),
            category: self.category(),
        }))
    }

    /// A truncated capture is never read; `uninspected-container` flags it.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}
