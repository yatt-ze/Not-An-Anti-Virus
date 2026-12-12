use super::*;
use crate::model::{MatchedSignal, SignalCategory};

/// Weight for a revoked code-signing certificate. Apple revokes Developer ID
/// certs almost exclusively in response to confirmed abuse, so — unlike a
/// bare `unsigned-binary` — this is a narrow, high-specificity signal (§5.1)
/// rather than a broad "trust me less" category. Alone it reaches Notify,
/// never quarantine (#452).
pub(super) const REVOKED_CERT_WEIGHT: i32 = 15;
const _: () = assert!(
    REVOKED_CERT_WEIGHT >= crate::engine::scan::MEDIUM_SCORE_THRESHOLD
        && REVOKED_CERT_WEIGHT < crate::engine::scan::HIGH_SCORE_THRESHOLD,
    "a revoked cert alone must reach Notify but not quarantine (#452)"
);

/// Notes a binary whose (real, non-ad-hoc) signing certificate has been
/// revoked since it was signed. Only meaningful for a real identity — an
/// unsigned or ad-hoc binary has no certificate to revoke, so this rule
/// doesn't even ask about those. Flat installer packages (xar) are checked
/// through `pkgutil --check-signature` instead.
///
/// Chain revocation (OCSP) is primarily Gatekeeper/`spctl`'s job; `codesign
/// --verify`'s revocation reporting is best-effort and depends on
/// cached/online revocation state. This rule only reports a revocation
/// `codesign` actually surfaces — a clean verify is not proof the cert is
/// un-revoked (§10/§11.8).
pub struct RevokedSignatureRule;

impl Default for RevokedSignatureRule {
    fn default() -> Self {
        RevokedSignatureRule
    }
}

impl Rule for RevokedSignatureRule {
    fn id(&self) -> &'static str {
        "revoked-code-signature"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::TrustReduction
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if !ctx.is_file_backed() {
            return Err(RuleOutcome::NotApplicable);
        }
        let content = ctx.content.as_deref().ok_or(RuleOutcome::NotApplicable)?;
        if crate::formats::xar::has_xar_magic(content) {
            if pkg_is_unsigned(ctx, content) {
                return Ok(None);
            }
            return Ok(run_pkg_check(ctx)?
                .then(|| revoked_signal("installer signing certificate has been revoked")));
        }
        if !ctx.macho().is_macho {
            return Ok(None);
        }

        // Revocation is a property of a real certificate; unsigned/ad-hoc
        // binaries have none, so don't spend a `codesign --verify` call on them.
        if run_codesign_dv(ctx)? != DvStatus::Signed {
            return Ok(None);
        }

        Ok(run_codesign_verify(ctx)?
            .then(|| revoked_signal("code-signing certificate has been revoked")))
    }

    /// Same as `UnsignedBinaryRule`: `ctx.macho()` only gates.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}

pub(super) fn revoked_signal(description: &str) -> MatchedSignal {
    MatchedSignal {
        id: "revoked-code-signature".to_string(),
        weight: REVOKED_CERT_WEIGHT,
        description: description.to_string(),
        category: SignalCategory::TrustReduction,
    }
}
