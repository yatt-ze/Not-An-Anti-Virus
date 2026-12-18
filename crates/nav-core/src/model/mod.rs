//! Output model for a scan: the score/confidence/completeness split (§5.5).
//! Every `ScanResult` carries enough context to explain itself and to tell
//! "clean" from "we couldn't tell".

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::SystemTime;

/// Score at/above which a verdict is tentatively "high" — the §5.1 invariant
/// can still cap it to "medium".
pub const HIGH_SCORE_THRESHOLD: i32 = 45;
/// Score at/above which a verdict is "medium."
pub const MEDIUM_SCORE_THRESHOLD: i32 = 15;

/// How much to trust the score, independent of the score's magnitude.
/// A high score built on ambiguous/low-confidence evidence is not the same
/// finding as the same score built on high-confidence evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceConfidence {
    Low,
    Medium,
    High,
}

/// Whether the scan actually finished examining what it set out to examine.
/// A `Partial`/`Indeterminate` scan must never be presented the same way as
/// a `Complete` clean scan — see design doc §6.2 and §8 (exit codes).
/// Declaration order is significant: derived `Ord` ranks `Complete` <
/// `Partial` < `Indeterminate`, matching increasing severity, so `.max()`
/// picks the worst of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanCompleteness {
    Complete,
    Partial,
    Indeterminate,
}

impl ScanCompleteness {
    /// Every value, least to most severe.
    pub const ALL: [Self; 3] = [Self::Complete, Self::Partial, Self::Indeterminate];

    /// The JSON form (`partial`).
    pub const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// One reason a result is not `Complete` (§5.5). Serialized as an object
/// tagged by `kind`; a `rule` is a rule `id()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum CoverageGap {
    /// The content couldn't be read at all.
    Unreadable,
    /// The read stopped short and a rule that ran depends on the unread bytes.
    Truncated,
    /// The rule couldn't be evaluated on this file.
    RuleNotApplicable { rule: String },
    /// The rule ran but marked its own result incomplete.
    RuleIncomplete { rule: String },
    /// The target byte budget (§11.12) refused this file work it needed.
    ByteBudget,
    /// A disk image that was not mounted (§6.2); `reason` says why.
    NotMounted { reason: String },
}

impl std::fmt::Display for CoverageGap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CoverageGap::Unreadable => f.write_str("content could not be read"),
            CoverageGap::Truncated => f.write_str("content was only partly read"),
            CoverageGap::RuleNotApplicable { rule } => write!(f, "{rule} could not run"),
            CoverageGap::RuleIncomplete { rule } => write!(f, "{rule} did not finish"),
            CoverageGap::NotMounted { reason } => write!(f, "not mounted: {reason}"),
            CoverageGap::ByteBudget => f.write_str(
                "the target byte budget ran out before this file was fully scanned \
                 (raise --max-total-bytes)",
            ),
        }
    }
}

/// A single rule that fired during the scan, with its own weight and a
/// human-readable explanation. Signals are never collapsed into the score
/// silently — `navctl rules test` surfaces this list verbatim (§5.5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedSignal {
    /// Stable rule id — scripts and the false-positive harness key off it.
    pub id: String,
    pub weight: i32,
    pub description: String,
    pub category: SignalCategory,
}

/// Signal categories, grouped per §5.4 rather than one flat additive list —
/// keeps any single category from dominating a verdict on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignalCategory {
    StaticSuspicion,
    ProvenanceConcern,
    /// Reserved for observations from `navd`'s runtime event pipeline (§5.3,
    /// Phase 2). Static rules must not emit this — a category is treated as an
    /// independent evidence family under §5.1, so a static check wearing this
    /// label would let one artifact corroborate itself (NAV-002).
    BehavioralConcern,
    TemporalCorrelation,
    TrustReduction,
    Informational,
}

/// What the tool suggests doing, never phrased as an automatic action —
/// per §7, no default action above "alert" without explicit user opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Recommendation {
    NoAction,
    Notify,
    NotifyAndSuggestQuarantine,
}

impl Recommendation {
    /// Every value, least to most severe.
    pub const ALL: [Self; 3] = [
        Self::NoAction,
        Self::Notify,
        Self::NotifyAndSuggestQuarantine,
    ];

    /// The JSON form (`notify-and-suggest-quarantine`).
    pub const fn label(self) -> &'static str {
        match self {
            Self::NoAction => "no-action",
            Self::Notify => "notify",
            Self::NotifyAndSuggestQuarantine => "notify-and-suggest-quarantine",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    #[serde(serialize_with = "lossy_path::serialize")]
    pub path: PathBuf,
    pub score: i32,
    pub confidence: EvidenceConfidence,
    pub completeness: ScanCompleteness,
    /// Why `completeness` isn't `Complete`; empty when it is.
    #[serde(default)]
    pub coverage_gaps: Vec<CoverageGap>,
    pub signals: Vec<MatchedSignal>,
    pub recommendation: Recommendation,
    /// Engine version this verdict was produced under, retained so rollback
    /// (§11.2) and later explanation stay reliable even as rules change.
    pub engine_version: String,
    #[serde(with = "system_time_secs")]
    pub evaluated_at: SystemTime,
}

impl ScanResult {
    pub fn is_significant(&self) -> bool {
        !matches!(self.recommendation, Recommendation::NoAction)
    }

    /// Whether `recommendation` is backed by complete evidence (§5.5).
    /// Callers that gate privileged action on a verdict must check this
    /// instead of reading `recommendation` alone — NAV-005.
    pub fn is_actionable(&self) -> bool {
        matches!(self.completeness, ScanCompleteness::Complete)
    }
}

/// JSON form of a path: a string, with non-UTF-8 bytes replaced by U+FFFD
/// (`serde_json` refuses to serialize such a path at all) (§8, #44).
pub mod lossy_path {
    use serde::Serializer;
    use std::path::Path;

    pub fn serialize<S: Serializer>(p: &impl AsRef<Path>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&p.as_ref().to_string_lossy())
    }

    /// `p` as a JSON string value, lossily.
    pub fn to_value(p: &impl AsRef<Path>) -> serde_json::Value {
        serde_json::Value::String(p.as_ref().to_string_lossy().into_owned())
    }
}

mod system_time_secs {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::time::{SystemTime, UNIX_EPOCH};

    pub fn serialize<S: Serializer>(t: &SystemTime, s: S) -> Result<S::Ok, S::Error> {
        let secs = t
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        secs.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SystemTime, D::Error> {
        let secs = u64::deserialize(d)?;
        UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(secs))
            .ok_or_else(|| serde::de::Error::custom("evaluated_at out of range"))
    }
}

#[cfg(test)]
mod tests;
