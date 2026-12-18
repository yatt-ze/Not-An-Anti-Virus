//! The target-scan budget types and how their limits fold into one outcome.

/// Ceilings on a whole-target scan, so a directory or bundle with
/// pathologically many, deep, or large files can't become unbounded work
/// (NAV-004/011, §11). These are the target-level counterpart to the per-file
/// read cap (§3) and per-container extraction limits (§6.2), which still apply
/// independently. Hitting a ceiling is treated as incomplete coverage, never
/// as a clean result (§10/§11.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanBudget {
    /// Maximum number of files scored in one target scan.
    pub max_files: usize,
    /// Maximum bytes the scan reads from disk across the target, re-reads
    /// included, plus the bytes container readers decompress
    /// ([`ScanContext::decoded_bytes`](crate::engine::context::ScanContext::decoded_bytes)); `codesign`/`spctl` reads are not
    /// counted (§11.12, #106). The in-process reads and decodes never exceed
    /// it: each file may spend only what is left.
    pub max_total_bytes: u64,
    /// Maximum directory-recursion depth below the named target.
    pub max_depth: usize,
    /// Maximum directory entries examined during traversal — files,
    /// directories, and skipped special files alike. Bounds the *breadth* of
    /// the walk, the work `max_files`/`max_total_bytes` miss: a tree of
    /// pathologically many empty directories scores no files and reads no
    /// bytes, so only an entry ceiling bounds it.
    pub max_entries: usize,
}

impl Default for ScanBudget {
    /// Generous enough for a large but legitimate tree, low enough that a
    /// hostile or runaway target is bounded. Tunable later via `navctl config`.
    fn default() -> Self {
        Self {
            max_files: 50_000,
            max_total_bytes: 4 * 1024 * 1024 * 1024, // 4 GiB read or decoded
            max_depth: 64,
            max_entries: 1_000_000,
        }
    }
}

/// Which budget ceiling stopped a target scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetLimit {
    Files,
    TotalBytes,
    Depth,
    Entries,
}

impl BudgetLimit {
    /// Every limit, in declaration order.
    pub const ALL: [BudgetLimit; 4] = [
        BudgetLimit::Files,
        BudgetLimit::TotalBytes,
        BudgetLimit::Depth,
        BudgetLimit::Entries,
    ];

    fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// A set of [`BudgetLimit`]s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BudgetLimits(u8);

impl BudgetLimits {
    pub fn insert(&mut self, limit: BudgetLimit) {
        self.0 |= limit.bit();
    }

    pub fn contains(self, limit: BudgetLimit) -> bool {
        self.0 & limit.bit() != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The limits in the set, in [`BudgetLimit`] declaration order.
    pub fn iter(self) -> impl Iterator<Item = BudgetLimit> {
        BudgetLimit::ALL
            .into_iter()
            .filter(move |l| self.contains(*l))
    }
}

impl From<BudgetLimit> for BudgetLimits {
    fn from(limit: BudgetLimit) -> Self {
        Self(limit.bit())
    }
}

impl<const N: usize> From<[BudgetLimit; N]> for BudgetLimits {
    fn from(limits: [BudgetLimit; N]) -> Self {
        let mut set = Self::default();
        for limit in limits {
            set.insert(limit);
        }
        set
    }
}

/// Whether a target scan fit inside its [`ScanBudget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetOutcome {
    /// The whole target was traversed and scored within budget.
    Within,
    /// One or more ceilings were hit (never an empty set), so the target was
    /// only partially scanned — the result must be read as incomplete
    /// coverage even if every scored file was individually `Complete` (§11.8).
    Exhausted(BudgetLimits),
}

/// Every limit hit while collecting or scanning, as one outcome (§11.12).
pub(super) fn outcome(
    mut collect_limits: BudgetLimits,
    byte_limit: Option<BudgetLimit>,
) -> BudgetOutcome {
    if let Some(limit) = byte_limit {
        collect_limits.insert(limit);
    }
    if collect_limits.is_empty() {
        BudgetOutcome::Within
    } else {
        BudgetOutcome::Exhausted(collect_limits)
    }
}
