//! ZIP-format members as rules (§6.2, #86): `zip-member-suspicious` scores
//! the members' content and `zip-member-unsigned` their Mach-O signatures.
//! The read itself is [`crate::rules::helpers::zip_inspection`].

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::zip_inspection::{inspection, MAX_LISTED};

mod zip_member_suspicious;
mod zip_member_unsigned;

pub use zip_member_suspicious::ZipMemberRule;
pub use zip_member_unsigned::ZipMemberUnsignedRule;

#[cfg(test)]
mod tests;
