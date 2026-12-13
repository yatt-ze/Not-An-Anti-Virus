//! The signing facts the codesign rules produce and the bundle rules read (§5.8).

/// How a file is signed, as `codesign -dv` and the signer check classify it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SigningKind {
    Unsigned,
    /// Hand-applied ad-hoc.
    AdHoc,
    /// Ad-hoc applied by the linker.
    LinkerSigned,
    /// A real identity that does not chain to an Apple anchor.
    SelfSigned,
    /// A real identity whose signature does not verify.
    Invalid,
    /// Any other real identity, Apple's included. Its Team ID is kept only
    /// when the anchor check passed; otherwise it is not comparable.
    Signed,
}

impl SigningKind {
    pub(crate) fn lacks_identity(self) -> bool {
        self != SigningKind::Signed
    }

    pub(crate) fn is_adhoc(self) -> bool {
        matches!(self, SigningKind::AdHoc | SigningKind::LinkerSigned)
    }
}

/// The parts of a file's `codesign -dv` report the bundle signals use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigningSummary {
    pub(crate) kind: SigningKind,
    pub(crate) team_id: Option<String>,
    /// CodeDirectory flags carry the hardened-runtime bit.
    pub(crate) hardened: bool,
}
