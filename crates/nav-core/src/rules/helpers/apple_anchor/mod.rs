//! Apple-anchor checks: whether a file's signature chains to Apple (§5.2).

use crate::engine::context::ScanContext;
#[cfg(target_os = "macos")]
use crate::rules::helpers::codesign_tool::{anchor_exit_code, run_anchor_verify, APPLE_GENERIC};

/// Outcome of the strict Apple-anchor check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnchorCheck {
    Verified,
    NotVerified,
    /// Not run: the file's byte allowance could not cover it (§11.12).
    Skipped,
}

/// Whether `codesign --verify --strict -R="anchor apple generic"` accepts the
/// scanned file: the signature is intact and chains to an Apple anchor
/// (Developer ID, Apple's own, App Store). `NotVerified` for embedded
/// content, off macOS, a swapped object, a spawn failure, or any
/// verification failure (§5.2).
pub(crate) fn apple_anchor_check(ctx: &ScanContext) -> AnchorCheck {
    if ctx.source != crate::engine::context::ContentSource::File {
        return AnchorCheck::NotVerified;
    }
    if !ctx.tool_allowed() {
        return AnchorCheck::Skipped;
    }
    match ctx.strict_anchor_check(|| spawn_strict_anchor_check(&ctx.path)) {
        Some(0) => AnchorCheck::Verified,
        _ => AnchorCheck::NotVerified,
    }
}

/// [`apple_anchor_check`] as a demotion test for `rule_id`: only `Verified`
/// demotes, and `Skipped` also marks `rule_id` incomplete.
pub(crate) fn verifies_apple_anchor(ctx: &ScanContext, rule_id: &'static str) -> bool {
    match apple_anchor_check(ctx) {
        AnchorCheck::Verified => true,
        AnchorCheck::NotVerified => false,
        AnchorCheck::Skipped => {
            ctx.mark_incomplete(rule_id);
            false
        }
    }
}

/// Requirement text for Apple's own signature only (no Developer ID).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // only the macOS spawns use it
const APPLE_OWN: &str = "anchor apple";

/// Whether `codesign --verify --strict --all-architectures -R="anchor apple"`
/// accepts the scanned file: every slice is signed by Apple itself, not a
/// Developer ID. Memoized per scan. `NotVerified` for embedded content, off
/// macOS, a swapped object, a spawn failure or any verification failure;
/// `Skipped` when the byte allowance can't cover the tool (§5.2, #305).
pub(crate) fn apple_own_check(ctx: &ScanContext) -> AnchorCheck {
    if ctx.source != crate::engine::context::ContentSource::File {
        return AnchorCheck::NotVerified;
    }
    if !ctx.tool_allowed() {
        return AnchorCheck::Skipped;
    }
    match ctx.apple_own_check(|| spawn_apple_own_check(&ctx.path)) {
        Some(0) => AnchorCheck::Verified,
        _ => AnchorCheck::NotVerified,
    }
}

#[cfg(target_os = "macos")]
fn spawn_apple_own_check(path: &std::path::Path) -> Option<i32> {
    anchor_exit_code(run_anchor_verify(
        &["--strict", "--all-architectures"],
        APPLE_OWN,
        path,
    ))
}

#[cfg(not(target_os = "macos"))]
fn spawn_apple_own_check(_path: &std::path::Path) -> Option<i32> {
    None
}

/// Whole signature, including the bundle seal, must verify. Used only to lower weights.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // only the macOS spawns use it
pub(crate) const STRICT_ANCHOR_FLAGS: &[&str] = &["--strict"];

#[cfg(target_os = "macos")]
fn spawn_strict_anchor_check(path: &std::path::Path) -> Option<i32> {
    anchor_exit_code(run_anchor_verify(STRICT_ANCHOR_FLAGS, APPLE_GENERIC, path))
}

#[cfg(not(target_os = "macos"))]
fn spawn_strict_anchor_check(_path: &std::path::Path) -> Option<i32> {
    None
}

#[cfg(test)]
mod tests;
