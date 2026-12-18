//! System Integrity Protection state, for rules that skip SIP-protected files.

use crate::engine::context::ScanContext;
#[cfg(target_os = "macos")]
use crate::rules::helpers::system_tool::run_tool;

/// Whether the scanned file is SIP-protected: `SF_RESTRICTED` on the boot
/// volume, with SIP fully enabled. Only Apple-entitled processes can write
/// such a file, so the text rules that misread detection data skip it
/// (§5.2, #482). False on any doubt, including a custom SIP configuration.
pub(crate) fn sip_protected(ctx: &ScanContext) -> bool {
    ctx.source == crate::engine::context::ContentSource::File && ctx.restricted && sip_enabled()
}

/// SIP state from `csrutil status`; only a complete answer is cached, so a
/// timed-out or failed probe counts as off for this call alone.
pub(crate) fn sip_enabled() -> bool {
    static SIP_ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if let Some(on) = SIP_ENABLED.get() {
        return *on;
    }
    probe_sip().is_some_and(|on| *SIP_ENABLED.get_or_init(|| on))
}

#[cfg(target_os = "macos")]
fn probe_sip() -> Option<bool> {
    let out = run_tool("/usr/bin/csrutil", &["status".as_ref()])?;
    (out.success() && !out.stdout_cut)
        .then(|| out.stdout == b"System Integrity Protection status: enabled.\n")
}

#[cfg(not(target_os = "macos"))]
fn probe_sip() -> Option<bool> {
    None
}
