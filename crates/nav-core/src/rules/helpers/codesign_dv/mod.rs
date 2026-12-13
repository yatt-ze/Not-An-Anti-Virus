//! `codesign -dv` reading: spawn, report parsing and signing-status classification.

#[cfg(target_os = "macos")]
use std::ffi::OsStr;

#[cfg(target_os = "macos")]
use super::codesign_tool::CODESIGN;
#[cfg(target_os = "macos")]
use super::system_tool::run_tool;
use super::system_tool::{complete_stderr, path_is_line_safe};
use crate::engine::context::ScanContext;
use crate::engine::evaluate::RuleOutcome;
#[cfg(target_os = "macos")]
use crate::engine::process;
use crate::engine::process::Captured;
use crate::formats::macho::{MachOImage, CS_ADHOC, CS_LINKER_SIGNED};

/// What `codesign -dv` says about a code object's signature. Doesn't yet say
/// anything about revocation or notarization — those are separate checks
/// layered on top of `Signed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DvStatus {
    Unsigned,
    /// Ad-hoc, self-applied by hand (`codesign -s -`) — carries no identity.
    AdHocManual,
    /// Ad-hoc, but stamped on automatically by the linker at build time.
    /// Every Apple Silicon binary gets one of these; it says nothing about
    /// provenance and must not be scored the same as a manual ad-hoc sign.
    AdHocLinkerSigned,
    /// A real (non-ad-hoc) identity — Developer ID, Apple, or otherwise.
    Signed,
}

/// `codesign -dv` report: exit success plus the whole stderr, or `NotApplicable`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn dv_report(out: Option<Captured>) -> Result<(bool, String), RuleOutcome> {
    let out = out.ok_or(RuleOutcome::NotApplicable)?;
    let stderr = complete_stderr(&out).ok_or(RuleOutcome::NotApplicable)?;
    Ok((out.success(), stderr))
}

/// Finds the sole line in `codesign -dv --verbose=4` output that starts with
/// `CodeDirectory `. Real output for a code object carries exactly one; a
/// signer-chosen field that embeds a newline (e.g. `codesign -i`'s identifier)
/// can echo a second line shaped like it, so anything but exactly one is
/// forged, not parsed — `None` (§11.9/#31).
pub(crate) fn single_code_directory_line(stderr: &str) -> Option<&str> {
    let mut lines = stderr
        .lines()
        .filter(|line| line.trim_start().starts_with("CodeDirectory "));
    let only = lines.next()?;
    lines.next().is_none().then_some(only)
}

/// Parses the numeric `flags=0x<hex>` token off a `CodeDirectory` line.
pub(crate) fn code_directory_flags(code_directory_line: &str) -> Option<u32> {
    code_directory_line
        .split("flags=0x")
        .nth(1)
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_hexdigit()).next())
        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
}

/// True if `code_directory_line` (the sole `CodeDirectory` line, see
/// [`single_code_directory_line`]) carries the linker-applied ad-hoc
/// signature, as opposed to a hand-applied one. Prefers parsing its numeric
/// `flags=0x<hex>` token and testing `CS_LINKER_SIGNED`; falls back to a
/// textual `"linker-signed"` match on the line when the token is missing or
/// malformed.
fn is_linker_signed(code_directory_line: &str) -> bool {
    code_directory_flags(code_directory_line)
        .map(|flags| flags & CS_LINKER_SIGNED != 0)
        .unwrap_or_else(|| code_directory_line.contains("linker-signed"))
}

/// Parses `codesign -dv --verbose=4` output. `codesign -dv` writes its report
/// to stderr, not stdout, regardless of exit status. Line-anchored (§11.9/#31)
/// since `codesign` echoes the scanned path (e.g. `Executable=<path>`) into
/// the same stream, and a crafted filename must not be able to forge a match.
///
/// A signer-chosen field can go further and inject a whole extra
/// `CodeDirectory `-prefixed line (a multi-line `-i` identifier); requiring
/// exactly one such line before trusting its flags closes that gap (#31).
pub(crate) fn classify_dv(success: bool, stderr: &str) -> Result<DvStatus, RuleOutcome> {
    if success {
        let cd_line = single_code_directory_line(stderr).ok_or(RuleOutcome::NotApplicable)?;
        return Ok(match code_directory_flags(cd_line) {
            // Numeric flags parsed: ad-hoc/linker-signed come straight from
            // the bits — the `Signature=adhoc` line is not consulted.
            Some(flags) => status_from_flags(flags),
            // Flags token missing or malformed: fall back to the textual
            // markers, as before #31's hardening.
            None => {
                let is_adhoc = stderr.lines().any(|line| line.trim() == "Signature=adhoc");
                if !is_adhoc {
                    DvStatus::Signed
                } else if is_linker_signed(cd_line) {
                    DvStatus::AdHocLinkerSigned
                } else {
                    DvStatus::AdHocManual
                }
            }
        });
    }
    // `codesign -dv` exits non-zero for unsigned binaries *and* for genuine
    // errors, so match the specific "not signed" message, not the exit code.
    if reports_unsigned_slice(stderr) {
        Ok(DvStatus::Unsigned)
    } else {
        // codesign missing or some other inconclusive error — don't claim
        // a status we didn't actually determine.
        Err(RuleOutcome::NotApplicable)
    }
}

/// The status a CodeDirectory's `flags` give, for `classify_dv` and
/// [`slice_status`] alike.
fn status_from_flags(flags: u32) -> DvStatus {
    if flags & CS_ADHOC == 0 {
        DvStatus::Signed
    } else if flags & CS_LINKER_SIGNED != 0 {
        DvStatus::AdHocLinkerSigned
    } else {
        DvStatus::AdHocManual
    }
}

/// One slice's signing status from the parser's CodeDirectory flags, read as
/// `codesign -dv` reads them. `None` if the CodeDirectory couldn't be read, or
/// it claims an identity with no CMS blob behind it (`-dv` calls that signed,
/// `macho-loader-anomaly` ad-hoc).
pub(crate) fn slice_status(image: &MachOImage) -> Option<DvStatus> {
    if !image.has_code_signature {
        return Some(DvStatus::Unsigned);
    }
    let status = status_from_flags(image.code_directory_flags?);
    (status != DvStatus::Signed || image.has_cms_signature).then_some(status)
}

/// True if a line of `stderr` is exactly `codesign`'s "not signed at all"
/// diagnostic, bare or after the echoed path (`-dv` and `--verify` both).
pub(crate) fn reports_unsigned_slice(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        let line = line.trim();
        line == "code object is not signed at all"
            || line.ends_with(": code object is not signed at all")
    })
}

/// Runs `codesign -dv` and classifies the result. The classification logic
/// (`classify_dv`) is platform-independent and unit-tested directly; only the
/// process spawn is behind the platform gate. The spawn itself is cached on
/// `ctx` (§5.2) so the seven rules sharing a scan spawn `codesign` once, not
/// once each.
pub(crate) fn run_codesign_dv(ctx: &ScanContext) -> Result<DvStatus, RuleOutcome> {
    if !path_is_line_safe(&ctx.path) {
        return Err(RuleOutcome::NotApplicable);
    }
    let (success, stderr) = ctx
        .codesign_dv(|| spawn_codesign_dv(&ctx.path).ok())
        .ok_or(RuleOutcome::NotApplicable)?;
    classify_dv(success, &stderr)
}

#[cfg(target_os = "macos")]
fn spawn_codesign_dv(path: &std::path::Path) -> Result<(bool, String), RuleOutcome> {
    let arg = process::path_arg(path);
    // `codesign -dv` writes its report to stderr regardless of exit status.
    let args: [&OsStr; 3] = ["-dv".as_ref(), "--verbose=4".as_ref(), arg.as_os_str()];
    dv_report(run_tool(CODESIGN, &args))
}

#[cfg(not(target_os = "macos"))]
fn spawn_codesign_dv(_path: &std::path::Path) -> Result<(bool, String), RuleOutcome> {
    Err(RuleOutcome::NotApplicable)
}

#[cfg(test)]
mod tests;
