//! Code-signing status (§5.2). Shells out to `codesign` for now; the full
//! design wants a Security.framework check via a Swift shim (§3). Non-macOS
//! reports `NotApplicable` rather than guessing.
//!
//! Per §5.1, "unsigned" alone is a small generic signal — significant only in
//! combination, which is the caller's job.

#[cfg(target_os = "macos")]
use std::ffi::OsStr;
use std::time::Duration;

use super::{Rule, RuleOutcome};
use crate::bundle_signals::{SigningKind, SigningSummary};
use crate::context::ScanContext;
use crate::macho::{MachOImage, CS_ADHOC, CS_LINKER_SIGNED, CS_RUNTIME};
#[cfg(target_os = "macos")]
use crate::process;
use crate::process::Captured;

mod adhoc_signed_binary;
mod invalid_code_signature;
mod notarized_binary;
mod revoked_code_signature;
mod signed_not_notarized;
mod unanchored_signing_identity;
mod unsigned_binary;

pub use adhoc_signed_binary::AdHocSignedRule;
use adhoc_signed_binary::{ADHOC_MANUAL_DESCRIPTION, ADHOC_MANUAL_WEIGHT};
pub use invalid_code_signature::InvalidSignatureRule;
pub use notarized_binary::NotarizedRule;
pub use revoked_code_signature::RevokedSignatureRule;
pub use signed_not_notarized::UnnotarizedSignedRule;
pub use unanchored_signing_identity::UnanchoredIdentityRule;
pub use unsigned_binary::UnsignedBinaryRule;
use unsigned_binary::{UNSIGNED_DESCRIPTION, UNSIGNED_WEIGHT};

/// What `codesign -dv` says about a code object's signature. Doesn't yet say
/// anything about revocation or notarization — those are separate checks
/// layered on top of `Signed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DvStatus {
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

/// System tools run by absolute path, so a hostile `PATH` cannot substitute
/// them (§11.10).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // only the macOS spawns use them
const CODESIGN: &str = "/usr/bin/codesign";
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const SPCTL: &str = "/usr/sbin/spctl";
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const PKGUTIL: &str = "/usr/sbin/pkgutil";

/// Wall-clock limit on each `codesign`/`spctl` spawn (§11.12). Slowest
/// measured run was 10.3 s (Xcode, `--verify --deep`); the rest is headroom
/// for parallel jobs and a cold revocation cache.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const TOOL_TIMEOUT: Duration = Duration::from_secs(60);

/// Runs `program` with [`TOOL_TIMEOUT`] and the capture cap; `None` if it
/// could not be spawned.
#[cfg(target_os = "macos")]
fn run_tool(program: &str, args: &[&OsStr]) -> Option<Captured> {
    process::run_capped(program, args, TOOL_TIMEOUT, None).ok()
}

/// A tool's stderr, or `None` ("couldn't check", §11.8) if it timed out or
/// its stderr was cut: a partial report must never be classified.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn complete_stderr(out: &Captured) -> Option<String> {
    if out.timed_out || out.stderr_cut {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stderr).into_owned())
}

/// `codesign --verify` / `spctl` report: the whole stderr or `NotApplicable`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn stderr_report(out: Option<Captured>) -> Result<String, RuleOutcome> {
    out.as_ref()
        .and_then(complete_stderr)
        .ok_or(RuleOutcome::NotApplicable)
}

/// `codesign -dv` report: exit success plus the whole stderr, or `NotApplicable`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn dv_report(out: Option<Captured>) -> Result<(bool, String), RuleOutcome> {
    let out = out.ok_or(RuleOutcome::NotApplicable)?;
    let stderr = complete_stderr(&out).ok_or(RuleOutcome::NotApplicable)?;
    Ok((out.success(), stderr))
}

/// Signer-check report: exit code (`None` if signalled) plus the whole
/// stderr. Outer `None` is "couldn't check" (§11.8).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn signer_report(out: Option<Captured>) -> Option<(Option<i32>, String)> {
    let out = out?;
    let stderr = complete_stderr(&out)?;
    Some((out.status.and_then(|s| s.code()), stderr))
}

/// Exit code of the strict anchor check; `None` (not verified) on a timeout
/// or a signal. Only the exit code is read, so a cut stderr doesn't matter.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn anchor_exit_code(out: Option<Captured>) -> Option<i32> {
    let out = out?;
    if out.timed_out {
        return None;
    }
    out.status?.code()
}

/// False if `path`'s string form contains a newline or carriage return. Both
/// `codesign` and `spctl` echo the scanned path back into the stderr we parse
/// line-anchored; a path containing a line break could forge an extra line
/// (e.g. a fake `source=` or `CodeDirectory` line) (§11.9/#31). Callers treat
/// a `false` result as "couldn't check" (§11.8), never "clean".
fn path_is_line_safe(path: &std::path::Path) -> bool {
    let s = path.to_string_lossy();
    !s.contains('\n') && !s.contains('\r')
}

/// Finds the sole line in `codesign -dv --verbose=4` output that starts with
/// `CodeDirectory `. Real output for a code object carries exactly one; a
/// signer-chosen field that embeds a newline (e.g. `codesign -i`'s identifier)
/// can echo a second line shaped like it, so anything but exactly one is
/// forged, not parsed — `None` (§11.9/#31).
fn single_code_directory_line(stderr: &str) -> Option<&str> {
    let mut lines = stderr
        .lines()
        .filter(|line| line.trim_start().starts_with("CodeDirectory "));
    let only = lines.next()?;
    lines.next().is_none().then_some(only)
}

/// Parses the numeric `flags=0x<hex>` token off a `CodeDirectory` line.
fn code_directory_flags(code_directory_line: &str) -> Option<u32> {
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
fn classify_dv(success: bool, stderr: &str) -> Result<DvStatus, RuleOutcome> {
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
fn slice_status(image: &MachOImage) -> Option<DvStatus> {
    if !image.has_code_signature {
        return Some(DvStatus::Unsigned);
    }
    let status = status_from_flags(image.code_directory_flags?);
    (status != DvStatus::Signed || image.has_cms_signature).then_some(status)
}

/// How a Mach-O held only as bytes (a container member) is signed, from the
/// parser alone: `codesign` cannot run on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MemberSignature {
    /// Some slice is unsigned, else hand-signed ad-hoc: the weight and
    /// wording `unsigned-binary` / `adhoc-signed-binary` give a file.
    /// Linker-signed scores nothing, as for a file.
    pub(crate) finding: Option<(i32, &'static str)>,
    /// Some slice carries a real (CMS) signature, which only `codesign` can
    /// verify, or could not be classified.
    pub(crate) unverified: bool,
}

/// [`MemberSignature`] of a parsed member. Unlike the file rules, every
/// slice counts: there is no native slice to prefer.
pub(crate) fn member_signature(scan: &crate::macho::MachOScan) -> MemberSignature {
    let statuses: Vec<Option<DvStatus>> = scan.images.iter().map(slice_status).collect();
    let any = |status| statuses.contains(&Some(status));
    let finding = if any(DvStatus::Unsigned) {
        Some((UNSIGNED_WEIGHT, UNSIGNED_DESCRIPTION))
    } else if any(DvStatus::AdHocManual) {
        Some((ADHOC_MANUAL_WEIGHT, ADHOC_MANUAL_DESCRIPTION))
    } else {
        None
    };
    let unverified = statuses.is_empty()
        || scan.skipped_slices > 0
        || statuses
            .iter()
            .any(|s| matches!(s, None | Some(DvStatus::Signed)));
    MemberSignature {
        finding,
        unverified,
    }
}

/// True if the native slice (`codesign -dv`'s `native`) has `status`, or, in
/// a fat binary whose native slice `codesign` reads as signed, any slice the
/// parser walked does. `codesign -dv` reads only the native slice (§5.2, #92);
/// a thin file's only slice is the native one.
fn any_slice_is(ctx: &ScanContext, native: DvStatus, status: DvStatus) -> bool {
    native == status
        || (native != DvStatus::Unsigned
            && ctx
                .macho()
                .images
                .iter()
                .any(|image| image.is_fat && slice_status(image) == Some(status)))
}

/// True if `native` is not unsigned and some slice of a fat file couldn't be
/// classified: the parser skipped it, or [`slice_status`] is `None`. A rule
/// that found nothing then reports `NotApplicable`, not clean (§11.8). A thin
/// file's only slice is the native one, which `codesign -dv` has read.
fn has_unclassified_fat_slice(ctx: &ScanContext, native: DvStatus) -> bool {
    let macho = ctx.macho();
    native != DvStatus::Unsigned
        && is_fat_file(ctx)
        && (macho.skipped_slices > 0
            || macho
                .images
                .iter()
                .any(|image| image.is_fat && slice_status(image).is_none()))
}

/// True if the held bytes start with fat (universal) magic. Unlike
/// `MachOImage::is_fat`, this holds when every slice was skipped.
fn is_fat_file(ctx: &ScanContext) -> bool {
    ctx.content
        .as_deref()
        .and_then(|bytes| bytes.get(..4))
        .is_some_and(|magic| magic == [0xca, 0xfe, 0xba, 0xbe] || magic == [0xca, 0xfe, 0xba, 0xbf])
}

/// Whether `unanchored-signing-identity` fires: some slice carries a real
/// identity and the signer check exits 3. Shared so `adhoc-signed-binary` can
/// stand down for it.
fn unanchored_fires(ctx: &ScanContext, native: DvStatus) -> Result<bool, RuleOutcome> {
    if !any_slice_is(ctx, native, DvStatus::Signed) {
        return if has_unclassified_fat_slice(ctx, native) {
            Err(RuleOutcome::NotApplicable)
        } else {
            Ok(false)
        };
    }
    match run_signer_check(ctx)? {
        SignerCheck::Unanchored => Ok(true),
        // A signature that doesn't verify is `invalid-code-signature`'s finding.
        SignerCheck::Anchored | SignerCheck::Invalid => Ok(false),
        SignerCheck::UnsignedSlice => Err(RuleOutcome::NotApplicable),
    }
}

/// What the signer check (`codesign --verify` with [`SIGNER_ANCHOR_FLAGS`] and
/// the Apple anchor requirement) found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignerCheck {
    /// Every slice verifies and chains to an Apple anchor (exit 0).
    Anchored,
    /// Every slice verifies; some slice doesn't chain to an Apple anchor (exit 3).
    Unanchored,
    /// A signature fails verification (exit 1 with a known diagnostic).
    Invalid,
    /// Some slice has no signature (exit 1, "not signed at all"); the rest
    /// may not have been checked.
    UnsignedSlice,
}

/// True if `ctx` is a fat Mach-O with exactly one slice carrying an
/// `LC_CODE_SIGNATURE`, at least one without, no slice the parser skipped,
/// and every slice's load commands walked in full (a cut-short walk can miss
/// the command).
fn is_one_signed_slice_beside_unsigned(ctx: &ScanContext) -> bool {
    let macho = ctx.macho();
    let (mut fat, mut signed, mut complete) = (0, 0, true);
    for image in macho.images.iter().filter(|image| image.is_fat) {
        fat += 1;
        signed += usize::from(image.has_code_signature);
        complete &= image.segments_complete;
    }
    macho.skipped_slices == 0 && complete && signed == 1 && fat > signed
}

/// `codesign` diagnostics, after the `<path>: ` prefix, that mean the
/// signature itself failed verification rather than the tool failing.
/// `errSecInternalComponent` is left out: it is also a generic Security
/// framework failure.
const BROKEN_SIGNATURE_DIAGNOSTICS: &[&str] = &[
    "invalid signature (code or signature have been modified)",
    "invalid or unsupported format for signature",
    // The CMS blob doesn't decode (a corrupt header, or an empty wrapper).
    "Unknown format in import.",
    "invalid Info.plist (plist or signature have been modified)",
    "main executable failed strict validation",
    "CSSMERR_TP_NOT_TRUSTED",
];

/// Maps the signer check's exit code and stderr to a [`SignerCheck`]. Exit 1
/// with neither a known diagnostic nor an unsigned slice (internal error,
/// revoked certificate), bad arguments (2), a signal, or anything else is
/// `NotApplicable` (§11.8).
fn classify_signer_check(code: Option<i32>, stderr: &str) -> Result<SignerCheck, RuleOutcome> {
    match code {
        Some(0) => Ok(SignerCheck::Anchored),
        Some(3) => Ok(SignerCheck::Unanchored),
        Some(1) if indicates_broken_signature(stderr) => Ok(SignerCheck::Invalid),
        Some(1) if reports_unsigned_slice(stderr) => Ok(SignerCheck::UnsignedSlice),
        _ => Err(RuleOutcome::NotApplicable),
    }
}

/// True if a line of `stderr` is exactly a [`BROKEN_SIGNATURE_DIAGNOSTICS`]
/// entry, bare or as the trailing `: <diagnostic>` after the echoed path.
fn indicates_broken_signature(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        let line = line.trim_end();
        BROKEN_SIGNATURE_DIAGNOSTICS.iter().any(|diag| {
            line == *diag
                || line
                    .strip_suffix(diag)
                    .is_some_and(|prefix| prefix.ends_with(": "))
        })
    })
}

/// True if a line of `stderr` is exactly `codesign`'s "not signed at all"
/// diagnostic, bare or after the echoed path (`-dv` and `--verify` both).
fn reports_unsigned_slice(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        let line = line.trim();
        line == "code object is not signed at all"
            || line.ends_with(": code object is not signed at all")
    })
}

/// Runs the signer check. The spawn is cached on `ctx` and object-bound (§11.7).
fn run_signer_check(ctx: &ScanContext) -> Result<SignerCheck, RuleOutcome> {
    if !path_is_line_safe(&ctx.path) {
        return Err(RuleOutcome::NotApplicable);
    }
    let (code, stderr) = ctx
        .signer_check(|| spawn_signer_check(&ctx.path))
        .ok_or(RuleOutcome::NotApplicable)?;
    classify_signer_check(code, &stderr)
}

/// True iff `content` parses completely as a xar with no plausible
/// signature, so there is no certificate to revoke and no spawn is needed.
/// Any doubt (unparsed, incomplete, signature present) is `false`.
fn pkg_is_unsigned(ctx: &ScanContext, content: &[u8]) -> bool {
    let Some(archive) = crate::rules::helpers::xar_parse::parse_within(
        ctx,
        content,
        &crate::xar::XarLimits::default(),
    ) else {
        return false;
    };
    let source_len = ctx.file_len.unwrap_or(content.len() as u64);
    archive.is_complete() && !archive.has_plausible_signature(source_len)
}

/// Runs `pkgutil --check-signature` on a flat package and reports whether it
/// says the signature is revoked. Bound to the scanned object like
/// [`run_codesign_verify`]; `NotApplicable` if the tool could not report or
/// its output had no `Status:` line.
fn run_pkg_check(ctx: &ScanContext) -> Result<bool, RuleOutcome> {
    if !path_is_line_safe(&ctx.path) {
        return Err(RuleOutcome::NotApplicable);
    }
    let stdout = ctx
        .run_object_bound(|| spawn_pkg_check(&ctx.path).ok())
        .ok_or(RuleOutcome::NotApplicable)?;
    pkg_revocation(&stdout).ok_or(RuleOutcome::NotApplicable)
}

/// `Some(true)` iff a line of `pkgutil --check-signature` output is exactly
/// `Status: revoked signature`; `None` if there is no `Status:` line at all.
fn pkg_revocation(stdout: &str) -> Option<bool> {
    // The only line echoing sample-controlled text is `Package "<name>":`,
    // which a line-safe path can't turn into a Status line.
    let mut statuses = stdout
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("Status:"))
        .peekable();
    statuses.peek()?;
    Some(statuses.any(|line| line == "Status: revoked signature"))
}

/// `pkgutil` exits non-zero for unsigned and revoked packages alike, so only
/// the stdout report is read; whole report or `NotApplicable`.
#[cfg(target_os = "macos")]
fn spawn_pkg_check(path: &std::path::Path) -> Result<String, RuleOutcome> {
    let arg = process::path_arg(path);
    let args: [&OsStr; 2] = ["--check-signature".as_ref(), arg.as_os_str()];
    let out = run_tool(PKGUTIL, &args).ok_or(RuleOutcome::NotApplicable)?;
    if out.timed_out || out.stdout_cut {
        return Err(RuleOutcome::NotApplicable);
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(not(target_os = "macos"))]
fn spawn_pkg_check(_path: &std::path::Path) -> Result<String, RuleOutcome> {
    Err(RuleOutcome::NotApplicable)
}

/// Runs `codesign --verify` and reports whether the failure was specifically
/// a revoked certificate, as opposed to any other reason verification failed
/// (modified resource, broken seal, …) — those aren't this rule's claim to
/// make. Best-effort: depends on `codesign`'s own cached/online revocation
/// state, so `false` means "not reported," not "confirmed un-revoked."
///
/// Bound to the scanned object's identity like the memoized `codesign -dv` /
/// `spctl` checks (§11.7): a path swapped between the content read and this
/// call drops the result to `NotApplicable` rather than reporting a different
/// object's revocation state.
fn run_codesign_verify(ctx: &ScanContext) -> Result<bool, RuleOutcome> {
    if !path_is_line_safe(&ctx.path) {
        return Err(RuleOutcome::NotApplicable);
    }
    let stderr = ctx
        .run_object_bound(|| spawn_codesign_verify(&ctx.path).ok())
        .ok_or(RuleOutcome::NotApplicable)?;
    Ok(indicates_revocation(&stderr))
}

fn indicates_revocation(stderr: &str) -> bool {
    // Match only the literal error constant as the trailing diagnostic on a
    // line — `codesign` prefixes every line with the scanned path (and, with
    // `--deep`, nested code paths), so a substring match on "revoked" fires
    // on any path containing that word (#30).
    stderr.lines().any(|line| {
        let line = line.trim_end();
        // `--deep --strict -v` also emits `--prepared:<path>`/`--validated:
        // <path>` progress lines as it walks nested code; a component named
        // to end in the error constant (colons are legal on APFS) would
        // otherwise forge a match on a validly signed bundle (#30 follow-up).
        let trimmed_start = line.trim_start();
        if trimmed_start.starts_with("--prepared:") || trimmed_start.starts_with("--validated:") {
            return false;
        }
        line == "CSSMERR_TP_CERT_REVOKED" || line.ends_with(": CSSMERR_TP_CERT_REVOKED")
    })
}

#[cfg(target_os = "macos")]
fn spawn_codesign_verify(path: &std::path::Path) -> Result<String, RuleOutcome> {
    let arg = process::path_arg(path);
    // `--verify` writes its report to stderr too; exit status alone doesn't
    // distinguish "revoked" from "tampered" from "missing resource".
    let args: [&OsStr; 5] = [
        "--verify".as_ref(),
        "--deep".as_ref(),
        "--strict".as_ref(),
        "-v".as_ref(),
        arg.as_os_str(),
    ];
    stderr_report(run_tool(CODESIGN, &args))
}

#[cfg(not(target_os = "macos"))]
fn spawn_codesign_verify(_path: &std::path::Path) -> Result<String, RuleOutcome> {
    Err(RuleOutcome::NotApplicable)
}

/// Outcome of the strict Apple-anchor check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AnchorCheck {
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
pub(super) fn apple_anchor_check(ctx: &ScanContext) -> AnchorCheck {
    if ctx.source != crate::context::ContentSource::File {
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
pub(super) fn verifies_apple_anchor(ctx: &ScanContext, rule_id: &'static str) -> bool {
    match apple_anchor_check(ctx) {
        AnchorCheck::Verified => true,
        AnchorCheck::NotVerified => false,
        AnchorCheck::Skipped => {
            ctx.mark_incomplete(rule_id);
            false
        }
    }
}

/// Requirement text for any Apple-anchored signature, Developer ID included.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // only the macOS spawns use it
const APPLE_GENERIC: &str = "anchor apple generic";

/// Requirement text for Apple's own signature only (no Developer ID).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // only the macOS spawns use it
const APPLE_OWN: &str = "anchor apple";

/// Whether the scanned file is SIP-protected: `SF_RESTRICTED` on the boot
/// volume, with SIP fully enabled. Only Apple-entitled processes can write
/// such a file, so the text rules that misread detection data skip it
/// (§5.2, #482). False on any doubt, including a custom SIP configuration.
pub(super) fn sip_protected(ctx: &ScanContext) -> bool {
    ctx.source == crate::context::ContentSource::File && ctx.restricted && sip_enabled()
}

/// SIP state from `csrutil status`; only a complete answer is cached, so a
/// timed-out or failed probe counts as off for this call alone.
pub(super) fn sip_enabled() -> bool {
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

/// Whether `codesign --verify --strict --all-architectures -R="anchor apple"`
/// accepts the scanned file: every slice is signed by Apple itself, not a
/// Developer ID. Memoized per scan. `NotVerified` for embedded content, off
/// macOS, a swapped object, a spawn failure or any verification failure;
/// `Skipped` when the byte allowance can't cover the tool (§5.2, #305).
pub(super) fn apple_own_check(ctx: &ScanContext) -> AnchorCheck {
    if ctx.source != crate::context::ContentSource::File {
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
const STRICT_ANCHOR_FLAGS: &[&str] = &["--strict"];

/// Who signed every slice. `--ignore-resources`: a broken bundle seal must not
/// become "couldn't check". `--all-architectures`: fat binaries can mix signers.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // only the macOS spawns use it
const SIGNER_ANCHOR_FLAGS: &[&str] = &["--ignore-resources", "--all-architectures"];

/// Exit code of `codesign --verify --strict -R="anchor apple generic" <path>`;
/// `None` if it was killed by a signal or failed to spawn.
/// Runs `codesign --verify <flags> -R="anchor apple generic" <path>`.
#[cfg(target_os = "macos")]
fn run_anchor_verify(
    flags: &[&str],
    requirement: &str,
    path: &std::path::Path,
) -> Option<Captured> {
    let arg = process::path_arg(path);
    let mut args: Vec<&OsStr> = vec!["--verify".as_ref()];
    args.extend(flags.iter().map(OsStr::new));
    let requirement = format!("-R={requirement}");
    args.push(requirement.as_ref());
    args.push(arg.as_os_str());
    run_tool(CODESIGN, &args)
}

#[cfg(target_os = "macos")]
fn spawn_strict_anchor_check(path: &std::path::Path) -> Option<i32> {
    anchor_exit_code(run_anchor_verify(STRICT_ANCHOR_FLAGS, APPLE_GENERIC, path))
}

#[cfg(not(target_os = "macos"))]
fn spawn_strict_anchor_check(_path: &std::path::Path) -> Option<i32> {
    None
}

/// Exit code of `codesign --verify` with [`SIGNER_ANCHOR_FLAGS`] and the Apple
/// anchor requirement (`None` if killed by a signal), plus its stderr. `None`
/// if it failed to spawn.
#[cfg(target_os = "macos")]
fn spawn_signer_check(path: &std::path::Path) -> Option<(Option<i32>, String)> {
    signer_report(run_anchor_verify(SIGNER_ANCHOR_FLAGS, APPLE_GENERIC, path))
}

#[cfg(not(target_os = "macos"))]
fn spawn_signer_check(_path: &std::path::Path) -> Option<(Option<i32>, String)> {
    None
}

/// `Some(true)` notarized, `Some(false)` signed but not notarized, `None` for
/// any other `spctl` source (Apple System, Mac App Store, …) — notarization
/// isn't a meaningful concept for those, so this stays silent rather than
/// guessing (§10, §11.8).
fn notarization_from_source(source: &str) -> Option<bool> {
    match source {
        "Notarized Developer ID" => Some(true),
        // Older macOS reports plain "Developer ID" for accepted-but-unnotarized
        // assessments; newer macOS spells the rejected case out explicitly.
        "Developer ID" | "Unnotarized Developer ID" => Some(false),
        _ => None,
    }
}

/// Runs `spctl -a -t exec` and classifies its assessment with
/// `spctl_notarization`. The spawn is cached on `ctx` (§5.2) so notarization
/// rules sharing a scan don't each spawn their own `spctl`.
fn run_spctl_notarization(ctx: &ScanContext) -> Result<Option<bool>, RuleOutcome> {
    if !path_is_line_safe(&ctx.path) {
        return Err(RuleOutcome::NotApplicable);
    }
    let output = ctx
        .spctl_assessment(|| spawn_spctl_assess(&ctx.path).ok())
        .ok_or(RuleOutcome::NotApplicable)?;
    Ok(spctl_notarization(&output))
}

/// `notarization_from_source` of the assessment's `source=`, except that
/// `Some(true)` needs an `accepted` verdict: a rejected binary is never
/// trusted as notarized (#377).
fn spctl_notarization(output: &str) -> Option<bool> {
    let accepted = output
        .lines()
        .next()
        .is_some_and(|l| l.trim_end().ends_with(": accepted"));
    match parse_spctl_source(output).and_then(notarization_from_source) {
        Some(true) if !accepted => None,
        n => n,
    }
}

/// The `source=` value from `spctl -a -vv` output, if any. Only lines between
/// the verdict and the first `origin=` count: line 0 echoes the scanned path
/// (#31), and `origin=` echoes the certificate's name, which can hold
/// newlines and forge later lines (#377).
fn parse_spctl_source(output: &str) -> Option<&str> {
    output
        .lines()
        .skip(1)
        .take_while(|l| !l.trim_start().starts_with("origin="))
        .find_map(|l| l.trim().strip_prefix("source="))
}

#[cfg(target_os = "macos")]
fn spawn_spctl_assess(path: &std::path::Path) -> Result<String, RuleOutcome> {
    let arg = process::path_arg(path);
    // `spctl -a` writes its assessment (including `source=`) to stderr.
    let args: [&OsStr; 5] = [
        "-a".as_ref(),
        "-t".as_ref(),
        "exec".as_ref(),
        "-vv".as_ref(),
        arg.as_os_str(),
    ];
    stderr_report(run_tool(SPCTL, &args))
}

#[cfg(not(target_os = "macos"))]
fn spawn_spctl_assess(_path: &std::path::Path) -> Result<String, RuleOutcome> {
    Err(RuleOutcome::NotApplicable)
}

/// Runs `codesign -dv` and classifies the result. The classification logic
/// (`classify_dv`) is platform-independent and unit-tested directly; only the
/// process spawn is behind the platform gate. The spawn itself is cached on
/// `ctx` (§5.2) so the seven rules sharing a scan spawn `codesign` once, not
/// once each.
fn run_codesign_dv(ctx: &ScanContext) -> Result<DvStatus, RuleOutcome> {
    if !path_is_line_safe(&ctx.path) {
        return Err(RuleOutcome::NotApplicable);
    }
    let (success, stderr) = ctx
        .codesign_dv(|| spawn_codesign_dv(&ctx.path).ok())
        .ok_or(RuleOutcome::NotApplicable)?;
    classify_dv(success, &stderr)
}

/// Whether `codesign -dv` (memoized, shared with the signing rules) reads a
/// real signing identity. False for ad-hoc, unsigned, or an unreadable status.
pub(super) fn has_signing_identity(ctx: &ScanContext) -> bool {
    matches!(run_codesign_dv(ctx), Ok(DvStatus::Signed))
}

/// The sole `TeamIdentifier=` value of a `codesign -dv` report. `None` for
/// "not set", a malformed ID, or more than one such line (a forged echo, #31).
fn team_identifier(stderr: &str) -> Option<String> {
    let mut lines = stderr
        .lines()
        .filter_map(|l| l.trim().strip_prefix("TeamIdentifier="));
    let id = lines.next()?;
    let well_formed = id.len() == 10 && id.bytes().all(|b| b.is_ascii_alphanumeric());
    (lines.next().is_none() && well_formed).then(|| id.to_string())
}

/// Summary of a file's signing from reports the rules already cached on
/// `ctx`; never spawns a tool. `None` if `codesign -dv` did not run or did
/// not give a usable report. Without a cached signer check, a real
/// identity's Team ID is unknown.
pub(crate) fn signing_summary(ctx: &ScanContext) -> Option<SigningSummary> {
    let (success, stderr) = ctx.codesign_dv_cache.get()?.as_ref()?;
    let status = classify_dv(*success, stderr).ok()?;
    let check = match ctx.signer_check_cache.get() {
        Some(Some((code, stderr))) => classify_signer_check(*code, stderr).ok(),
        _ => None,
    };
    let flags = single_code_directory_line(stderr).and_then(code_directory_flags);
    let kind = match status {
        DvStatus::Unsigned => SigningKind::Unsigned,
        DvStatus::AdHocManual => SigningKind::AdHoc,
        DvStatus::AdHocLinkerSigned => SigningKind::LinkerSigned,
        DvStatus::Signed => match check {
            Some(SignerCheck::Unanchored) => SigningKind::SelfSigned,
            Some(SignerCheck::Invalid) => SigningKind::Invalid,
            _ => SigningKind::Signed,
        },
    };
    // Only an anchor check that passed vouches for the CodeDirectory's claim.
    let anchored = status == DvStatus::Signed && check == Some(SignerCheck::Anchored);
    Some(SigningSummary {
        kind,
        team_id: if anchored {
            team_identifier(stderr)
        } else {
            None
        },
        hardened: flags.is_some_and(|f| f & CS_RUNTIME != 0),
    })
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
