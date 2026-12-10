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
use crate::model::{MatchedSignal, SignalCategory};
#[cfg(target_os = "macos")]
use crate::process;
use crate::process::Captured;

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

/// Weight for a binary with no code signature: small and generic (§5.1).
const UNSIGNED_WEIGHT: i32 = 4;
const UNSIGNED_DESCRIPTION: &str = "binary is not code-signed";

pub struct UnsignedBinaryRule;

impl Default for UnsignedBinaryRule {
    fn default() -> Self {
        UnsignedBinaryRule
    }
}

impl Rule for UnsignedBinaryRule {
    fn id(&self) -> &'static str {
        "unsigned-binary"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::ProvenanceConcern
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        // Signing is a property of a file on disk; container-extracted content
        // has none, and its `ctx.path` is a label this crate invented.
        if !ctx.is_file_backed() {
            return Err(RuleOutcome::NotApplicable);
        }
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }

        // `codesign -dv` says "not signed at all" for anything it doesn't
        // recognize (text, tarball, `.pkg` — whose xar signature it can't
        // read), so gate on `ctx.macho()` first or the rule calls a README
        // an unsigned binary (§10/§11.8).
        if !ctx.macho().is_macho {
            return Ok(None);
        }

        if run_codesign_dv(ctx)? == DvStatus::Unsigned {
            Ok(Some(MatchedSignal {
                id: "unsigned-binary".to_string(),
                weight: UNSIGNED_WEIGHT,
                description: UNSIGNED_DESCRIPTION.to_string(),
                category: SignalCategory::ProvenanceConcern,
            }))
        } else {
            Ok(None) // signed (ad-hoc or real) — other rules' concern
        }
    }

    /// `ctx.macho()` is only consulted for the Mach-O gate; the verdict
    /// itself comes from `codesign` run on the whole file.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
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

/// Weight for a binary carrying a hand-applied ad-hoc signature — no real
/// identity, but not as bare as `unsigned-binary`'s "no signature at all".
const ADHOC_MANUAL_WEIGHT: i32 = 3;
const ADHOC_MANUAL_DESCRIPTION: &str =
    "binary carries a hand-applied ad-hoc signature (no identity)";

/// Notes a binary signed ad-hoc *by hand* (`codesign -s -`), as distinct
/// from the linker-applied ad-hoc signature every Apple Silicon binary
/// carries by default. The latter is scored nowhere — see `DvStatus`.
pub struct AdHocSignedRule;

impl Default for AdHocSignedRule {
    fn default() -> Self {
        AdHocSignedRule
    }
}

impl Rule for AdHocSignedRule {
    fn id(&self) -> &'static str {
        "adhoc-signed-binary"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::ProvenanceConcern
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if !ctx.is_file_backed() {
            return Err(RuleOutcome::NotApplicable);
        }
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        if !ctx.macho().is_macho {
            return Ok(None);
        }

        let native = run_codesign_dv(ctx)?;
        if !any_slice_is(ctx, native, DvStatus::AdHocManual) {
            return if has_unclassified_fat_slice(ctx, native) {
                Err(RuleOutcome::NotApplicable)
            } else {
                Ok(None)
            };
        }
        // One provenance signal per file: an unanchored finding replaces ad-hoc.
        if unanchored_fires(ctx, native) == Ok(true) {
            return Ok(None);
        }
        Ok(Some(MatchedSignal {
            id: "adhoc-signed-binary".to_string(),
            weight: ADHOC_MANUAL_WEIGHT,
            description: ADHOC_MANUAL_DESCRIPTION.to_string(),
            category: SignalCategory::ProvenanceConcern,
        }))
    }

    /// `codesign` reads the whole file, and `ctx.macho()` reads each slice
    /// from the file by offset, not from the held prefix.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}

/// Weight for a signature that does not chain to an Apple anchor. Corroboration-only (§5.1, §5.2).
const UNANCHORED_IDENTITY_WEIGHT: i32 = 5;

/// Notes a signature in any slice that does not chain to an Apple anchor.
/// Runs only when some slice carries a real (non-ad-hoc) identity.
pub struct UnanchoredIdentityRule;

impl Default for UnanchoredIdentityRule {
    fn default() -> Self {
        UnanchoredIdentityRule
    }
}

impl Rule for UnanchoredIdentityRule {
    fn id(&self) -> &'static str {
        "unanchored-signing-identity"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::ProvenanceConcern
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if !ctx.is_file_backed() {
            return Err(RuleOutcome::NotApplicable);
        }
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        if !ctx.macho().is_macho {
            return Ok(None);
        }
        let native = run_codesign_dv(ctx)?;
        if !unanchored_fires(ctx, native)? {
            return Ok(None);
        }
        Ok(Some(MatchedSignal {
            id: "unanchored-signing-identity".to_string(),
            weight: UNANCHORED_IDENTITY_WEIGHT,
            description:
                "binary carries a signature that does not chain to an Apple anchor (self-signed, private CA, or a mixed-signer slice)"
                    .to_string(),
            category: SignalCategory::ProvenanceConcern,
        }))
    }

    /// As for `AdHocSignedRule`.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}

/// Weight for a signature that fails verification. Corroboration-only (§5.1, §5.2).
const INVALID_SIGNATURE_WEIGHT: i32 = 5;

/// Notes a binary that carries a signature (ad-hoc or real) that fails
/// verification in some slice: code patched after signing, or a corrupt
/// signature blob.
pub struct InvalidSignatureRule;

impl Default for InvalidSignatureRule {
    fn default() -> Self {
        InvalidSignatureRule
    }
}

impl Rule for InvalidSignatureRule {
    fn id(&self) -> &'static str {
        "invalid-code-signature"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::ProvenanceConcern
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if !ctx.is_file_backed() {
            return Err(RuleOutcome::NotApplicable);
        }
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        if !ctx.macho().is_macho {
            return Ok(None);
        }
        if run_codesign_dv(ctx)? == DvStatus::Unsigned {
            return Ok(None);
        }

        match run_signer_check(ctx)? {
            SignerCheck::Invalid => Ok(Some(MatchedSignal {
                id: "invalid-code-signature".to_string(),
                weight: INVALID_SIGNATURE_WEIGHT,
                description:
                    "binary's code signature does not verify (modified after signing, corrupt, or its certificate chain is not trusted)"
                        .to_string(),
                category: SignalCategory::ProvenanceConcern,
            })),
            SignerCheck::Anchored | SignerCheck::Unanchored => Ok(None),
            // A universal build often leaves one slice unsigned. With one
            // signed slice, the native one (`-dv` saw it), `codesign` reports
            // that slice's failure ahead of the unsigned one; with more, it
            // may stop before checking them all.
            SignerCheck::UnsignedSlice if is_one_signed_slice_beside_unsigned(ctx) => Ok(None),
            SignerCheck::UnsignedSlice => Err(RuleOutcome::NotApplicable),
        }
    }

    /// As for `AdHocSignedRule`.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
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

/// Weight for a revoked code-signing certificate. Apple revokes Developer ID
/// certs almost exclusively in response to confirmed abuse, so — unlike a
/// bare `unsigned-binary` — this is a narrow, high-specificity signal (§5.1)
/// rather than a broad "trust me less" category. Alone it reaches Notify,
/// never quarantine (#452).
const REVOKED_CERT_WEIGHT: i32 = 15;
const _: () = assert!(
    REVOKED_CERT_WEIGHT >= crate::scan::MEDIUM_SCORE_THRESHOLD
        && REVOKED_CERT_WEIGHT < crate::scan::HIGH_SCORE_THRESHOLD,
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
        if crate::xar::has_xar_magic(content) {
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

fn revoked_signal(description: &str) -> MatchedSignal {
    MatchedSignal {
        id: "revoked-code-signature".to_string(),
        weight: REVOKED_CERT_WEIGHT,
        description: description.to_string(),
        category: SignalCategory::TrustReduction,
    }
}

/// True iff `content` parses completely as a xar with no plausible
/// signature, so there is no certificate to revoke and no spawn is needed.
/// Any doubt (unparsed, incomplete, signature present) is `false`.
fn pkg_is_unsigned(ctx: &ScanContext, content: &[u8]) -> bool {
    let Some(archive) =
        super::package::parse_within(ctx, content, &crate::xar::XarLimits::default())
    else {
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

/// Weight for a real-identity-signed binary that hasn't been notarized.
/// Small — plenty of legitimate CLI tools and direct-distribution software
/// (most of the Homebrew/Rust/Go corpus §12 tests against) never goes
/// through notarization at all.
const UNNOTARIZED_WEIGHT: i32 = 2;

/// Negative: notarization is a *contributing* negative signal (§5.2), not an
/// automatic benign override, so it nudges the score down rather than
/// zeroing or capping it.
const NOTARIZED_WEIGHT: i32 = -3;

/// Notes a real-identity-signed binary that has not been notarized by Apple.
pub struct UnnotarizedSignedRule;

impl Default for UnnotarizedSignedRule {
    fn default() -> Self {
        UnnotarizedSignedRule
    }
}

impl Rule for UnnotarizedSignedRule {
    fn id(&self) -> &'static str {
        "signed-not-notarized"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::ProvenanceConcern
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if !ctx.is_file_backed() {
            return Err(RuleOutcome::NotApplicable);
        }
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        if !ctx.macho().is_macho {
            return Ok(None);
        }
        // Notarization presupposes a real identity to submit for notarization.
        if run_codesign_dv(ctx)? != DvStatus::Signed {
            return Ok(None);
        }

        match run_spctl_notarization(ctx)? {
            Some(false) => Ok(Some(MatchedSignal {
                id: "signed-not-notarized".to_string(),
                weight: UNNOTARIZED_WEIGHT,
                description: "binary is signed but has not been notarized by Apple".to_string(),
                category: SignalCategory::ProvenanceConcern,
            })),
            _ => Ok(None),
        }
    }

    /// Same as `UnsignedBinaryRule`: `ctx.macho()` only gates.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
}

/// Notes a binary that Apple has notarized — a contributing negative signal
/// (§5.2), not an automatic benign override, so a notarized binary exhibiting
/// otherwise-suspicious behavior is still scoreable.
pub struct NotarizedRule;

impl Default for NotarizedRule {
    fn default() -> Self {
        NotarizedRule
    }
}

impl Rule for NotarizedRule {
    fn id(&self) -> &'static str {
        "notarized-binary"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::Informational
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if !ctx.is_file_backed() {
            return Err(RuleOutcome::NotApplicable);
        }
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        if !ctx.macho().is_macho {
            return Ok(None);
        }
        if run_codesign_dv(ctx)? != DvStatus::Signed {
            return Ok(None);
        }

        match run_spctl_notarization(ctx)? {
            Some(true) => Ok(Some(MatchedSignal {
                id: "notarized-binary".to_string(),
                weight: NOTARIZED_WEIGHT,
                description: "binary is signed and notarized by Apple".to_string(),
                category: SignalCategory::Informational,
            })),
            _ => Ok(None),
        }
    }

    /// Same as `UnsignedBinaryRule`: `ctx.macho()` only gates.
    fn covers_truncation(&self, _ctx: &ScanContext) -> bool {
        true
    }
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
mod tests {
    use super::*;
    use crate::context::ScanContext;
    use std::path::PathBuf;

    fn dv(flags: &str, team: &str) -> String {
        format!(
            "Executable=/x\nCodeDirectory v=20500 size=1 flags={flags} hashes=1\nTeamIdentifier={team}\n"
        )
    }

    #[test]
    fn team_identifier_is_one_well_formed_line() {
        let ok = dv("0x10000(runtime)", "ABCDE12345");
        assert_eq!(team_identifier(&ok).as_deref(), Some("ABCDE12345"));
        assert_eq!(team_identifier(&dv("0x0(none)", "not set")), None);
        let forged = format!("{ok}TeamIdentifier=ZZZZZ99999\n");
        assert_eq!(team_identifier(&forged), None);
    }

    #[test]
    fn summary_reads_cached_report_only() {
        let c = ctx("a", b"x");
        assert_eq!(signing_summary(&c), None);
        let report = dv("0x10000(runtime)", "ABCDE12345");
        c.codesign_dv_cache.set(Some((true, report))).unwrap();
        c.signer_check_cache
            .set(Some((Some(0), String::new())))
            .unwrap();
        let s = signing_summary(&c).unwrap();
        assert_eq!(s.kind, SigningKind::Signed);
        assert_eq!(s.team_id.as_deref(), Some("ABCDE12345"));
        assert!(s.hardened);

        let c = ctx("b", b"x");
        c.codesign_dv_cache
            .set(Some((true, dv("0x2(adhoc)", "not set"))))
            .unwrap();
        let s = signing_summary(&c).unwrap();
        assert_eq!(s.kind, SigningKind::AdHoc);
        assert!(!s.hardened);

        let c = ctx("c", b"x");
        c.codesign_dv_cache
            .set(Some((true, dv("0x0(none)", "not set"))))
            .unwrap();
        c.signer_check_cache
            .set(Some((Some(3), String::new())))
            .unwrap();
        assert_eq!(signing_summary(&c).unwrap().kind, SigningKind::SelfSigned);
    }

    /// A Team ID is trusted only after the anchor check passed (#378): a
    /// broken self-signed signature exits 1, not 3.
    #[test]
    fn broken_signature_team_untrusted() {
        let c = ctx("s1", b"x");
        c.codesign_dv_cache
            .set(Some((true, dv("0x0(none)", "MXGJJ98X76"))))
            .unwrap();
        let verify = "/x/B.app/Contents/MacOS/B: invalid Info.plist (plist or signature have been modified)\nIn architecture: arm64\n";
        c.signer_check_cache
            .set(Some((Some(1), verify.to_string())))
            .unwrap();
        let s = signing_summary(&c).unwrap();
        assert_eq!(s.kind, SigningKind::Invalid);
        assert_eq!(s.team_id, None);
    }

    /// An unsigned slice, an unclassified failure, or no signer check at all
    /// leaves the Team ID unknown (#378).
    #[test]
    fn unchecked_anchor_team_unknown() {
        let unsigned = "/x/B: code object is not signed at all\n".to_string();
        for check in [
            None,
            Some((Some(1), unsigned)),
            Some((Some(2), String::new())),
        ] {
            let c = ctx("s2", b"x");
            c.codesign_dv_cache
                .set(Some((true, dv("0x0(none)", "MXGJJ98X76"))))
                .unwrap();
            if let Some(check) = check {
                c.signer_check_cache.set(Some(check)).unwrap();
            }
            let s = signing_summary(&c).unwrap();
            assert_eq!((s.kind, s.team_id), (SigningKind::Signed, None));
        }
    }

    /// A skipped anchor check is unknown, not "not verified": the rule keeps
    /// its undemoted weight but is marked incomplete (§11.12, #104).
    #[test]
    fn a_skipped_anchor_check_marks_the_rule_incomplete() {
        let path = crate::test_support::write_temp_file("anchor-skip", &[7u8; 1000]);
        let ctx = ScanContext::load_if(&path, 1500, |_| true).unwrap();
        let _ = std::fs::remove_file(&path);
        // A warm cache must not bypass the allowance check (#106).
        ctx.strict_anchor_cache.set(Some(0)).unwrap();
        assert_eq!(apple_anchor_check(&ctx), AnchorCheck::Skipped);
        assert!(!verifies_apple_anchor(&ctx, "some-rule"));
        assert!(ctx.marked_incomplete("some-rule"));
        assert!(ctx.allowance_hit());

        let embedded = ScanContext::from_embedded_bytes("x!y", vec![1], false);
        assert!(!verifies_apple_anchor(&embedded, "some-rule"));
        assert!(!embedded.marked_incomplete("some-rule"));
    }

    fn ctx(name: &str, body: &[u8]) -> ScanContext {
        ScanContext {
            path: PathBuf::from(name),
            content: Some(body.to_vec()),
            file_len: Some(body.len() as u64),
            ..Default::default()
        }
    }

    fn truncated_ctx(name: &str, body: &[u8]) -> ScanContext {
        ScanContext {
            truncated: true,
            ..ctx(name, body)
        }
    }

    /// All seven rules' verdicts come from `codesign`/`spctl` on the whole
    /// file, not the truncated prefix — see the module-level doc comments.
    #[test]
    fn all_codesign_rules_cover_truncation_on_a_truncated_macho_context() {
        let c = truncated_ctx("app", b"\xfe\xed\xfa\xcf");
        assert!(UnsignedBinaryRule.covers_truncation(&c));
        assert!(AdHocSignedRule.covers_truncation(&c));
        assert!(UnanchoredIdentityRule.covers_truncation(&c));
        assert!(InvalidSignatureRule.covers_truncation(&c));
        assert!(RevokedSignatureRule.covers_truncation(&c));
        assert!(UnnotarizedSignedRule.covers_truncation(&c));
        assert!(NotarizedRule.covers_truncation(&c));
    }

    /// Without the Mach-O gate this rule fired on every non-binary file
    /// scanned, adding a permanent +4.
    #[test]
    fn things_that_are_not_code_objects_are_not_unsigned_binaries() {
        let cases: [(&str, &[u8]); 5] = [
            ("readme.txt", b"just some notes\n"),
            ("build.sh", b"#!/bin/sh\ncargo build\n"),
            ("archive.tar.gz", b"\x1f\x8b\x08\x00\x00\x00\x00\x00"),
            ("installer.pkg", b"xar!\x00\x1c\x00\x01"),
            ("empty", b""),
        ];
        for (name, body) in cases {
            assert!(
                matches!(UnsignedBinaryRule.evaluate(&ctx(name, body)), Ok(None)),
                "{name} is not a code object and must not be reported as an unsigned binary"
            );
        }
    }

    /// A >8 MiB file with a `CAFEBABE` header whose sole arch-table entry
    /// points past the 8 MiB prefix at bytes that aren't a thin Mach-O
    /// magic: `ctx.macho()` reads the real offset and correctly says this
    /// isn't Mach-O, so none of the seven rules should even ask `codesign`
    /// (§5.2, #45).
    #[test]
    fn codesign_rules_do_not_treat_an_out_of_bounds_fat_offset_as_macho() {
        use crate::context::MAX_CONTENT_BYTES;
        use crate::test_support::{sparse_temp_file, write_at};

        let total_len = MAX_CONTENT_BYTES as u64 + 4096;
        let path = sparse_temp_file("codesign-oob-fat-offset", total_len);

        let bogus_offset = (MAX_CONTENT_BYTES + 2048) as u32;
        let mut header = Vec::new();
        header.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        header.extend_from_slice(&1u32.to_be_bytes()); // nfat_arch = 1
        header.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
        header.extend_from_slice(&0u32.to_be_bytes()); // cpusubtype
        header.extend_from_slice(&bogus_offset.to_be_bytes()); // offset
        header.extend_from_slice(&4096u32.to_be_bytes()); // size
        header.extend_from_slice(&0u32.to_be_bytes()); // align
        write_at(&path, 0, &header);
        write_at(&path, bogus_offset as u64, b"not a mach-o slice at all");

        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);
        assert!(
            !ctx.macho().is_macho,
            "the arch table's offset, read for real, doesn't point at a thin magic"
        );

        assert!(matches!(UnsignedBinaryRule.evaluate(&ctx), Ok(None)));
        assert!(matches!(AdHocSignedRule.evaluate(&ctx), Ok(None)));
        assert!(matches!(UnanchoredIdentityRule.evaluate(&ctx), Ok(None)));
        assert!(matches!(InvalidSignatureRule.evaluate(&ctx), Ok(None)));
        assert!(matches!(RevokedSignatureRule.evaluate(&ctx), Ok(None)));
        assert!(matches!(UnnotarizedSignedRule.evaluate(&ctx), Ok(None)));
        assert!(matches!(NotarizedRule.evaluate(&ctx), Ok(None)));

        let _ = std::fs::remove_file(&path);
    }

    /// Content lifted out of a container has no file to ask about.
    #[test]
    fn embedded_content_is_not_applicable() {
        let c = ScanContext::from_embedded_bytes(
            "installer.pkg!Scripts/preinstall",
            b"#!/bin/sh\nexit 0\n".to_vec(),
            false,
        );
        assert!(matches!(
            UnsignedBinaryRule.evaluate(&c),
            Err(RuleOutcome::NotApplicable)
        ));
        assert!(matches!(
            UnanchoredIdentityRule.evaluate(&c),
            Err(RuleOutcome::NotApplicable)
        ));
        assert!(matches!(
            InvalidSignatureRule.evaluate(&c),
            Err(RuleOutcome::NotApplicable)
        ));
    }

    #[test]
    fn classify_dv_unsigned() {
        let stderr = "/tmp/x: code object is not signed at all\n";
        assert_eq!(classify_dv(false, stderr), Ok(DvStatus::Unsigned));
    }

    #[test]
    fn classify_dv_other_failure_is_not_applicable() {
        let stderr = "codesign: /tmp/x: no such file\n";
        assert_eq!(classify_dv(false, stderr), Err(RuleOutcome::NotApplicable));
    }

    #[test]
    fn classify_dv_real_identity() {
        let stderr = "Executable=/tmp/x\n\
             CodeDirectory v=20400 size=... flags=0x10000(runtime) hashes=...\n\
             Authority=Developer ID Application: Example Corp (TEAMID1234)\n\
             Authority=Developer ID Certification Authority\n\
             Authority=Apple Root CA\n";
        assert_eq!(classify_dv(true, stderr), Ok(DvStatus::Signed));
    }

    #[test]
    fn classify_dv_manual_adhoc() {
        // `codesign -s -` after the fact: no linker-signed flag.
        let stderr = "Executable=/tmp/x\n\
             CodeDirectory v=20400 size=... flags=0x2(adhoc) hashes=...\n\
             Signature=adhoc\n";
        assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocManual));
    }

    /// Same gate as `unsigned-binary` — a non-code-object is never ad-hoc.
    #[test]
    fn things_that_are_not_code_objects_are_not_adhoc_signed() {
        assert!(matches!(
            AdHocSignedRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
            Ok(None)
        ));
    }

    #[test]
    fn things_that_are_not_code_objects_are_not_unanchored() {
        assert!(matches!(
            UnanchoredIdentityRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
            Ok(None)
        ));
    }

    /// The two anchor checks ask different questions; don't unify the flags.
    #[test]
    fn anchor_flag_sets_differ_as_intended() {
        assert!(STRICT_ANCHOR_FLAGS.contains(&"--strict"));
        assert!(SIGNER_ANCHOR_FLAGS.contains(&"--ignore-resources"));
        assert!(SIGNER_ANCHOR_FLAGS.contains(&"--all-architectures"));
        assert!(!SIGNER_ANCHOR_FLAGS.contains(&"--strict"));
    }

    #[test]
    fn classify_signer_check_maps_codesign_exit_codes() {
        assert_eq!(
            classify_signer_check(Some(0), ""),
            Ok(SignerCheck::Anchored)
        );
        let unmet = "test-requirement: code failed to satisfy specified code requirement(s)\n";
        assert_eq!(
            classify_signer_check(Some(3), unmet),
            Ok(SignerCheck::Unanchored)
        );
        let modified = "/tmp/x: invalid signature (code or signature have been modified)\nIn architecture: arm64\n";
        assert_eq!(
            classify_signer_check(Some(1), modified),
            Ok(SignerCheck::Invalid)
        );
        // A broken-signature message only counts on a verification failure.
        for code in [Some(2), Some(127), None] {
            assert_eq!(
                classify_signer_check(code, modified),
                Err(RuleOutcome::NotApplicable)
            );
        }
    }

    #[test]
    fn every_known_diagnostic_is_a_broken_signature() {
        for diag in BROKEN_SIGNATURE_DIAGNOSTICS {
            assert!(
                indicates_broken_signature(&format!("/a/b: {diag}\n")),
                "{diag}"
            );
            assert!(indicates_broken_signature(&format!("{diag}\n")), "{diag}");
        }
    }

    /// Tool failures and other exit-1 causes stay "couldn't check" (§11.8).
    #[test]
    fn other_verify_failures_are_not_a_broken_signature() {
        for stderr in [
            "/a/b: An internal error has occurred.\n",
            "/a/b: errSecInternalComponent\nIn architecture: arm64\n",
            "/a/b: CSSMERR_TP_CERT_REVOKED\n",
            "",
        ] {
            assert!(!indicates_broken_signature(stderr), "{stderr:?}");
            assert_eq!(
                classify_signer_check(Some(1), stderr),
                Err(RuleOutcome::NotApplicable)
            );
        }
    }

    /// A broken signature outranks an unsigned slice in the same report.
    #[test]
    fn classify_signer_check_separates_an_unsigned_slice() {
        let unsigned = "/a/b: code object is not signed at all\n";
        assert!(!indicates_broken_signature(unsigned));
        assert_eq!(
            classify_signer_check(Some(1), unsigned),
            Ok(SignerCheck::UnsignedSlice)
        );
        let both = "/a/b: code object is not signed at all\n/a/b: invalid signature (code or signature have been modified)\n";
        assert_eq!(
            classify_signer_check(Some(1), both),
            Ok(SignerCheck::Invalid)
        );
    }

    /// The diagnostic must be the whole tail after `: `, not a suffix of a word.
    #[test]
    fn a_diagnostic_glued_to_other_text_does_not_match() {
        assert!(!indicates_broken_signature("/a/bXCSSMERR_TP_NOT_TRUSTED\n"));
        assert!(!indicates_broken_signature(
            "/a/b: CSSMERR_TP_NOT_TRUSTED (and more)\n"
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn invalid_signature_fires_on_broken_signatures_only() {
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
        for name in [
            "suspicious/macho_adhoc_modified_after_signing",
            "suspicious/macho_self_signed_corrupt_cms",
            "suspicious/macho_self_signed_corrupt_cms_header",
        ] {
            let signal = InvalidSignatureRule
                .evaluate(&ScanContext::load(&fixtures.join(name)))
                .expect("evaluates")
                .unwrap_or_else(|| panic!("{name} fires"));
            assert_eq!(signal.id, "invalid-code-signature");
            assert_eq!(signal.weight, 5);
        }
        for name in [
            "suspicious/macho_self_signed_identity",
            "benign/tiny_hello_arm64",
            "benign/macho_universal_unsigned_x86_slice",
        ] {
            assert!(
                matches!(
                    InvalidSignatureRule.evaluate(&ScanContext::load(&fixtures.join(name))),
                    Ok(None)
                ),
                "{name}"
            );
        }
        // The corrupt self-signed blob is scored here, not as unanchored.
        assert!(matches!(
            UnanchoredIdentityRule.evaluate(&ScanContext::load(
                &fixtures.join("suspicious/macho_self_signed_corrupt_cms")
            )),
            Ok(None)
        ));
    }

    /// `codesign -dv` sees only the native (ad-hoc) slice; the self-signed
    /// x86_64 slice must still reach the anchor check, and win over ad-hoc.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_self_signed_non_native_slice_is_scored_as_unanchored() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/suspicious/macho_fat_adhoc_native_self_signed_slice");
        let ctx = ScanContext::load(&path);
        let signal = UnanchoredIdentityRule
            .evaluate(&ctx)
            .expect("evaluates")
            .expect("self-signed slice fires");
        assert_eq!(signal.id, "unanchored-signing-identity");
        assert!(matches!(AdHocSignedRule.evaluate(&ctx), Ok(None)));
    }

    #[test]
    fn slice_status_reads_codedirectory_facts() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/benign/tiny_hello_arm64");
        let mut image = ScanContext::load(&path).macho().images[0].clone();
        image.has_code_signature = false;
        image.code_directory_flags = None;
        image.has_cms_signature = false;
        assert_eq!(slice_status(&image), Some(DvStatus::Unsigned));
        image.has_code_signature = true;
        assert_eq!(slice_status(&image), None);
        image.code_directory_flags = Some(CS_ADHOC | CS_LINKER_SIGNED);
        assert_eq!(slice_status(&image), Some(DvStatus::AdHocLinkerSigned));
        image.code_directory_flags = Some(CS_ADHOC);
        assert_eq!(slice_status(&image), Some(DvStatus::AdHocManual));
        // An identity claim with no CMS blob behind it: `-dv` and the parser
        // disagree, so the slice is left unclassified.
        image.code_directory_flags = Some(0);
        assert_eq!(slice_status(&image), None);
        image.has_cms_signature = true;
        assert_eq!(slice_status(&image), Some(DvStatus::Signed));
    }

    /// "not signed at all" is trusted only with one signed slice beside the
    /// unsigned ones; with two, `codesign` may not have checked both.
    #[test]
    fn one_signed_slice_beside_unsigned_is_recognised() {
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
        let load = |name: &str| ScanContext::load(&fixtures.join(name));
        assert!(is_one_signed_slice_beside_unsigned(&load(
            "benign/macho_universal_unsigned_x86_slice"
        )));
        assert!(!is_one_signed_slice_beside_unsigned(&load(
            "suspicious/macho_fat_adhoc_native_self_signed_slice"
        )));
        assert!(!is_one_signed_slice_beside_unsigned(&load(
            "benign/tiny_hello_arm64"
        )));
    }

    /// A fat slice the parser couldn't walk leaves the per-slice rules unsure.
    #[test]
    fn a_skipped_fat_slice_is_unclassified() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/suspicious/macho_fat_malformed_slice");
        let fat = ScanContext::load(&path);
        assert!(fat.macho().skipped_slices > 0);
        assert!(has_unclassified_fat_slice(&fat, DvStatus::AdHocManual));
        assert!(!has_unclassified_fat_slice(&fat, DvStatus::Unsigned));
        let thin = ScanContext::load(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures/benign/tiny_hello_arm64"),
        );
        assert!(!has_unclassified_fat_slice(
            &thin,
            DvStatus::AdHocLinkerSigned
        ));
        // A thin file the parser couldn't walk also reports a skipped slice.
        let unwalkable = ctx("thin", &[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]);
        assert!(unwalkable.macho().skipped_slices > 0);
        assert!(!has_unclassified_fat_slice(
            &unwalkable,
            DvStatus::AdHocManual
        ));
    }

    #[test]
    fn things_that_are_not_code_objects_have_no_invalid_signature() {
        assert!(matches!(
            InvalidSignatureRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
            Ok(None)
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn unanchored_identity_fires_only_on_a_self_signed_binary() {
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
        let signal = UnanchoredIdentityRule
            .evaluate(&ScanContext::load(
                &fixtures.join("suspicious/macho_self_signed_identity"),
            ))
            .expect("evaluates")
            .expect("self-signed fixture fires");
        assert_eq!(signal.id, "unanchored-signing-identity");
        assert_eq!(signal.weight, 5);

        let linker_signed = ScanContext::load(&fixtures.join("benign/tiny_hello_arm64"));
        assert!(matches!(
            UnanchoredIdentityRule.evaluate(&linker_signed),
            Ok(None)
        ));

        let ls = std::path::Path::new("/bin/ls");
        if ls.exists() {
            assert!(matches!(
                UnanchoredIdentityRule.evaluate(&ScanContext::load(ls)),
                Ok(None)
            ));
        }
    }

    #[test]
    fn things_that_are_not_code_objects_are_not_revoked() {
        assert!(matches!(
            RevokedSignatureRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
            Ok(None)
        ));
    }

    #[test]
    fn indicates_revocation_matches_the_real_error_constant() {
        assert!(indicates_revocation(
            "test-binary: CSSMERR_TP_CERT_REVOKED\n"
        ));
    }

    #[test]
    fn indicates_revocation_is_false_for_a_clean_verify() {
        assert!(!indicates_revocation(
            "test-binary: valid on disk\ntest-binary: satisfies its Designated Requirement\n"
        ));
    }

    /// A verify failure for an unrelated reason (tampered resource, broken
    /// seal, …) is not this rule's claim to make — don't say "revoked".
    #[test]
    fn indicates_revocation_is_false_for_an_unrelated_verify_failure() {
        assert!(!indicates_revocation(
            "test-binary: a sealed resource is missing or invalid\n"
        ));
    }

    /// Regression for #30: `codesign` prefixes every line with the scanned
    /// path, so a path containing "revoked" must not itself trigger a match.
    #[test]
    fn indicates_revocation_is_false_for_a_path_containing_the_word() {
        assert!(!indicates_revocation(
            "/Users/x/unrevoked-tools/tool: valid on disk\n\
             /Users/x/unrevoked-tools/tool: satisfies its Designated Requirement\n"
        ));
    }

    /// A `--deep` nested path can also contain the word without the binary
    /// actually being revoked.
    #[test]
    fn indicates_revocation_is_false_for_a_deep_nested_path_containing_the_word() {
        assert!(!indicates_revocation(
            "/Applications/App.app/Contents/Frameworks/Revoked.framework: \
             a sealed resource is missing or invalid\n"
        ));
    }

    /// Regression for #30's follow-up: `--deep --strict -v` emits
    /// `--prepared:`/`--validated:` progress lines for each nested code path
    /// it walks. Colons are legal on APFS, so a component literally named
    /// `helper: CSSMERR_TP_CERT_REVOKED` makes such a line end with the exact
    /// error constant on a validly signed bundle — those lines must be
    /// ignored, not just path-prefix lines in general.
    #[test]
    fn indicates_revocation_is_false_for_deep_progress_lines_ending_in_the_constant() {
        assert!(!indicates_revocation(
            "--prepared:/A.app/Contents/MacOS/helper: CSSMERR_TP_CERT_REVOKED\n\
             --validated:/A.app/Contents/MacOS/helper: CSSMERR_TP_CERT_REVOKED\n\
             /A.app: valid on disk\n"
        ));
    }

    #[test]
    fn things_that_are_not_code_objects_are_not_scored_for_notarization() {
        assert!(matches!(
            UnnotarizedSignedRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
            Ok(None)
        ));
        assert!(matches!(
            NotarizedRule.evaluate(&ctx("readme.txt", b"just some notes\n")),
            Ok(None)
        ));
    }

    #[test]
    fn parse_spctl_source_reads_the_source_line() {
        let out = "/tmp/App.app: accepted\n\
             source=Notarized Developer ID\n\
             origin=Developer ID Application: Example Corp (TEAMID1234)\n";
        assert_eq!(parse_spctl_source(out), Some("Notarized Developer ID"));
    }

    #[test]
    fn parse_spctl_source_is_none_without_a_source_line() {
        assert_eq!(parse_spctl_source("/tmp/x: rejected\n"), None);
    }

    /// A certificate name holding a newline makes `origin=` print a forged
    /// `source=` line after it (#377).
    #[test]
    fn cn_forges_notarized() {
        let out = "/tmp/x: rejected\norigin=Forge\nsource=Notarized Developer ID\n";
        assert_eq!(parse_spctl_source(out), None);
        assert_eq!(spctl_notarization(out), None);
    }

    #[test]
    fn rejected_never_notarized() {
        let out = "/tmp/x: rejected\nsource=Notarized Developer ID\norigin=X\n";
        assert_eq!(spctl_notarization(out), None);
        let out = "/tmp/x: rejected\nsource=Unnotarized Developer ID\norigin=X\n";
        assert_eq!(spctl_notarization(out), Some(false));
        let out = "/tmp/x: accepted\nsource=Notarized Developer ID\norigin=X\n";
        assert_eq!(spctl_notarization(out), Some(true));
    }

    #[test]
    fn notarization_from_source_classifies_known_sources() {
        assert_eq!(
            notarization_from_source("Notarized Developer ID"),
            Some(true)
        );
        assert_eq!(notarization_from_source("Developer ID"), Some(false));
        assert_eq!(
            notarization_from_source("Unnotarized Developer ID"),
            Some(false)
        );
    }

    /// Apple System and Mac App Store binaries aren't a "signed but not
    /// notarized" case — the concept doesn't apply, so stay silent.
    #[test]
    fn notarization_from_source_is_none_for_apple_and_app_store_sources() {
        assert_eq!(notarization_from_source("Apple System"), None);
        assert_eq!(notarization_from_source("Mac App Store"), None);
    }

    #[test]
    fn classify_dv_linker_signed_adhoc() {
        // Every Apple Silicon binary looks like this out of the linker —
        // must not be conflated with a hand-applied ad-hoc signature.
        let stderr = "Executable=/tmp/x\n\
             CodeDirectory v=20400 size=... flags=0x20002(adhoc,linker-signed) hashes=...\n\
             Signature=adhoc\n";
        assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocLinkerSigned));
    }

    #[test]
    fn is_linker_signed_matches_the_named_form() {
        assert!(is_linker_signed(
            "CodeDirectory v=20400 size=... flags=0x20002(adhoc,linker-signed) hashes=877+0"
        ));
    }

    /// A `codesign` that renders flags numerically, without the
    /// `(...,linker-signed)` text suffix, must still be recognized — this is
    /// the case the old text-only `.contains("linker-signed")` check missed.
    #[test]
    fn classify_dv_linker_signed_from_numeric_flags_only() {
        let stderr = "Executable=/tmp/x\n\
             CodeDirectory v=20400 size=... flags=0x20002 hashes=...\n\
             Signature=adhoc\n";
        assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocLinkerSigned));
    }

    #[test]
    fn classify_dv_manual_adhoc_from_numeric_flags_only() {
        let stderr = "Executable=/tmp/x\n\
             CodeDirectory v=20400 size=... flags=0x2 hashes=...\n\
             Signature=adhoc\n";
        assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocManual));
    }

    #[test]
    fn is_linker_signed_is_false_without_the_bit_or_the_text() {
        assert!(!is_linker_signed(
            "CodeDirectory v=20400 size=... flags=0x2(adhoc) hashes=877+0"
        ));
        assert!(!is_linker_signed(
            "CodeDirectory v=20400 size=... flags=0x2 hashes=877+0"
        ));
    }

    #[test]
    fn is_linker_signed_falls_back_to_text_when_flags_token_is_malformed() {
        assert!(is_linker_signed(
            "CodeDirectory v=20400 size=... flags=0xZZ(adhoc,linker-signed)"
        ));
    }

    #[test]
    fn is_linker_signed_is_false_when_flags_token_is_absent() {
        assert!(!is_linker_signed("CodeDirectory v=20400 size=1 hashes=0+0"));
    }

    /// Regression for #31: a signer-chosen field that embeds a newline (e.g.
    /// `codesign -i`'s identifier) can echo a second line shaped like the real
    /// `CodeDirectory` line — the point of the exactly-one check, not just its
    /// presence.
    #[test]
    fn single_code_directory_line_is_none_when_there_are_two() {
        let stderr = "Executable=/path/bin\n\
             Identifier=x\n\
             CodeDirectory v=20400 size=1 flags=0x20002(adhoc,linker-signed) hashes=1+1\n\
             Format=Mach-O thin (arm64)\n\
             CodeDirectory v=20400 size=293 flags=0x2(adhoc) hashes=2+2 location=embedded\n\
             Signature=adhoc\n";
        assert_eq!(single_code_directory_line(stderr), None);
    }

    /// No `CodeDirectory` line at all (e.g. a truncated/odd `codesign`
    /// output, or forged text that never actually starts a line with the
    /// literal prefix) must not fall back to scanning the whole blob for it.
    #[test]
    fn single_code_directory_line_is_none_without_a_codedirectory_line() {
        assert_eq!(
            single_code_directory_line(
                "Executable=/tmp/flags=0x20002(adhoc,linker-signed)\nSignature=adhoc\n"
            ),
            None
        );
    }

    /// The exact identifier-injection repro from #31's follow-up review: a
    /// crafted `-i` value forges a second `CodeDirectory `-prefixed line
    /// ahead of the real one, so the count is 2, not 1 — `classify_dv` must
    /// refuse to guess which one is real rather than trusting the first.
    #[test]
    fn classify_dv_is_not_applicable_when_a_codedirectory_line_is_forged() {
        let stderr = "Executable=/path/bin\n\
             Identifier=x\n\
             CodeDirectory v=20400 size=1 flags=0x20002(adhoc,linker-signed) hashes=1+1\n\
             Format=Mach-O thin (arm64)\n\
             CodeDirectory v=20400 size=293 flags=0x2(adhoc) hashes=2+2 location=embedded\n\
             Signature=adhoc\n";
        assert_eq!(classify_dv(true, stderr), Err(RuleOutcome::NotApplicable));
    }

    /// An injected bare `Signature=adhoc` line must not override a real,
    /// single `CodeDirectory` line's flags — once those parse, the
    /// `Signature=` line is never consulted (#31).
    #[test]
    fn classify_dv_ignores_an_injected_signature_adhoc_line_when_flags_parse() {
        let stderr = "Executable=/tmp/x\n\
             Identifier=x\n\
             Signature=adhoc\n\
             CodeDirectory v=20400 size=... flags=0x10000(runtime) hashes=...\n\
             Authority=Developer ID Application: Example Corp (TEAMID1234)\n\
             Authority=Developer ID Certification Authority\n\
             Authority=Apple Root CA\n";
        assert_eq!(classify_dv(true, stderr), Ok(DvStatus::Signed));
    }

    #[test]
    fn pkg_revoked_status() {
        let out = "Package \"FileRipple.pkg\":\n   Status: revoked signature\n   Signed with a trusted timestamp on: 2025-07-27 12:16:42 +0000\n   Certificate Chain:\n    1. Developer ID Installer: X\n";
        assert_eq!(pkg_revocation(out), Some(true));
    }

    /// Unsigned, validly signed, and a package named to mimic the status
    /// text are clean; output with no `Status:` line is not a verdict.
    #[test]
    fn pkg_other_status() {
        assert_eq!(
            pkg_revocation("Package \"a.pkg\":\n   Status: no signature\n"),
            Some(false)
        );
        assert_eq!(
            pkg_revocation(
                "Package \"a.pkg\":\n   Status: signed by a developer certificate issued by Apple for distribution\n"
            ),
            Some(false)
        );
        assert_eq!(
            pkg_revocation("Package \"x Status: revoked signature\":\n   Status: no signature\n"),
            Some(false)
        );
        assert_eq!(pkg_revocation(""), None);
        assert_eq!(pkg_revocation("garbage\nStatus-ish\n"), None);
    }

    /// A path with a line break could forge report lines, so it is not checked.
    #[test]
    fn pkg_newline_path() {
        let c = ctx("a\nb.pkg", b"xar!\x00\x1c\x00\x01");
        assert!(matches!(run_pkg_check(&c), Err(RuleOutcome::NotApplicable)));
    }

    /// A complete unsigned xar skips the spawn; a truncated header does not.
    #[test]
    fn pkg_unsigned_skips() {
        let body = std::fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/xar/benign.pkg"),
        )
        .unwrap();
        let c = ctx("a.pkg", &body);
        assert!(pkg_is_unsigned(&c, &body));
        let c = ctx("b.pkg", b"xar!\x00\x1c\x00\x01");
        assert!(!pkg_is_unsigned(&c, b"xar!\x00\x1c\x00\x01"));
    }

    /// An unsigned package is checked for real and reports nothing.
    #[cfg(target_os = "macos")]
    #[test]
    fn pkg_unsigned_clean() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/xar/benign.pkg");
        let ctx = ScanContext::load(&path);
        assert!(matches!(RevokedSignatureRule.evaluate(&ctx), Ok(None)));
    }

    #[test]
    fn path_is_line_safe_true_for_a_normal_path() {
        assert!(path_is_line_safe(std::path::Path::new("/tmp/normal/tool")));
    }

    #[test]
    fn path_is_line_safe_false_for_paths_with_line_breaks() {
        assert!(!path_is_line_safe(std::path::Path::new(
            "/tmp/flags=0x20000\nCodeDirectory v=20400 flags=0x2(adhoc)"
        )));
        assert!(!path_is_line_safe(std::path::Path::new(
            "/tmp/flags=0x20000\rmore"
        )));
    }

    /// Regression for #31: a manually ad-hoc-signed binary named to embed a
    /// bogus `flags=0x...` token before the real `CodeDirectory` line must
    /// not be misread as linker-signed just because that text appears first
    /// in the stream.
    #[test]
    fn classify_dv_ignores_flags_token_in_the_executable_path() {
        let stderr = "Executable=/tmp/flags=0x20000\n\
             Identifier=flags=0x20000\n\
             CodeDirectory v=20400 size=... flags=0x2(adhoc) hashes=877+0\n\
             Signature=adhoc\n";
        assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocManual));
    }

    /// Same forgery attempt via the literal text `linker-signed` embedded in
    /// the path, ahead of a `CodeDirectory` line with no such flag.
    #[test]
    fn classify_dv_ignores_linker_signed_text_in_the_executable_path() {
        let stderr = "Executable=/tmp/linker-signed/x\n\
             CodeDirectory v=20400 size=... flags=0x2(adhoc) hashes=877+0\n\
             Signature=adhoc\n";
        assert_eq!(classify_dv(true, stderr), Ok(DvStatus::AdHocManual));
    }

    /// A filename containing the literal text `Signature=adhoc` must not
    /// forge an ad-hoc verdict on a genuinely Developer-ID-signed binary.
    #[test]
    fn classify_dv_ignores_signature_adhoc_text_in_the_executable_path() {
        let stderr = "Executable=/tmp/Signature=adhoc/x\n\
             CodeDirectory v=20400 size=... flags=0x10000(runtime) hashes=...\n\
             Authority=Developer ID Application: Example Corp (TEAMID1234)\n\
             Authority=Developer ID Certification Authority\n\
             Authority=Apple Root CA\n";
        assert_eq!(classify_dv(true, stderr), Ok(DvStatus::Signed));
    }

    /// Regression for #31: spctl's first line is the `<path>: accepted`
    /// verdict, which echoes the scanned path — a path forging a `source=`
    /// line there must not shadow the real `source=` line that follows.
    #[test]
    fn parse_spctl_source_ignores_a_forged_source_on_the_verdict_line() {
        let out = "source=Notarized Developer ID: rejected\n\
             source=Unnotarized Developer ID\n";
        assert_eq!(parse_spctl_source(out), Some("Unnotarized Developer ID"));
    }

    mod tool_captures {
        use super::*;
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitStatus;

        fn exited(code: i32, stderr: &str) -> Captured {
            Captured {
                status: Some(ExitStatus::from_raw(code << 8)),
                stdout: Vec::new(),
                stdout_cut: false,
                stderr: stderr.as_bytes().to_vec(),
                stderr_cut: false,
                timed_out: false,
            }
        }

        fn timed_out() -> Captured {
            Captured {
                status: None,
                timed_out: true,
                ..exited(0, "partial")
            }
        }

        fn cut() -> Captured {
            Captured {
                stderr_cut: true,
                ..exited(0, "partial")
            }
        }

        #[test]
        fn a_timeout_or_cut_stderr_is_not_a_report() {
            assert!(stderr_report(Some(timed_out())).is_err());
            assert!(stderr_report(Some(cut())).is_err());
            assert!(stderr_report(None).is_err());
            assert!(dv_report(Some(timed_out())).is_err());
            assert!(dv_report(Some(cut())).is_err());
            assert!(dv_report(None).is_err());
            assert_eq!(signer_report(Some(timed_out())), None);
            assert_eq!(signer_report(Some(cut())), None);
            assert_eq!(signer_report(None), None);
            assert_eq!(anchor_exit_code(Some(timed_out())), None);
            assert_eq!(anchor_exit_code(None), None);
            // Exit code only: a cut stderr still counts.
            assert_eq!(anchor_exit_code(Some(cut())), Some(0));
        }

        #[test]
        fn a_finished_tool_passes_status_and_stderr_through() {
            assert_eq!(stderr_report(Some(exited(1, "x\n"))), Ok("x\n".into()));
            assert_eq!(
                dv_report(Some(exited(0, "ok"))),
                Ok((true, "ok".to_string()))
            );
            assert_eq!(
                dv_report(Some(exited(1, "bad"))),
                Ok((false, "bad".to_string()))
            );
            assert_eq!(
                signer_report(Some(exited(3, "unmet"))),
                Some((Some(3), "unmet".to_string()))
            );
            assert_eq!(anchor_exit_code(Some(exited(0, ""))), Some(0));
            assert_eq!(anchor_exit_code(Some(exited(3, ""))), Some(3));
        }

        #[test]
        fn a_signalled_tool_has_no_exit_code() {
            let killed = Captured {
                status: Some(ExitStatus::from_raw(9)),
                ..exited(0, "")
            };
            assert_eq!(anchor_exit_code(Some(killed)), None);
        }
    }
}
