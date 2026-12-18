//! Mach-O structural/entitlement anomaly detection (§5.2, NAV-007).
//!
//! Purely structural: reads what `ctx.macho()` (an offset-based scan, §5.2,
//! #45) already recovered — load paths, code-signature presence, embedded
//! entitlements, CodeDirectory flags — and scores two narrow anomalies: a
//! dylib, rpath or `LC_DYLD_ENVIRONMENT` path into a writable/transient
//! location (or a baked-in `DYLD_INSERT_LIBRARIES` from anywhere, unless
//! the hardened runtime ignores it), and a handful of specific "exempt me from platform
//! protections" entitlements, most
//! weighted higher when the binary is only ad-hoc signed rather than under a
//! real identity (`EntitlementPolicy::WeightedByIdentity`); `get-task-allow`
//! is the exception — Xcode Debug builds are always ad-hoc and always request it, so
//! it only scores on a confirmed identity-signed binary
//! (`EntitlementPolicy::IdentityOnly`, #37). Each anomaly is
//! corroboration-only (§5.1): summed weight is capped well under the
//! high-severity threshold, so this rule alone can never push a verdict past
//! `Notify`.

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{Rule, RuleOutcome};
use crate::formats::der_entitlements;
use crate::formats::macho::{MachOImage, CS_ADHOC, CS_RUNTIME, MH_EXECUTE};
use crate::formats::plist::{self, PlistValue};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::shown::{shown_list, shown_text};
use std::collections::{HashMap, HashSet};

/// Weight for at least one dylib/rpath load path in a writable/transient
/// location. Flat, not per-path — the anomaly is "loads from somewhere an
/// attacker can write," not "N such paths is N times worse."
pub(super) const TRANSIENT_LOCATION_WEIGHT: i32 = 15;
/// Weight when every flagged path is an absolute path into another user's
/// home (`/Users/<name>/…`, not `Shared`, no hidden component): almost always
/// a leaked build directory, and not writable by an arbitrary attacker (§5.2).
pub(super) const USER_HOME_PATH_WEIGHT: i32 = 5;
/// Weight for a main executable inserting a library into itself
/// (`DYLD_INSERT_LIBRARIES` in `LC_DYLD_ENVIRONMENT`) from a path not flagged
/// higher: it could link the library instead. Corroboration-only (§5.2, #396).
pub(super) const DYLD_INSERT_WEIGHT: i32 = 10;
const DYLD_INSERT: &str = "DYLD_INSERT_LIBRARIES";
pub(super) const ALLOW_DYLD_ENV: &str = "com.apple.security.cs.allow-dyld-environment-variables";
/// Per-entitlement weight for a real (non-ad-hoc) signing identity, and the
/// safe default when the CodeDirectory's flags couldn't be determined.
pub(super) const ENTITLEMENT_WEIGHT_SIGNED: i32 = 10;
/// Per-entitlement weight when the CodeDirectory's flags carry `CS_ADHOC` — an
/// ad-hoc-signed binary asking for these exemptions is more notable than one
/// under a real identity (README's "suspicious entitlements on unsigned
/// binaries").
pub(super) const ENTITLEMENT_WEIGHT_ADHOC: i32 = 18;
/// Ceiling on the combined contribution of all entitlements weighted at
/// `ENTITLEMENT_WEIGHT_SIGNED`: under a real identity they only corroborate
/// (§5.2). Ad-hoc-weighted entitlements are not capped by it.
pub(super) const SIGNED_ENTITLEMENTS_CAP: i32 = ENTITLEMENT_WEIGHT_SIGNED;
/// Ceiling on this rule's single signal — comfortably in `Notify` range,
/// never near the §5.1 high-severity threshold on its own.
pub(super) const LOADER_ANOMALY_MAX_WEIGHT: i32 = 30;

/// Which weight a requested entitlement carries. `AdHoc` outranks `Signed`
/// when slices of a fat binary disagree.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EntitlementBucket {
    Signed,
    AdHoc,
}

impl EntitlementBucket {
    fn weight(self) -> i32 {
        match self {
            Self::Signed => ENTITLEMENT_WEIGHT_SIGNED,
            Self::AdHoc => ENTITLEMENT_WEIGHT_ADHOC,
        }
    }
}

/// When a suspicious entitlement contributes to the score.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EntitlementPolicy {
    /// Always contributes, weighted by ad-hoc-vs-identity like the rest of
    /// this rule (`ENTITLEMENT_WEIGHT_ADHOC`/`ENTITLEMENT_WEIGHT_SIGNED`).
    WeightedByIdentity,
    /// Only contributes on a confirmed identity-signed binary (`CS_ADHOC`
    /// known absent) — see `get-task-allow`'s entry below.
    IdentityOnly,
}

/// An entitlement key that exempts a binary from a platform protection,
/// meaningful on its own regardless of what else the binary does, together
/// with when it's scored.
struct SuspiciousEntitlement {
    key: &'static str,
    policy: EntitlementPolicy,
}

/// `com.apple.security.get-task-allow` only scores on an identity-signed
/// binary: Xcode adds it to *every* Debug build, and Xcode Debug builds are
/// always ad-hoc signed ("Sign to Run Locally") — so on an ad-hoc binary it's
/// the ordinary dev-build state, not an anomaly. Notarization rejects it on
/// a real identity, so there it's still meaningful (#37).
const SUSPICIOUS_ENTITLEMENTS: &[SuspiciousEntitlement] = &[
    SuspiciousEntitlement {
        key: "com.apple.security.cs.disable-library-validation",
        policy: EntitlementPolicy::WeightedByIdentity,
    },
    SuspiciousEntitlement {
        key: ALLOW_DYLD_ENV,
        policy: EntitlementPolicy::WeightedByIdentity,
    },
    SuspiciousEntitlement {
        key: "com.apple.security.cs.disable-executable-page-protection",
        policy: EntitlementPolicy::WeightedByIdentity,
    },
    SuspiciousEntitlement {
        key: "com.apple.security.get-task-allow",
        policy: EntitlementPolicy::IdentityOnly,
    },
];

pub struct MachOStructureRule;

impl Default for MachOStructureRule {
    fn default() -> Self {
        MachOStructureRule
    }
}

impl Rule for MachOStructureRule {
    fn id(&self) -> &'static str {
        "macho-loader-anomaly"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        self.evaluate_with(ctx, || {
            crate::rules::helpers::apple_anchor::verifies_apple_anchor(ctx, self.id())
        })
    }

    /// Covered when the content is determined not to be Mach-O at all (a
    /// header-level fact, never past the prefix), or when every slice and
    /// every held code signature was read by offset (§5.2, #45).
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        let scan = ctx.macho();
        !scan.is_macho || scan.fully_examined()
    }
}

impl MachOStructureRule {
    /// `evaluate` with the Apple-anchor check injected. `anchored` runs at most
    /// once, and only when two or more entitlements sit at the signed weight.
    pub(super) fn evaluate_with(
        &self,
        ctx: &ScanContext,
        anchored: impl FnOnce() -> bool,
    ) -> Result<Option<MatchedSignal>, RuleOutcome> {
        if ctx.content.is_none() {
            return Err(RuleOutcome::NotApplicable);
        }
        let scan = ctx.macho();
        if !scan.is_macho {
            return Ok(None);
        }
        // Recognized Mach-O magic that the parser couldn't walk within its
        // bounds (malformed load commands, or a fat container with no
        // walkable slice) — "couldn't check," not "clean" (§10/§11.8).
        let images = &scan.images;
        if images.is_empty() {
            return Err(RuleOutcome::NotApplicable);
        }
        let skipped_slices = scan.skipped_slices;

        // Judge a fat binary on all its slices: a malicious arm64 slice must
        // not disappear behind a clean x86_64 one (§5.2). Load-path anomalies
        // and suspicious entitlement keys are each unioned across slices —
        // one signal per distinct bad path / entitlement key, not one per
        // slice that requests it — so a universal binary carrying the same
        // anomaly in every slice doesn't inflate the score or repeat the
        // text (§5.2). A key requested by more than one slice is weighted by
        // the worst (most ad-hoc) of those slices. `skipped_slices > 0` means
        // at least one *declared* arch couldn't be walked at all — a
        // deliberately malformed slice must not hide behind the rest coming
        // back clean.
        let mut bad_paths: Vec<String> = Vec::new();
        let mut home_paths: Vec<String> = Vec::new();
        let mut insert_paths: Vec<String> = Vec::new();
        let mut path_weight = 0;
        let mut entitlement_buckets: HashMap<&'static str, EntitlementBucket> = HashMap::new();
        let mut entitlements_gap = false;
        let mut seen: HashSet<String> = HashSet::new();
        let mut env_gap = false;
        let mut load_path_gap = false;

        for image in images {
            load_path_gap |= !image.dylibs_complete || !image.rpaths_complete;
            let mut env: Vec<_> = dyld_env_paths(image).take(MAX_DYLD_ENV_PATHS + 1).collect();
            if env.len() > MAX_DYLD_ENV_PATHS
                || (image.filetype == MH_EXECUTE && !image.dyld_environment_complete)
            {
                env.truncate(MAX_DYLD_ENV_PATHS);
                env_gap = true;
            }
            let insert_scored =
                env.iter().any(|&(_, n)| n == Some(DYLD_INSERT)) && insert_honoured(image);
            let candidates = image
                .dylibs
                .iter()
                .chain(image.rpaths.iter())
                .map(|p| (p.as_str(), None))
                .chain(env);
            for (p, name) in candidates {
                let (list, w) = match load_path_weight(p) {
                    w if insert_scored
                        && name == Some(DYLD_INSERT)
                        && w.unwrap_or(0) < DYLD_INSERT_WEIGHT =>
                    {
                        (&mut insert_paths, DYLD_INSERT_WEIGHT)
                    }
                    Some(USER_HOME_PATH_WEIGHT) => (&mut home_paths, USER_HOME_PATH_WEIGHT),
                    Some(w) => (&mut bad_paths, w),
                    None => continue,
                };
                path_weight = path_weight.max(w);
                let raw = match name {
                    Some(n) => format!("{n}={p}"),
                    None => p.to_string(),
                };
                let shown = shown_text(&raw);
                if seen.insert(raw) {
                    list.push(shown);
                }
            }
            match entitlements_finding(image) {
                Ok(Some(contributing)) => {
                    for (key, bucket) in contributing {
                        entitlement_buckets
                            .entry(key)
                            .and_modify(|b| *b = (*b).max(bucket))
                            .or_insert(bucket);
                    }
                }
                Ok(None) => {}
                // Couldn't determine this slice's entitlements (truncated
                // signature region, malformed blob). Only fatal if nothing
                // else scores — a real finding stands on its own.
                Err(_) => entitlements_gap = true,
            }
        }

        let mut findings: Vec<(i32, String)> = Vec::new();
        if !bad_paths.is_empty() || !home_paths.is_empty() || !insert_paths.is_empty() {
            let mut parts = Vec::new();
            if !bad_paths.is_empty() {
                parts.push(format!(
                    "loads from a writable/transient location: {}",
                    shown_list(&bad_paths)
                ));
            }
            if !home_paths.is_empty() {
                parts.push(format!(
                    "loads from a likely leaked build path (another user's home or a build cache): {}",
                    shown_list(&home_paths)
                ));
            }
            if !insert_paths.is_empty() {
                parts.push(format!(
                    "inserts a library into its own process: {}",
                    shown_list(&insert_paths)
                ));
            }
            findings.push((path_weight, parts.join("; ")));
        }
        if !entitlement_buckets.is_empty() {
            // List in SUSPICIOUS_ENTITLEMENTS's fixed order for a deterministic
            // description regardless of slice/HashMap iteration order.
            let keys: Vec<&'static str> = SUSPICIOUS_ENTITLEMENTS
                .iter()
                .map(|ent| ent.key)
                .filter(|key| entitlement_buckets.contains_key(key))
                .collect();
            let signed_keys = entitlement_buckets
                .values()
                .filter(|&&b| b == EntitlementBucket::Signed)
                .count();
            let cap_signed = signed_keys >= 2 && anchored();
            let weight = entitlements_weight(entitlement_buckets.values().copied(), cap_signed);
            let any_adhoc = entitlement_buckets
                .values()
                .any(|&b| b == EntitlementBucket::AdHoc);
            let description = if any_adhoc {
                format!(
                    "requests suspicious entitlement(s) on an ad-hoc-signed binary: {}",
                    keys.join(", ")
                )
            } else {
                format!("requests suspicious entitlement(s): {}", keys.join(", "))
            };
            findings.push((weight, description));
        }

        if findings.is_empty() {
            return if entitlements_gap || env_gap || load_path_gap || skipped_slices > 0 {
                Err(RuleOutcome::NotApplicable)
            } else {
                Ok(None)
            };
        }

        let weight = findings
            .iter()
            .map(|(w, _)| *w)
            .sum::<i32>()
            .min(LOADER_ANOMALY_MAX_WEIGHT);
        let description = findings
            .iter()
            .map(|(_, d)| d.as_str())
            .collect::<Vec<_>>()
            .join("; ");

        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight,
            description,
            category: self.category(),
        }))
    }
}

/// `:` elements judged per image; more is a gap, not clean (§11.8).
pub(super) const MAX_DYLD_ENV_PATHS: usize = 1024;

/// `(path, variable name)` for each `:`-separated element of the image's
/// `DYLD_*` `LC_DYLD_ENVIRONMENT` entries. Empty unless the image is a main
/// executable: dyld honours the command nowhere else.
fn dyld_env_paths(image: &MachOImage) -> impl Iterator<Item = (&str, Option<&str>)> {
    let entries: &[String] = if image.filetype == MH_EXECUTE {
        &image.dyld_environment
    } else {
        &[]
    };
    entries
        .iter()
        .filter_map(|e| e.split_once('='))
        .filter(|(name, _)| name.starts_with("DYLD_"))
        .flat_map(|(name, value)| {
            value
                .split(':')
                .filter(|p| !p.is_empty())
                .map(move |p| (p, Some(name)))
        })
}

/// Whether dyld honours the image's baked-in `DYLD_INSERT_LIBRARIES`: not
/// under the hardened runtime unless it requests `ALLOW_DYLD_ENV` (measured
/// on macOS 27.2, #396). Unknown flags or an unparseable entitlements blob
/// count as honoured.
fn insert_honoured(image: &MachOImage) -> bool {
    if !image
        .code_directory_flags
        .is_some_and(|f| f & CS_RUNTIME != 0)
    {
        return true;
    }
    let xml = image.entitlements.as_deref().map(plist::parse);
    let der = image
        .der_entitlements
        .as_deref()
        .map(der_entitlements::decode);
    if matches!(xml, Some(None)) || matches!(der, Some(None)) {
        return true;
    }
    xml.into_iter()
        .chain(der)
        .flatten()
        .any(|p| p.get_all(ALLOW_DYLD_ENV).any(|v| v.as_bool() == Some(true)))
}

/// Combined weight of the requested entitlements: ad-hoc ones count in full;
/// signed ones sum, capped at `SIGNED_ENTITLEMENTS_CAP` in total only when
/// `cap_signed` (the signature verified to an Apple anchor, §5.2).
fn entitlements_weight(buckets: impl Iterator<Item = EntitlementBucket>, cap_signed: bool) -> i32 {
    let (adhoc, signed) = buckets.fold((0, 0), |(a, s), b| match b {
        EntitlementBucket::AdHoc => (a + b.weight(), s),
        EntitlementBucket::Signed => (a, s + b.weight()),
    });
    adhoc
        + if cap_signed {
            signed.min(SIGNED_ENTITLEMENTS_CAP)
        } else {
            signed
        }
}

/// Score this slice's entitlements, if any were recovered — the suspicious
/// keys it requests, each with its own ad-hoc/identity weight; the caller
/// unions these across a fat binary's slices rather than scoring each slice
/// separately (§5.2). `Ok(None)` covers "no code signature at all"
/// (entitlements live inside one, so there's nothing to examine), "signed
/// and we held the whole file but found no entitlements blob" (a determined
/// fact), and "signed, entitlements present, none of them suspicious."
/// `Err(NotApplicable)` only when the slice is signed and its
/// `LC_CODE_SIGNATURE` region is undetermined (unread, or read but
/// unparseable, §5.2, #45, #55): that can't be told apart from a real
/// entitlements blob (§10/§11.8). A region past an authoritative EOF is
/// determined: no entitlements. The XML and DER blobs that parse are scored
/// as a union; a present blob that doesn't parse is `NotApplicable` only
/// when nothing fires (#371).
fn entitlements_finding(
    image: &MachOImage,
) -> Result<Option<Vec<(&'static str, EntitlementBucket)>>, RuleOutcome> {
    if image.entitlements.is_none() && image.der_entitlements.is_none() {
        return if image.has_code_signature && !image.signature_region.is_determined() {
            Err(RuleOutcome::NotApplicable)
        } else {
            Ok(None)
        };
    }
    let xml = image.entitlements.as_deref().map(plist::parse);
    let der = image
        .der_entitlements
        .as_deref()
        .map(der_entitlements::decode);
    let malformed = matches!(xml, Some(None)) || matches!(der, Some(None));
    let parsed: Vec<PlistValue> = xml.into_iter().chain(der).flatten().collect();

    // Ad-hoc vs. a real signing identity, not signed vs. unsigned: entitlements
    // only ever come from inside a code signature, so `has_code_signature` is
    // always true here. The CS_ADHOC bit is self-declared by the signer, so a
    // slice also counts as ad-hoc when it has no non-empty CMS blob — a real
    // identity signature carries certificate data there, a hand ad-hoc one
    // has the wrapper but empty, a linker signature has none (#37). `None`
    // means no CodeDirectory could be recovered at all.
    let is_adhoc_known = image
        .code_directory_flags
        .map(|flags| flags & CS_ADHOC != 0 || !image.has_cms_signature);
    let is_adhoc = is_adhoc_known.unwrap_or(false); // unknown falls back to the real-identity weight

    let mut contributing: Vec<(&'static str, EntitlementBucket)> = Vec::new();
    for ent in SUSPICIOUS_ENTITLEMENTS {
        // Any `true`: AMFI refuses a repeated key, so which one is effective
        // is unknown (§5.2, #183).
        if !parsed
            .iter()
            .flat_map(|p| p.get_all(ent.key))
            .any(|v| v.as_bool() == Some(true))
        {
            continue;
        }
        match ent.policy {
            EntitlementPolicy::WeightedByIdentity => {
                let bucket = if is_adhoc {
                    EntitlementBucket::AdHoc
                } else {
                    EntitlementBucket::Signed
                };
                contributing.push((ent.key, bucket));
            }
            // Ad-hoc or unknown flags: not identity-confirmed, so this
            // entitlement contributes nothing and isn't listed.
            EntitlementPolicy::IdentityOnly if is_adhoc_known == Some(false) => {
                contributing.push((ent.key, EntitlementBucket::Signed));
            }
            EntitlementPolicy::IdentityOnly => {}
        }
    }

    if !contributing.is_empty() {
        Ok(Some(contributing))
    } else if malformed {
        Err(RuleOutcome::NotApplicable) // a blob that didn't parse could hide one
    } else {
        Ok(None)
    }
}

/// Weight of a flagged load path, `None` if it isn't flagged: an absolute
/// path into a transient/user-writable location, or one with a hidden
/// directory component. An `@executable_path`/`@loader_path`/`@rpath` path
/// is judged only if it climbs above its base, on where the climb ends
/// (`climbed_tail`), without the hidden-component check; bare relative paths
/// are never flagged, nor are Apple system locations other than the
/// transient `/Library/Caches/`. The path is judged after
/// `normalize_path`; on a `/Volumes/<name>` there is no system
/// exemption or demotion. Only a plain-ASCII, non-`Shared`
/// `/Users/<name>/…` or a `/Library/Caches/…` path with no hidden component
/// and no `..` in its original form scores `USER_HOME_PATH_WEIGHT`, everything else flagged
/// scores `TRANSIENT_LOCATION_WEIGHT` (§5.2). The `..` check stays because
/// dyld resolves `..` after symlinks, which lexical normalization can't see.
pub(super) fn load_path_weight(path: &str) -> Option<i32> {
    let climbed = !path.starts_with('/');
    let (n, on_volume) = if climbed {
        climbed_tail(path)?
    } else {
        crate::rules::helpers::transient_path::normalize_path(path)
    };

    let transient = crate::rules::helpers::transient_path::in_transient(&n);
    const SYSTEM_PREFIXES: &[&str] = &["/system/", "/usr/lib/", "/library/"];
    if !transient && !on_volume && SYSTEM_PREFIXES.iter().any(|p| n.starts_with(p)) {
        return None;
    }
    // Where a climb lands is unknown, so a hidden name there adds nothing
    // (delocate's `@loader_path/../.dylibs/` stays inside the package).
    let hidden = !climbed && n.split('/').any(|c| c.len() > 1 && c.starts_with('.'));
    let home = n.strip_prefix("/users/");
    if !(transient || hidden || home.is_some()) {
        return None;
    }
    let plain_other_user = home.is_some_and(|rest| {
        let user = rest.split('/').next().unwrap_or("");
        user != "shared"
            && !user.is_empty()
            && user
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    });
    // Apple's build system leaks `/Library/Caches/com.apple.xbs/…` rpaths.
    let build_cache = n.starts_with("/library/caches/");
    // A build path never spells `s` as `ſ`; folding must not earn the demotion.
    let demotable = ((plain_other_user && !transient) || build_cache)
        && !on_volume
        && !hidden
        && !path.contains(['\u{17f}', '\u{212a}'])
        && !path.split('/').any(|c| c == "..");
    Some(if demotable {
        USER_HOME_PATH_WEIGHT
    } else {
        TRANSIENT_LOCATION_WEIGHT
    })
}

/// For an `@executable_path/`, `@loader_path/` or `@rpath/` path whose `..`
/// components climb above that base, what is left after the climb, as an
/// absolute path in `normalize_path` form; `None` otherwise. The base's
/// depth is unknown until install, so the climb is assumed to reach `/` (§5.2).
fn climbed_tail(path: &str) -> Option<(String, bool)> {
    let rest = ["@executable_path/", "@loader_path/", "@rpath/"]
        .iter()
        .find_map(|base| path.strip_prefix(base))?;
    let mut parts: Vec<&str> = Vec::new();
    let mut escaped = false;
    for c in rest.split('/') {
        match c {
            "" | "." => {}
            ".." => escaped |= parts.pop().is_none(),
            _ => parts.push(c),
        }
    }
    escaped.then(|| {
        crate::rules::helpers::transient_path::normalize_path(&format!("/{}", parts.join("/")))
    })
}
