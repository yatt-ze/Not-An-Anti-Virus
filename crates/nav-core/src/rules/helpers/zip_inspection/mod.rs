//! What is inside a ZIP-format file (§6.2, #86). The zip is read once per
//! scan with [`crate::formats::zip`]; the zip-member rules score the result and
//! `uninspected-container` reports what could not be read.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use crate::engine::context::{MemberLabel, NestedZip, ScanContext};
use crate::engine::evaluate::{scan_context, Rule};
use crate::formats::textclass::has_script_extension;
use crate::formats::zip::{self, Member, ZipLimits};
use crate::model::ScanCompleteness;
use crate::rules::helpers::container_kind::{is_zip, unread_container_reasons};
use crate::rules::helpers::launchd_path::{in_launchd_dir, looks_like_plist_target};
use crate::rules::helpers::member_signature::{member_signature, MemberSigning};
use crate::rules::helpers::shown::shown_text;
use crate::rules::helpers::text_scan::{has_doc_extension, CUT_LINE_BUDGET};

/// Builds the ruleset members are scored with. The family asking supplies
/// it (§2.1); every caller passes the same one, as the first call's is
/// cached for the scan.
pub(crate) type MemberRules = fn() -> Vec<Box<dyn Rule>>;

/// Descriptions kept per list; the rest are only counted (§11.12).
pub(crate) const MAX_LISTED: usize = 10;

/// A bounded list of items (descriptions, by default) for one signal.
pub(crate) struct Listing<T = String> {
    pub(crate) kept: Vec<T>,
    pub(crate) more: usize,
}

impl<T> Default for Listing<T> {
    fn default() -> Self {
        Listing {
            kept: Vec::new(),
            more: 0,
        }
    }
}

impl<T> Listing<T> {
    fn push(&mut self, item: T) {
        if self.kept.len() < MAX_LISTED {
            self.kept.push(item);
        } else {
            self.more += 1;
        }
    }

    fn push_all(&mut self, other: Listing<T>) {
        for item in other.kept {
            self.push(item);
        }
        self.more += other.more;
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.kept.is_empty() && self.more == 0
    }

    /// The same list with each kept item mapped; `more` is unchanged.
    pub(crate) fn map<U>(&self, f: impl FnMut(&T) -> U) -> Listing<U> {
        Listing {
            kept: self.kept.iter().map(f).collect(),
            more: self.more,
        }
    }
}

impl Listing {
    /// The first `shown` items joined by `; `, then `(+N more)` if any.
    pub(crate) fn join(&self, shown: usize) -> String {
        let shown = shown.min(self.kept.len());
        let mut out = self.kept[..shown].join("; ");
        let more = self.more + self.kept.len() - shown;
        if more > 0 {
            out.push_str(&format!("; (+{more} more)"));
        }
        out
    }
}

/// A zip's members, scored, and what could not be inspected.
pub(crate) struct ZipInspection {
    /// Content-rule findings, and each distinct finding's strongest weight.
    pub(crate) findings: Listing,
    pub(crate) strongest: HashMap<(String, String), i32>,
    /// Unsigned / hand-ad-hoc Mach-O members, by shown name, and which
    /// kinds occur across all of them (listed or not).
    pub(crate) unsigned: Listing<(String, MemberSigning)>,
    pub(crate) any_unsigned: bool,
    pub(crate) any_adhoc_manual: bool,
    /// Each as `member: reason`, or the reason alone for the archive.
    pub(crate) gaps: Listing,
    /// Read budget charged ([`zip::ZipRead::spent`]).
    pub(crate) spent: usize,
    /// Member data decoded ([`zip::ZipRead::data_spans`]).
    pub(crate) data_spans: Vec<Range<usize>>,
}

/// The zip read of `ctx`, made once per scan. `None` when it was not read:
/// not ZIP-format, a truncated capture, or under `X.app/Contents/`.
pub(crate) fn inspection(ctx: &ScanContext, rules: MemberRules) -> Option<&ZipInspection> {
    inspection_with(ctx, &ZipLimits::default(), rules)
}

/// [`inspection`] read under `limits` if this is the first read of `ctx`;
/// later calls, and the zip rules, return that same read.
pub(crate) fn inspection_with<'c>(
    ctx: &'c ScanContext,
    limits: &ZipLimits,
    rules: MemberRules,
) -> Option<&'c ZipInspection> {
    ctx.zip_cache
        .get_or_init(|| inspect(ctx, limits, rules))
        .as_ref()
}

/// True for a real file that starts with a ZIP local header and whose zip
/// was read with no gaps: `zip-member-suspicious` scores its content, so the raw
/// content rules skip it or scan [`masked_content`] rather than count a
/// stored member twice (§6.2). A prefixed zip keeps its raw scan, as its
/// leading text may run. Embedded zips are decided by their container
/// (`package::scan_member`).
pub(crate) fn scored_through_members(ctx: &ScanContext, rules: MemberRules) -> bool {
    ctx.is_file_backed()
        && ctx
            .content
            .as_deref()
            .is_some_and(|c| c.starts_with(b"PK\x03\x04"))
        && inspection(ctx, rules).is_some_and(|read| read.gaps.is_empty())
}

/// For a file [`scored_through_members`], a copy of its content with the
/// decoded member data overwritten by NUL ([`zip::mask`]); `None` otherwise.
pub(crate) fn masked_content(ctx: &ScanContext, rules: MemberRules) -> Option<Vec<u8>> {
    if !scored_through_members(ctx, rules) {
        return None;
    }
    let mut content = ctx.content.as_deref()?.to_vec();
    zip::mask(&mut content, &inspection(ctx, rules)?.data_spans);
    Some(content)
}

/// Distinct values [`name_class`] returns.
pub(crate) const NAME_CLASSES: usize = 16;

/// Which name-dependent content-rule decisions member `name` of `archive`
/// gets: script extension, doc extension, plist target, launchd dir (as bits;
/// a launchd dir is also a plist target, so 12 values occur).
pub(crate) fn name_class(archive: &Path, name: &str) -> usize {
    let label = format!("{}!{name}", archive.display());
    let label = Path::new(&label);
    usize::from(has_script_extension(label))
        | usize::from(has_doc_extension(label)) << 1
        | usize::from(looks_like_plist_target(Path::new(name))) << 2
        | usize::from(in_launchd_dir(Path::new(name))) << 3
}

pub(crate) fn inspect(
    ctx: &ScanContext,
    limits: &ZipLimits,
    rules: MemberRules,
) -> Option<ZipInspection> {
    inspect_with_rules(ctx, limits, &rules())
}

/// [`inspect`] scoring members' content with `rules`.
pub(crate) fn inspect_with_rules(
    ctx: &ScanContext,
    limits: &ZipLimits,
    rules: &[Box<dyn Rule>],
) -> Option<ZipInspection> {
    let content = ctx.content.as_deref()?;
    if ctx.truncated || is_zip(ctx) != Some(true) {
        return None;
    }
    let mut findings = Listing::default();
    let mut strongest: HashMap<(String, String), i32> = HashMap::new();
    let mut unsigned = Listing::default();
    let (mut any_unsigned, mut any_adhoc_manual) = (false, false);
    let mut member_gaps = Listing::default();
    let (max_read_back_bytes, lowered) = ctx.decode_cap(limits.max_read_back_bytes);
    let limits = &ZipLimits {
        max_read_back_bytes,
        ..*limits
    };
    let cut_budget = Arc::new(AtomicUsize::new(CUT_LINE_BUDGET));
    let read = zip::read(content, limits, &mut |m: Member| {
        // The bytes are scanned once per name class and reported under each
        // name; a class's first name is the one scanned.
        let names: Vec<(&str, usize)> = std::iter::once(m.path)
            .chain(m.aliases.iter().map(String::as_str))
            .map(|name| (name, name_class(&ctx.path, name)))
            .collect();
        let mut unscanned = names.iter().map(|n| n.1).collect::<HashSet<_>>().len();
        let mut bytes = m.bytes;
        let unmasked = m.unmasked.map(Arc::new);
        let mut scanned: [Option<_>; NAME_CLASSES] = std::array::from_fn(|_| None);
        // Directory order, so the bounded lists show the same names as before.
        for &(name, class) in &names {
            let (reasons, signature, result) = &*scanned[class].get_or_insert_with(|| {
                unscanned -= 1;
                let bytes = if unscanned == 0 {
                    std::mem::take(&mut bytes)
                } else {
                    bytes.clone()
                };
                let mut member =
                    ScanContext::from_member(MemberLabel::new(&ctx.path, name), bytes, m.cut);
                member.nested_zip = unmasked.as_ref().map(|unmasked| NestedZip {
                    unmasked: Arc::clone(unmasked),
                    cut_budget: Arc::clone(&cut_budget),
                });
                let macho = member.macho();
                let signature = macho.is_macho.then(|| member_signature(macho));
                (
                    unread_container_reasons(&member),
                    signature,
                    scan_context(&member, rules),
                )
            });
            let shown = shown_text(name);
            let mut gap = |reason: &str| member_gaps.push(format!("{shown}: {reason}"));
            for reason in reasons {
                gap(reason);
            }
            if let Some(signature) = &signature {
                if let Some(signing) = signature.signing {
                    match signing {
                        MemberSigning::Unsigned => any_unsigned = true,
                        MemberSigning::AdHocManual => any_adhoc_manual = true,
                    }
                    unsigned.push((shown.clone(), signing));
                }
                if signature.unverified {
                    gap("signature not verified — extract and scan");
                }
            }
            for signal in &result.signals {
                let key = (signal.id.clone(), finding_text(&signal.description));
                let best = strongest.entry(key).or_insert(signal.weight);
                *best = (*best).max(signal.weight);
                findings.push(format!("{shown}: {}", signal.description));
            }
            if !m.cut && result.completeness != ScanCompleteness::Complete {
                gap("member not fully scanned");
            }
        }
    });
    let mut gaps = Listing::default();
    for g in &read.gaps {
        gaps.push(match g.member.as_str() {
            "" => g.kind.to_string(),
            member => format!("{}: {}", shown_text(member), g.kind),
        });
    }
    gaps.more += read.more_gaps;
    gaps.push_all(member_gaps);
    ctx.add_decoded(read.decoded);
    let budget_gap = |g: &zip::Gap| g.kind == zip::GapKind::Limit(zip::Limit::Budget);
    if lowered && (read.more_gaps > 0 || read.gaps.iter().any(budget_gap)) {
        ctx.note_allowance_hit();
    }
    Some(ZipInspection {
        findings,
        strongest,
        unsigned,
        any_unsigned,
        any_adhoc_manual,
        gaps,
        spent: read.spent,
        data_spans: read.data_spans,
    })
}

/// A member finding's description with each digit run replaced by `#`, so
/// copies differing only in measurements (entropy, byte counts) match.
pub(crate) fn finding_text(description: &str) -> String {
    let mut out = String::with_capacity(description.len());
    let mut in_digits = false;
    for c in description.chars() {
        let digit = c.is_ascii_digit();
        if !digit {
            out.push(c);
        } else if !in_digits {
            out.push('#');
        }
        in_digits = digit;
    }
    out
}

#[cfg(test)]
mod tests;
