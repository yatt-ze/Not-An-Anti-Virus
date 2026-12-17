use super::*;

/// Reads the `Scripts` entry (gzip-wrapped cpio), scanning each regular member
/// as it is decoded; a ZIP member is read from `zips`. Returns `NotApplicable`
/// if any step can't be read in full, and whether the entry overran a limit
/// Installer's scripts never come near: its share (unless its input alone is
/// over a lone entry's) or a size cap stopped it before the cpio trailer, the
/// walk hit the member-count or name limit, or a script is longer than
/// `max_member_bytes` (§5.2, #123).
pub(super) fn scan_scripts_entry(
    ctx: &ScanContext,
    archive: &xar::XarArchive,
    entry: &xar::XarFile,
    budget: &mut xar::ReadBudget,
    max_member_bytes: usize,
    zips: &mut ZipAllowance,
    findings: &mut ScriptFindings,
) -> (Result<(), RuleOutcome>, bool) {
    let total = max_member_bytes.saturating_mul(SCANNED_ENTRY_MULTIPLE);
    let mut sink = ScriptsSink {
        label: MemberLabel::new(&ctx.path, entry.path.as_str()),
        scan_left: total,
        later_scan_left: total,
        zips,
        first: ScriptsPart::new(max_member_bytes, ""),
        later: vec![ScriptsPart::new(max_member_bytes, LATER_MEMBER_NOTE)],
    };
    // An entry we can't reach (bounded read stopped short) is unreadable, not
    // absent. A partial read is scanned, then reported unreadable below.
    let read = budget.read_entry_nested(ctx, archive, entry, &mut sink);
    // Hiding a script behind input alone takes a stream of over half a lone
    // entry's input share (64 MiB gzip, ~43 MiB zlib), and real installers
    // can carry big Scripts (§5.2).
    let cut = (budget.last_cut_by_share() && !budget.last_input_over_share())
        || budget.last_cut_at_limit();
    let Ok(read) = read else {
        return (Err(RuleOutcome::NotApplicable), cut);
    };
    let ScriptsSink {
        label,
        mut scan_left,
        mut later_scan_left,
        zips,
        first,
        later,
    } = sink;

    // A nested gzip's input past where it stopped (stored-block text past a
    // limit) is scanned raw.
    if !read.unread.is_empty() {
        let unread = read.unread;
        findings.scan(
            label.clone(),
            unread,
            "install scripts (unparsed)",
            read.unread_cut,
        );
    }
    let first = first.finish(
        &label,
        "install scripts (unparsed)",
        read.gap.is_some(),
        &mut scan_left,
        zips,
    );
    findings.absorb(first.findings);
    // Installer never runs later members (#109): nothing there makes the
    // entry unreadable.
    for part in later {
        let later = part.finish(
            &label,
            "install scripts (later gzip member, unparsed)",
            false,
            &mut later_scan_left,
            zips,
        );
        findings.absorb(later.findings);
    }

    let script_over_cap = first.script_over_cap || (first.script_alias && first.over_cap);
    let overrun = (cut && !first.trailer) || first.limit_halt || script_over_cap;
    // A later member's nested gap is not one, like the rest of them (#109).
    let complete = first.trailer
        && !first.over_cap
        && !first.skipped
        && !first.nested_gap
        && read.gap.is_none();
    let result = if complete {
        Ok(())
    } else {
        Err(RuleOutcome::NotApplicable)
    };
    (result, overrun)
}

/// Names of the scripts Installer runs from the top of a component's `Scripts`.
pub(super) const INSTALL_SCRIPT_NAMES: [&str; 6] = [
    "preinstall",
    "postinstall",
    "preflight",
    "postflight",
    "preupgrade",
    "postupgrade",
];

/// Whether a cpio member name is one of [`INSTALL_SCRIPT_NAMES`] at the top
/// level: cut at the first NUL, leading `./` removed, case-folded as APFS
/// folds it.
pub(super) fn is_install_script(name: &str) -> bool {
    let mut name = name.split('\0').next().unwrap_or_default();
    while let Some(rest) = name.strip_prefix("./") {
        name = rest;
    }
    // U+017F (long s) is the one non-ASCII code point that folds to a letter
    // of these names.
    let folded: String = name
        .chars()
        .map(|c| match c {
            '\u{17F}' => 's',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    INSTALL_SCRIPT_NAMES.contains(&folded.as_str())
}

/// How many times the per-member cap the content rules scan across one
/// `Scripts` entry's members other than install scripts (§5.2, #123).
pub(super) const SCANNED_ENTRY_MULTIPLE: usize = 4;

/// Description note for a script found in a `Scripts` gzip member after the
/// first, which Installer does not extract.
pub(super) const LATER_MEMBER_NOTE: &str = " (later gzip member, not run by Installer)";

/// A [`xar::NestedSink`] that walks a `Scripts` entry's first member and its
/// later members as cpio, scanning members as they complete.
pub(super) struct ScriptsSink<'z> {
    /// `{file}!{entry path}`.
    label: MemberLabel,
    /// Bytes still to scan of the first member's members other than install
    /// scripts.
    scan_left: usize,
    /// The same for later members, all sources together.
    later_scan_left: usize,
    zips: &'z mut ZipAllowance,
    first: ScriptsPart,
    /// One walk per source of later members; the last is current.
    later: Vec<ScriptsPart>,
}

impl xar::NestedSink for ScriptsSink<'_> {
    fn first(&mut self, bytes: &[u8]) {
        self.first
            .push(&self.label, bytes, &mut self.scan_left, self.zips);
    }

    fn later(&mut self, bytes: &[u8]) {
        if let Some(part) = self.later.last_mut() {
            part.push(&self.label, bytes, &mut self.later_scan_left, self.zips);
        }
    }

    fn later_from_entry(&mut self) {
        let cap = self.first.max_member_bytes;
        self.later.push(ScriptsPart::new(cap, LATER_MEMBER_NOTE));
    }
}

/// One cpio stream of a `Scripts` entry and what scanning it found.
pub(super) struct ScriptsPart {
    walk: cpio::CpioStream,
    max_member_bytes: usize,
    scanned: ScriptsScanned,
}

/// What scanning a [`ScriptsPart`]'s members found.
#[derive(Default)]
pub(super) struct ScriptsScanned {
    /// Appended to each member's description.
    note: &'static str,
    findings: ScriptFindings,
    /// The walk reached the cpio trailer (set by [`ScriptsPart::finish`]).
    trailer: bool,
    /// The walk halted at its member-count or name limit.
    limit_halt: bool,
    /// A regular member was longer than the scan cap.
    over_cap: bool,
    /// One of those was named as an install script.
    script_over_cap: bool,
    /// An install script name is a link or other non-regular member, or
    /// empty: any over-cap member may be what it runs.
    script_alias: bool,
    /// A member's body was not scanned: past the entry's scan total.
    skipped: bool,
    /// A member, or bytes scanned raw, is a disk image, an installer package
    /// or a ZIP not read in full, or the container rule could not tell
    /// (§6.2, §11.8).
    nested_gap: bool,
}

impl ScriptsPart {
    fn new(max_member_bytes: usize, note: &'static str) -> Self {
        ScriptsPart {
            walk: cpio::CpioStream::new(cpio::StreamLimits {
                max_entries: cpio::CpioLimits::default().max_entries,
                max_member_bytes,
            }),
            max_member_bytes,
            scanned: ScriptsScanned {
                note,
                ..ScriptsScanned::default()
            },
        }
    }

    fn push(
        &mut self,
        label: &MemberLabel,
        bytes: &[u8],
        scan_left: &mut usize,
        zips: &mut ZipAllowance,
    ) {
        let members = self.walk.push(bytes);
        self.scanned.scan_members(label, members, scan_left, zips);
    }

    /// Ends the walk: scans what is left (bytes that are not cpio are scanned
    /// raw as `unparsed`, a member cut off mid-body as far as it goes).
    /// `gap` if the bytes walked stop short of the stream's end.
    fn finish(
        self,
        label: &MemberLabel,
        unparsed: &str,
        gap: bool,
        scan_left: &mut usize,
        zips: &mut ZipAllowance,
    ) -> ScriptsScanned {
        let mut scanned = self.scanned;
        let (members, end) = self.walk.finish();
        scanned.scan_members(label, members, scan_left, zips);
        match end {
            cpio::StreamEnd::NotCpio { raw, more } => {
                if !raw.is_empty() {
                    let cut = more || gap;
                    scanned.scan_member(label.clone(), raw, unparsed, cut, zips);
                }
            }
            cpio::StreamEnd::Archive { halted, cut_short } => {
                let cut_short = cut_short.into_iter().collect();
                scanned.scan_members(label, cut_short, scan_left, zips);
                scanned.trailer = halted.is_none();
                scanned.limit_halt = matches!(
                    halted,
                    Some(cpio::CpioHalt::EntryLimit | cpio::CpioHalt::ByteLimit)
                );
            }
        }
        scanned
    }
}

impl ScriptsScanned {
    /// Scans each non-empty regular member (file type 0 included) and any
    /// non-empty install script, labelled `install script {name}{note}`, plus
    /// ` (cut short)` if only part of its body was read. Members that are not
    /// install scripts are scanned only while `scan_left` lasts.
    fn scan_members(
        &mut self,
        label: &MemberLabel,
        members: Vec<cpio::StreamedMember>,
        scan_left: &mut usize,
        zips: &mut ZipAllowance,
    ) {
        for member in members {
            let script = is_install_script(&member.name);
            // An unknown type is extracted as a regular file.
            let regular = member.is_regular_file() || member.mode & 0o170000 == 0;
            if !regular || member.data.is_empty() {
                self.script_alias |= script;
            }
            if !regular && !script {
                continue;
            }
            if member.end == cpio::MemberEnd::OverCap {
                self.over_cap = true;
                self.script_over_cap |= script;
            }
            if member.data.is_empty() {
                continue;
            }
            let len = member.data.len();
            if script {
                *scan_left = scan_left.saturating_sub(len);
            } else if len > *scan_left {
                self.skipped = true;
                continue;
            } else {
                *scan_left -= len;
            }
            let cut_note = match member.end {
                cpio::MemberEnd::Whole => "",
                cpio::MemberEnd::OverCap | cpio::MemberEnd::CutShort => " (cut short)",
            };
            self.scan_member(
                label.join(&member.name),
                member.data,
                &format!(
                    "install script {}{}{cut_note}",
                    shown_text(&member.name),
                    self.note
                ),
                member.end != cpio::MemberEnd::Whole,
                zips,
            );
        }
    }

    /// Scans `bytes` as [`ScriptFindings::scan`] does, except that a ZIP is
    /// read from `zips` and scored through its members alone, as a standalone
    /// zip's are. Sets `nested_gap` for what could not be read (§6.2).
    fn scan_member(
        &mut self,
        label: MemberLabel,
        bytes: Vec<u8>,
        prefix: &str,
        truncated: bool,
        zips: &mut ZipAllowance,
    ) {
        let ctx = ScanContext::from_member(label, bytes, truncated);
        self.nested_gap |= !unread_container_reasons(&ctx).is_empty();
        let read = zips.inspect(&ctx).is_some();
        if read {
            // Unsigned members stay unscored, as a bare Mach-O member is.
            let result = scan_context(&ctx, &zip_member_ruleset());
            self.findings.record(prefix, &result.signals);
        }
        // Text before a prefixed zip (a self-extracting script) is scanned too.
        let starts_as_zip = ctx
            .content
            .as_deref()
            .is_some_and(|c| c.starts_with(b"PK\x03\x04"));
        if !read || !starts_as_zip {
            let result = scan_context(&ctx, &embedded_content_ruleset());
            self.findings.record(prefix, &result.signals);
            // A plist member that would not parse is unchecked (#400); other
            // rules' gaps on extracted bytes are expected and not counted.
            self.nested_gap |= !truncated && result.coverage_gaps.contains(&launchd_gap());
        }
        // Reads the zip cached by `zips.inspect`, never again.
        let container = scan_context(&ctx, &uninspected_container_ruleset());
        // The container rule's own outcome only: ByteBudget and other rules'
        // incomplete marks are ctx-wide, from the scans above.
        self.nested_gap |= !container.signals.is_empty()
            || (container.coverage_gaps.iter()).any(|gap| match gap {
                CoverageGap::ByteBudget => false,
                CoverageGap::RuleIncomplete { rule } => rule == UNINSPECTED_CONTAINER_ID,
                _ => true,
            });
        zips.decoded = zips.decoded.saturating_add(ctx.decoded_bytes() as usize);
    }
}
