use super::*;

/// Ceiling on what the script rule can contribute — the sub-scan total climbs
/// fast when several markers match, and Phase 0a scoring is a plain sum (§12).
pub(super) const MAX_SCRIPT_WEIGHT: i32 = 20;

/// Weight for `Scripts` that Installer runs overrunning the read-back budget:
/// cut by their share before the cpio trailer, or holding a script longer
/// than the per-member scan cap (§5.2, §6.2).
/// Corroboration only: below Notify alone; with `unsigned-installer-package`
/// it reaches Notify across two categories (§5.1).
pub(super) const INSTALLER_SCRIPTS_STARVED_WEIGHT: i32 = 10;

/// Scores a package's install scripts and `Distribution` JavaScript.
pub struct InstallerScriptRule;

impl Rule for InstallerScriptRule {
    fn id(&self) -> &'static str {
        "installer-script-suspicious"
    }

    fn category(&self) -> SignalCategory {
        SignalCategory::StaticSuspicion
    }

    fn evaluate(&self, ctx: &ScanContext) -> Result<Option<MatchedSignal>, RuleOutcome> {
        self.evaluate_with(ctx, &xar::XarLimits::default())
    }

    /// A truncated prefix that isn't even a xar archive has no scripts this
    /// rule could have missed past the cap.
    fn covers_truncation(&self, ctx: &ScanContext) -> bool {
        ctx.content
            .as_deref()
            .is_some_and(|c| !xar::has_xar_magic(c))
    }
}

impl InstallerScriptRule {
    /// [`Rule::evaluate`] under the given xar `limits`.
    pub(super) fn evaluate_with(
        &self,
        ctx: &ScanContext,
        limits: &xar::XarLimits,
    ) -> Result<Option<MatchedSignal>, RuleOutcome> {
        self.evaluate_limited(ctx, limits, &mut ZipAllowance::new(&ZipLimits::default()))
    }

    /// [`Rule::evaluate`] under xar `limits`, every ZIP among `Scripts`
    /// members read from `zips`.
    pub(super) fn evaluate_limited(
        &self,
        ctx: &ScanContext,
        limits: &xar::XarLimits,
        zips: &mut ZipAllowance,
    ) -> Result<Option<MatchedSignal>, RuleOutcome> {
        let content = ctx.content.as_ref().ok_or(RuleOutcome::NotApplicable)?;

        let Some(archive) = parse_within(ctx, content, limits) else {
            return Ok(None); // not a package
        };
        // A halted walk's entries are scanned; the halt itself is a gap, so
        // the result is never "clean" (§10, §11.8, #362).
        let halted = !archive.is_complete();

        // Read-back first, member zips from what the allowance has left past it.
        let left = usize::try_from(ctx.allowance_left()).unwrap_or(usize::MAX);
        let read_back = limits.max_read_back_bytes.min(left);
        let zip_left = zips.left.min(left - read_back);
        let read_back_lowered = read_back < limits.max_read_back_bytes;
        let lowered = read_back_lowered || zip_left < zips.left;
        zips.left = zip_left;
        let limits = &xar::XarLimits {
            max_read_back_bytes: read_back,
            ..*limits
        };
        let mut unreadable = false;
        let mut budget = xar::ReadBudget::new(limits);

        let mut entries = Vec::new();
        let wanted = archive
            .metadata_entries()
            .filter(|e| matches!(e.name.as_str(), "Scripts" | "Distribution"));
        for (toc_index, entry) in wanted.enumerate() {
            // `Scripts` holds a nested gzip: sorted and read as one.
            let nested = entry.name == "Scripts";
            // Read through `ctx`, past `content` if need be (§6.2).
            let cost = budget.entry_allowance(ctx, &archive, entry, nested).ok();
            unreadable |= cost.is_none();
            entries.push(Wanted {
                toc_index,
                entry,
                nested,
                cost,
            });
        }

        let is_file = |w: &Wanted| w.entry.kind != xar::XarKind::Directory;
        // First `Scripts` in TOC order for each path, as Installer resolves it.
        let mut scripts_by_path: HashMap<&str, usize> = HashMap::new();
        for (i, w) in entries.iter().enumerate() {
            if w.entry.name == "Scripts" && is_file(w) {
                scripts_by_path.entry(w.entry.path.as_str()).or_insert(i);
            }
        }
        let readable_scripts = entries
            .iter()
            .filter(|w| w.entry.name == "Scripts" && w.cost.is_some())
            .count();

        let mut taken = vec![false; entries.len()];
        let mut seen = HashSet::new();
        let mut found_by_entry: Vec<(usize, ScriptFindings)> = Vec::new();

        // The entries Installer runs go first, so padding elsewhere cannot
        // shrink their allowance (§5.2).
        let mut installer_scripts = Vec::new();
        let mut refs_trusted = false;
        let first_dist = entries
            .iter()
            .position(|w| w.entry.name == "Distribution" && w.entry.depth == 0 && is_file(w));
        if let Some(d) = first_dist {
            taken[d] = true;
            let dist = &entries[d];
            if dist.cost.is_some() {
                seen.insert(range_key(dist.entry));
                // Its pkg-refs name Scripts that still need a share.
                budget.start_share(if readable_scripts > 0 { 2 } else { 1 });
                let mut found = ScriptFindings::default();
                let resolve = |path: &str| {
                    scripts_by_path
                        .get(format!("{path}/Scripts").as_str())
                        .copied()
                        .filter(|j| entries[*j].cost.is_some())
                };
                let query = RefQuery {
                    max: readable_scripts,
                    resolve: &resolve,
                };
                match scan_distribution_entry(
                    ctx,
                    &archive,
                    dist.entry,
                    &mut budget,
                    &mut found,
                    Some(&query),
                ) {
                    Ok(Some(refs)) => {
                        refs_trusted = true;
                        for j in refs {
                            if !taken[j] {
                                taken[j] = true;
                                installer_scripts.push(j);
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(_) => unreadable = true,
                }
                found_by_entry.push((dist.toc_index, found));
            }
        } else if let Some(j) = entries
            .iter()
            .position(|w| w.entry.name == "Scripts" && w.entry.depth == 0 && is_file(w))
        {
            taken[j] = true;
            installer_scripts.push(j);
        }

        let rest: Vec<usize> = (0..entries.len()).filter(|i| !taken[*i]).collect();
        let mut starved = false;
        // Without a trusted reference set, Installer may run any `Scripts`.
        let rest_runs = first_dist.is_some() && !refs_trusted;
        for (runs, group) in [(true, installer_scripts), (rest_runs, rest)] {
            // Cheapest to read first: small real entries are read in full
            // before large or padded ones, and their unused allowance carries
            // forward. Ties go to the shallower, then the earlier TOC entry. An
            // entry that cannot be read at all takes no share, and a repeat of
            // an already-read heap range takes none either.
            let mut work: Vec<usize> = group
                .into_iter()
                .filter(|i| entries[*i].cost.is_some())
                .collect();
            work.sort_by_key(|i| (entries[*i].cost, entries[*i].entry.depth, *i));
            work.retain(|i| seen.insert(range_key(entries[*i].entry)));

            let total = work.len();
            let scripts = work.iter().filter(|i| entries[**i].nested).count();
            for (rank, i) in work.into_iter().enumerate() {
                budget.start_entry(total - rank);
                let mut found = ScriptFindings::default();
                let result = if entries[i].nested {
                    let (result, overrun) = scan_scripts_entry(
                        ctx,
                        &archive,
                        entries[i].entry,
                        &mut budget,
                        limits.max_entry_bytes,
                        zips,
                        &mut found,
                    );
                    // Reported once per package (§5.2, #112, #123); a cut
                    // under the file's allowance is a gap, not a finding.
                    if runs && overrun && !starved && !read_back_lowered {
                        starved = true;
                        let s = if scripts == 1 { "" } else { "s" };
                        found.add(
                            INSTALLER_SCRIPTS_STARVED_WEIGHT,
                            format!(
                                "scripts Installer runs exceed the read budget ({scripts} component{s})"
                            ),
                        );
                    }
                    result
                } else {
                    scan_distribution_entry(
                        ctx,
                        &archive,
                        entries[i].entry,
                        &mut budget,
                        &mut found,
                        None,
                    )
                    .map(|_| ())
                };
                unreadable |= result.is_err();
                found_by_entry.push((entries[i].toc_index, found));
            }
        }

        ctx.add_decoded(budget.decoded().saturating_add(zips.take_decoded()));
        if lowered && unreadable {
            ctx.note_allowance_hit();
        }

        // Merged in TOC order, so the report does not depend on read order.
        found_by_entry.sort_by_key(|(toc_index, _)| *toc_index);
        let mut findings = ScriptFindings::default();
        for (_, found) in found_by_entry {
            findings.absorb(found);
        }

        let gap = unreadable || halted;
        // Nothing scored: clean only if every entry was actually read.
        if findings.descriptions.is_empty() || findings.total <= 0 {
            return if gap {
                Err(RuleOutcome::NotApplicable)
            } else {
                Ok(None)
            };
        }
        // A finding outranks the gap, but the gap is still reported (§11.8).
        if gap {
            ctx.mark_incomplete(self.id());
        }

        Ok(Some(MatchedSignal {
            id: self.id().to_string(),
            weight: findings.total.min(MAX_SCRIPT_WEIGHT),
            description: findings.descriptions.join("; "),
            category: self.category(),
        }))
    }
}
