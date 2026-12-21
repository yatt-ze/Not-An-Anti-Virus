//! View logic: next steps and what each file was not checked for.

use super::*;

/// Something a file was not checked for, and what to do about it.
struct Item {
    what: String,
    next: Option<Next>,
}

impl View<'_> {
    pub(super) fn root(&self) -> String {
        self.style.text(&self.scan.root.display().to_string())
    }

    /// `p` shown relative to the target, or to its image.
    pub(super) fn label(&self, p: &Path) -> String {
        let root = &self.scan.root;
        let shown = match self.image {
            Some(_) => image_member(root, p),
            None => display_relative(root, p),
        };
        self.style.text(&shown)
    }

    fn is_main(&self, r: &ScanResult) -> bool {
        self.scan.primary.as_deref() == Some(r.path.as_path())
    }

    /// The label, with `(main)` after the main executable.
    pub(super) fn name(&self, r: &ScanResult) -> String {
        let l = self.label(&r.path);
        if self.is_main(r) {
            format!("{l} (main)")
        } else {
            l
        }
    }

    /// Whether anything about the target, not only a file, was left unchecked.
    pub(super) fn unit_incomplete(&self) -> bool {
        self.scan
            .results
            .iter()
            .any(|r| r.completeness != ScanCompleteness::Complete)
            || !self.scan.coverage_complete()
            || self.image.is_some_and(|i| !i.gaps.is_empty())
            || self.walk.is_some_and(|w| !w.gaps.is_empty())
    }

    /// The tier of the target as one unit.
    pub(super) fn unit_tier(&self) -> Tier {
        let worst = self.scan.worst().map(Tier::of);
        match worst {
            Some(t) if t.alert() => t,
            _ if self.unit_incomplete() => Tier::NotChecked,
            _ if self.scan.results.iter().any(|r| r.score > 0) => Tier::Minor,
            _ => Tier::Clean,
        }
    }

    /// What was not checked in `r`: its container signal, then its gaps.
    fn items(&self, r: &ScanResult) -> Vec<Item> {
        let style = self.style;
        // A disk image in a folder or bundle can be scanned on its own; a
        // member of a mounted image or the target itself cannot.
        let offer_scan = self.image.is_none()
            && self.scan.kind != TargetKind::File
            && !self.walk.is_some_and(|w| w.is_member(&r.path));
        let mut items = Vec::new();
        for s in r
            .signals
            .iter()
            .filter(|s| s.id == UNINSPECTED_CONTAINER_ID)
        {
            let reason = short_reason(s);
            let next = if offer_scan && is_mountable_image_signal(s) {
                Some(Next {
                    text: "To check it, run: ".into(),
                    cmd: Some(command("scan", &r.path)),
                })
            } else {
                reason.next.map(|text| Next { text, cmd: None })
            };
            items.push(Item {
                what: style.prose(&reason.what),
                next,
            });
        }
        for note in gap_notes(r) {
            items.push(Item {
                what: style.prose(&note),
                next: None,
            });
        }
        items
    }

    /// `r`'s scoring signals, highest weight first.
    pub(super) fn weighted<'r>(&self, r: &'r ScanResult) -> Vec<&'r MatchedSignal> {
        let mut v: Vec<&MatchedSignal> = r
            .signals
            .iter()
            .filter(|s| s.weight != 0 && s.id != UNINSPECTED_CONTAINER_ID)
            .collect();
        v.sort_by_key(|s| Reverse(s.weight));
        v
    }

    /// The reason column for a row: its highest-weight signal.
    pub(super) fn top_reason(&self, r: &ScanResult) -> String {
        self.weighted(r)
            .first()
            .map(|s| self.style.prose(&short_reason(s).what))
            .unwrap_or_default()
    }

    /// ` (didn't finish)`, dim, when `r` has a `rule-incomplete` gap for `rule`.
    pub(super) fn unfinished_tag(&self, r: &ScanResult, rule: &str) -> String {
        let hit = r
            .coverage_gaps
            .iter()
            .any(|g| matches!(g, nav_core::CoverageGap::RuleIncomplete { rule: x } if x == rule));
        if hit {
            format!("  {}", self.style.dim("(didn't finish)"))
        } else {
            String::new()
        }
    }

    /// One `reason  +W` line per scoring signal, indented by `indent`.
    pub(super) fn signal_lines(&self, r: &ScanResult, indent: usize) -> Vec<String> {
        let sigs = self.weighted(r);
        let reasons: Vec<String> = sigs
            .iter()
            .map(|s| self.style.prose(&short_reason(s).what))
            .collect();
        let w = reasons
            .iter()
            .map(|s| width(s))
            .max()
            .unwrap_or(0)
            .min(REASON_CAP);
        sigs.iter()
            .zip(&reasons)
            .map(|(s, reason)| {
                format!(
                    "{}{}  {:+}{}",
                    spaces(indent),
                    pad(reason, w),
                    s.weight,
                    self.unfinished_tag(r, &s.id)
                )
            })
            .collect()
    }

    /// `Not checked` items as lines at `indent`; each next step follows its item.
    pub(super) fn item_lines(&self, r: &ScanResult, indent: usize, label: &str) -> Vec<String> {
        let mut out = Vec::new();
        for item in self.items(r) {
            out.push(format!("{}{label}{}", spaces(indent), item.what));
            if let Some(n) = &item.next {
                out.push(format!(
                    "{}{}{}",
                    spaces(indent),
                    spaces(width(label)),
                    n.render(self.style)
                ));
            }
        }
        out
    }
}
