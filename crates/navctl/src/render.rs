//! Human rendering of `scan` and `rules test` (§5.8, §8): pure functions
//! from scan data and a [`Style`] to a `String`; printing happens in
//! [`crate::output`]. Every string from a path or a rule description goes
//! through `terminal_safe` before colour is added.

use std::cmp::Reverse;
use std::path::Path;

use nav_core::BudgetOutcome;
use nav_core::{
    gap_notes, is_mountable_image_signal, short_reason, terminal_safe, MatchedSignal,
    Recommendation, ScanCompleteness, ScanResult, TargetKind, TargetScan, HIGH_SCORE_THRESHOLD,
    MEDIUM_SCORE_THRESHOLD, UNINSPECTED_CONTAINER_ID,
};

use crate::diskimage::ImageReport;
use crate::ui::Ui;
use crate::walk_images::WalkImages;

/// Longest path shown in the path column before the reason moves to the next line.
const PATH_CAP: usize = 40;
/// Longest reason padded in a column; a longer one just overflows.
const REASON_CAP: usize = 64;
/// Width at which the list of clean names wraps.
const WRAP: usize = 78;

/// Colour and glyphs, both off for piped output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    pub color: bool,
    pub glyphs: bool,
}

impl Style {
    #[cfg(test)]
    pub const PLAIN: Style = Style {
        color: false,
        glyphs: false,
    };

    /// Colour on a terminal with `NO_COLOR` unset; glyphs on any terminal.
    pub fn detect() -> Style {
        let ui = Ui::detect();
        Style {
            color: ui.out_color,
            glyphs: ui.out_tty,
        }
    }

    fn paint(self, code: &str, s: &str) -> String {
        Ui::paint(self.color, code, s)
    }

    fn dim(self, s: &str) -> String {
        self.paint("2", s)
    }

    /// A path or name made safe to print.
    fn text(self, s: &str) -> String {
        terminal_safe(s).into_owned()
    }

    /// A description or note made safe to print; plain output keeps to ASCII
    /// punctuation. Never for paths.
    fn prose(self, s: &str) -> String {
        let safe = terminal_safe(s);
        if self.glyphs {
            safe.into_owned()
        } else {
            safe.replace(" — ", " - ")
        }
    }

    /// `s` cut to `max` characters, ending in an ellipsis.
    fn clip(self, s: &str, max: usize) -> String {
        if width(s) <= max {
            return s.to_string();
        }
        let (ell, keep) = if self.glyphs {
            ("…", max - 1)
        } else {
            ("...", max - 3)
        };
        format!("{}{ell}", s.chars().take(keep).collect::<String>())
    }

    fn dot(self) -> &'static str {
        if self.glyphs {
            "·"
        } else {
            "-"
        }
    }
}

/// What is rendered: the scan, the mounted image it came from if any, the
/// images a walk mounted if any, and the style.
pub struct View<'a> {
    pub scan: &'a TargetScan,
    pub image: Option<&'a ImageReport>,
    pub walk: Option<&'a WalkImages>,
    pub style: Style,
}

/// Verdict groups, most serious first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tier {
    HighRisk,
    Suspicious,
    NotChecked,
    Minor,
    Clean,
}

impl Tier {
    fn of(r: &ScanResult) -> Tier {
        match r.recommendation {
            Recommendation::NotifyAndSuggestQuarantine => Tier::HighRisk,
            Recommendation::Notify => Tier::Suspicious,
            Recommendation::NoAction if r.completeness != ScanCompleteness::Complete => {
                Tier::NotChecked
            }
            Recommendation::NoAction if r.score > 0 => Tier::Minor,
            Recommendation::NoAction => Tier::Clean,
        }
    }

    fn alert(self) -> bool {
        self <= Tier::Suspicious
    }

    fn glyph(self) -> &'static str {
        match self {
            Tier::HighRisk => "✖",
            Tier::Suspicious => "▲",
            Tier::NotChecked => "?",
            Tier::Minor => "·",
            Tier::Clean => "✓",
        }
    }

    fn code(self) -> &'static str {
        match self {
            Tier::HighRisk => "1;31",
            Tier::Suspicious => "1;33",
            Tier::NotChecked => "35",
            Tier::Minor => "2",
            Tier::Clean => "32",
        }
    }

    /// The word in a headline.
    fn word(self) -> &'static str {
        match self {
            Tier::HighRisk => "High risk",
            Tier::Suspicious => "Suspicious",
            Tier::NotChecked => "Not fully checked",
            Tier::Minor => "No action, minor signals",
            Tier::Clean => "No findings",
        }
    }

    /// The word in a group heading or a file block.
    fn group_word(self) -> &'static str {
        match self {
            Tier::Minor => "Minor signals",
            Tier::Clean => "No findings",
            t => t.word(),
        }
    }

    /// `text` led by the tier glyph, in the tier's colour.
    fn lead(self, style: Style, text: &str) -> String {
        if style.glyphs {
            style.paint(self.code(), &format!("{} {text}", self.glyph()))
        } else {
            text.to_string()
        }
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn files(n: usize) -> String {
    plural(n, "file", "files")
}

fn width(s: &str) -> usize {
    s.chars().count()
}

fn pad(s: &str, w: usize) -> String {
    format!("{s}{}", " ".repeat(w.saturating_sub(width(s))))
}

fn spaces(n: usize) -> String {
    " ".repeat(n)
}

/// `p` as one shell word. Plain when it only has characters that are safe
/// unquoted, single-quoted otherwise, and ANSI-C `$'...'` (all ASCII, exact
/// bytes) when it holds anything `terminal_safe` would replace or is not
/// UTF-8, so the pasted command names the same path. A relative path
/// starting with `-` gets `./`; a leading `~` or `=` is quoted.
fn shell_arg(p: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut bytes = p.as_os_str().as_bytes().to_vec();
    if bytes.first() == Some(&b'-') {
        bytes.splice(0..0, *b"./");
    }
    let Ok(s) = std::str::from_utf8(&bytes) else {
        return ansi_quote(&bytes);
    };
    if matches!(terminal_safe(s), std::borrow::Cow::Owned(_)) {
        return ansi_quote(&bytes);
    }
    let plain = |(i, c): (usize, char)| {
        c.is_ascii_alphanumeric() || "_./:@%+-".contains(c) || (i > 0 && (c == '~' || c == '='))
    };
    if !s.is_empty() && s.chars().enumerate().all(plain) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// `bytes` as a bash/zsh `$'...'` word: printable ASCII as is, `\\` and `'`
/// escaped, every other byte as `\xNN` (`\u` is not in bash 3.2).
fn ansi_quote(bytes: &[u8]) -> String {
    let mut out = String::from("$'");
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('\'');
    out
}

fn command(subcommand: &str, p: &Path) -> String {
    format!("navctl {subcommand} {}", shell_arg(p))
}

/// A next step: advice, optionally ending in a command to paste.
struct Next {
    text: String,
    cmd: Option<String>,
}

impl Next {
    fn render(&self, style: Style) -> String {
        let text = style.dim(&style.prose(&self.text));
        match &self.cmd {
            Some(c) => format!("{text}{}", style.paint("36", &terminal_safe(c))),
            None => text,
        }
    }
}

/// Something a file was not checked for, and what to do about it.
struct Item {
    what: String,
    next: Option<Next>,
}

impl View<'_> {
    fn root(&self) -> String {
        self.style.text(&self.scan.root.display().to_string())
    }

    /// `p` shown relative to the target, or to its image.
    fn label(&self, p: &Path) -> String {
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
    fn name(&self, r: &ScanResult) -> String {
        let l = self.label(&r.path);
        if self.is_main(r) {
            format!("{l} (main)")
        } else {
            l
        }
    }

    /// Whether anything about the target, not only a file, was left unchecked.
    fn unit_incomplete(&self) -> bool {
        self.scan
            .results
            .iter()
            .any(|r| r.completeness != ScanCompleteness::Complete)
            || !self.scan.coverage_complete()
            || self.image.is_some_and(|i| !i.gaps.is_empty())
            || self.walk.is_some_and(|w| !w.gaps.is_empty())
    }

    /// The tier of the target as one unit.
    fn unit_tier(&self) -> Tier {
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
    fn weighted<'r>(&self, r: &'r ScanResult) -> Vec<&'r MatchedSignal> {
        let mut v: Vec<&MatchedSignal> = r
            .signals
            .iter()
            .filter(|s| s.weight != 0 && s.id != UNINSPECTED_CONTAINER_ID)
            .collect();
        v.sort_by_key(|s| Reverse(s.weight));
        v
    }

    /// The reason column for a row: its highest-weight signal.
    fn top_reason(&self, r: &ScanResult) -> String {
        self.weighted(r)
            .first()
            .map(|s| self.style.prose(&short_reason(s).what))
            .unwrap_or_default()
    }

    /// ` (didn't finish)`, dim, when `r` has a `rule-incomplete` gap for `rule`.
    fn unfinished_tag(&self, r: &ScanResult, rule: &str) -> String {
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
    fn signal_lines(&self, r: &ScanResult, indent: usize) -> Vec<String> {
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
    fn item_lines(&self, r: &ScanResult, indent: usize, label: &str) -> Vec<String> {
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

/// A member label `<image>!path` shortened to `<image file name>!path`.
fn image_member(image: &Path, label: &Path) -> String {
    let label = label.display().to_string();
    let full = image.display().to_string();
    let name = image
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| full.clone());
    match label.strip_prefix(&full) {
        Some(rest) => format!("{name}{rest}"),
        None => label,
    }
}

/// `path` relative to `root` when it sits under it.
fn display_relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| path.display().to_string())
}

fn headline(view: &View, tier: Tier, name: &str, tagged: bool) -> String {
    let style = view.style;
    let word = tier.lead(style, tier.word());
    let tag = if tagged {
        format!(" {}", style.dim("(not fully checked)"))
    } else {
        String::new()
    };
    format!("{word}  {name}{tag}")
}

/// Blocks of lines joined by blank lines.
fn join_blocks(blocks: Vec<Vec<String>>) -> String {
    blocks
        .into_iter()
        .filter(|b| !b.is_empty())
        .map(|b| b.join("\n"))
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Notes about what the walk passed over or could not cover, one line each.
pub fn target_notes(view: &View, all_links: bool) -> Vec<String> {
    let style = view.style;
    let scan = view.scan;
    let root = view.root();
    let mut notes = Vec::new();
    if let BudgetOutcome::Exhausted(limits) = scan.budget {
        notes.push(format!(
            "Scan budget reached ({}); more of {root} was not scanned.",
            crate::output::limit_labels(limits).join(", ")
        ));
    }
    if !scan.unreadable.is_empty() {
        let paths: Vec<String> = scan.unreadable.iter().map(|p| view.label(p)).collect();
        notes.push(format!(
            "{} couldn't be read: {}",
            plural(paths.len(), "folder", "folders"),
            paths.join(", ")
        ));
    }
    if let Some(image) = view.image {
        for gap in &image.gaps {
            notes.push(format!("Partial coverage: {}", style.prose(gap)));
        }
    }
    let mut on_images = false;
    if let Some(walk) = view.walk {
        notes.extend(mounted_note(walk, |p| view.label(p)));
        // Unmounted images are already listed, with why, in the per-file block.
        notes.extend(mount_gap_notes(walk, |p| view.label(p)));
        on_images = !walk.mounted.is_empty();
    }
    notes.extend(nav_core::not_walked_notes(scan, all_links, on_images));
    notes
        .into_iter()
        .map(|n| style.dim(&style.text(&n)))
        .collect()
}

/// For `--json` stderr: the mounted images, mount gaps, then one line per
/// reason images were not mounted, naming them with `label`.
pub fn walk_notes(walk: &WalkImages, label: impl Fn(&Path) -> String) -> Vec<String> {
    let mut notes: Vec<String> = mounted_note(walk, &label).into_iter().collect();
    notes.extend(mount_gap_notes(walk, &label));
    let mut reasons: Vec<(&str, Vec<String>)> = Vec::new();
    for (path, why) in &walk.unmounted {
        match reasons.iter_mut().find(|(r, _)| r == why) {
            Some((_, names)) => names.push(label(path)),
            None => reasons.push((why, vec![label(path)])),
        }
    }
    for (why, names) in reasons {
        notes.push(format!(
            "{} not mounted, {why}: {}",
            plural(names.len(), "disk image", "disk images"),
            names.join(", ")
        ));
    }
    notes
}

/// One line per mount gap of a walk's images.
fn mount_gap_notes(walk: &WalkImages, label: impl Fn(&Path) -> String) -> Vec<String> {
    walk.gaps
        .iter()
        .map(|(path, gap)| format!("Partial coverage: {}: {gap}", label(path)))
        .collect()
}

/// The images a walk mounted and scanned, or nothing if it mounted none.
fn mounted_note(walk: &WalkImages, label: impl Fn(&Path) -> String) -> Option<String> {
    (!walk.mounted.is_empty()).then(|| {
        let names: Vec<String> = walk.mounted.iter().map(|p| label(p)).collect();
        format!(
            "{} mounted and scanned: {}",
            plural(names.len(), "disk image", "disk images"),
            names.join(", ")
        )
    })
}

fn dim_all(style: Style, lines: Vec<String>) -> Vec<String> {
    lines.into_iter().map(|l| style.dim(&l)).collect()
}

// ---------------------------------------------------------------- scan

/// `scan` of a folder: results grouped by tier, then notes.
pub fn scan_folder(view: &View, verbose: bool) -> String {
    let style = view.style;
    let by_tier = group_by_tier(view);
    let w = path_column_width(view, &by_tier, verbose);
    let mut blocks = vec![vec![format!(
        "Scanned {} in {}",
        files(view.scan.results.len()),
        view.root()
    )]];
    blocks.extend(tier_blocks(view, &by_tier, verbose, w));
    // A row shows one reason; point to the rest.
    let scored = by_tier
        .iter()
        .filter(|(t, _)| rows_shown(*t, verbose))
        .any(|(_, rs)| rs.iter().any(|r| r.score > 0));
    if scored {
        let next = Next {
            text: "Every reason behind a score: ".into(),
            cmd: Some("navctl rules test <file>".into()),
        };
        blocks.push(vec![next.render(style)]);
    }
    blocks.push(target_notes(view, true));
    join_blocks(blocks)
}

/// A tier and its results, worst score first.
type TierGroup<'a> = (Tier, Vec<&'a ScanResult>);

/// The non-empty tiers of `view`'s results, most serious first.
fn group_by_tier<'a>(view: &View<'a>) -> Vec<TierGroup<'a>> {
    let mut by_tier = Vec::new();
    for tier in [
        Tier::HighRisk,
        Tier::Suspicious,
        Tier::NotChecked,
        Tier::Minor,
        Tier::Clean,
    ] {
        let mut rs: Vec<&ScanResult> = view
            .scan
            .results
            .iter()
            .filter(|r| Tier::of(r) == tier)
            .collect();
        rs.sort_by_key(|r| (Reverse(r.score), view.label(&r.path)));
        if !rs.is_empty() {
            by_tier.push((tier, rs));
        }
    }
    by_tier
}

/// Whether a folder `scan` lists `t`'s files as rows.
fn rows_shown(t: Tier, verbose: bool) -> bool {
    t != Tier::Clean && (t != Tier::Minor || verbose)
}

/// Width of the path column: the longest listed label, capped.
fn path_column_width(view: &View, by_tier: &[TierGroup], verbose: bool) -> usize {
    by_tier
        .iter()
        .filter(|(t, _)| rows_shown(*t, verbose))
        .flat_map(|(_, rs)| rs.iter().map(|r| width(&view.label(&r.path))))
        .max()
        .unwrap_or(0)
        .min(PATH_CAP)
}

/// A block per listed tier, the `--verbose` clean list, then one block of
/// one-line summaries for the tiers not listed.
fn tier_blocks(view: &View, by_tier: &[TierGroup], verbose: bool, w: usize) -> Vec<Vec<String>> {
    let style = view.style;
    let mut blocks = Vec::new();
    let mut tail = Vec::new();
    for (tier, rs) in by_tier {
        let n = rs.len();
        if rows_shown(*tier, verbose) {
            let mut lines =
                vec![tier.lead(style, &format!("{} - {}", tier.group_word(), files(n)))];
            lines.extend(folder_rows(view, *tier, rs, w));
            blocks.push(lines);
        } else if *tier == Tier::Minor {
            tail.push(tier.lead(
                style,
                &format!(
                    "{} with minor signals, below the alert level (--verbose lists them)",
                    files(n)
                ),
            ));
        } else if !verbose {
            tail.push(tier.lead(style, &format!("{} with no findings", files(n))));
        }
    }
    // Clean paths are only listed with --verbose.
    if verbose {
        if let Some((_, rs)) = by_tier.iter().find(|(t, _)| *t == Tier::Clean) {
            let mut lines =
                vec![Tier::Clean.lead(style, &format!("No findings - {}", files(rs.len())))];
            lines.extend(rs.iter().map(|r| format!("  {}", view.label(&r.path))));
            blocks.push(lines);
        }
    }
    blocks.push(tail);
    blocks
}

/// Rows of one folder group: path column, then reason (and score), or the
/// not-checked items.
fn folder_rows(view: &View, tier: Tier, rs: &[&ScanResult], w: usize) -> Vec<String> {
    let style = view.style;
    let reasons: Vec<String> = rs
        .iter()
        .map(|r| match tier {
            // An unscored not-checked row shows only what wasn't checked.
            Tier::NotChecked if r.score <= 0 => String::new(),
            _ => style.clip(&view.top_reason(r), REASON_CAP),
        })
        .collect();
    let rw = reasons
        .iter()
        .map(|s| width(s))
        .max()
        .unwrap_or(0)
        .min(REASON_CAP);
    let sw = rs
        .iter()
        .map(|r| r.score.to_string().len())
        .max()
        .unwrap_or(0);
    let mut out = Vec::new();
    for (r, reason) in rs.iter().zip(&reasons) {
        let label = view.label(&r.path);
        let (first, rest) = if width(&label) <= w {
            (format!("  {}  ", pad(&label, w)), spaces(w + 4))
        } else {
            out.push(format!("  {label}"));
            (spaces(w + 4), spaces(w + 4))
        };
        if tier == Tier::NotChecked {
            // A score leads with the finding behind it; what wasn't checked
            // follows.
            let mut lines = Vec::new();
            if let Some(s) = view.weighted(r).first().filter(|_| r.score > 0) {
                lines.push(format!(
                    "{}  {:>sw$}{}",
                    pad(reason, rw),
                    r.score,
                    view.unfinished_tag(r, &s.id)
                ));
            }
            lines.extend(view.item_lines(r, 0, ""));
            if lines.is_empty() {
                lines.push("not fully checked".to_string());
            }
            for (i, l) in lines.iter().enumerate() {
                out.push(format!("{}{l}", if i == 0 { &first } else { &rest }));
            }
        } else {
            let tag = if r.completeness != ScanCompleteness::Complete {
                format!("  {}", style.dim("(not fully checked)"))
            } else {
                String::new()
            };
            out.push(format!("{first}{}  {:>sw$}{tag}", pad(reason, rw), r.score));
        }
    }
    out
}

/// `scan` of one file, a bundle or a mounted image: a headline and reasons.
pub fn scan_unit(view: &View, verbose: bool) -> String {
    let scan = view.scan;
    let style = view.style;
    let tier = view.unit_tier();
    let root = view.root();
    if scan.kind == TargetKind::File && view.image.is_none() {
        return join_blocks(vec![
            file_body(view, &scan.results[0], tier),
            target_notes(view, bundle_links(view, verbose)),
        ]);
    }
    let unit = if view.image.is_some() {
        "disk image"
    } else {
        "app"
    };
    if tier == Tier::Clean && !verbose {
        let line = format!(
            "{} {}",
            headline(view, tier, &root, false),
            style.dim(&format!("({unit}, {})", files(scan.results.len())))
        );
        return join_blocks(vec![
            vec![line],
            target_notes(view, bundle_links(view, verbose)),
        ]);
    }
    let tagged = tier.alert() && view.unit_incomplete();
    let mut lines = vec![headline(view, tier, &root, tagged)];
    lines.extend(unit_member_lines(view, unit, verbose));
    if tier.alert() {
        lines.push(format!(
            "  Full breakdown: {}",
            style.paint("36", &terminal_safe(&command("rules test", &scan.root)))
        ));
    }
    join_blocks(vec![lines, target_notes(view, bundle_links(view, verbose))])
}

/// The summary line of a bundle or image, then the members it lists and
/// the counts of the ones it does not.
fn unit_member_lines(view: &View, unit: &str, verbose: bool) -> Vec<String> {
    let scan = view.scan;
    let by = |t: Tier| scan.results.iter().filter(|r| Tier::of(r) == t).count();
    let mut summary = format!("{}, {}", capital(unit), files(scan.results.len()));
    for t in [Tier::HighRisk, Tier::Suspicious, Tier::NotChecked] {
        match (t, by(t)) {
            (_, 0) => {}
            (Tier::NotChecked, k) => summary.push_str(&format!(", {k} not fully checked")),
            (Tier::HighRisk, k) => summary.push_str(&format!(", {k} high risk")),
            (_, k) => summary.push_str(&format!(", {k} suspicious")),
        }
    }
    let listed = |t: Tier| t.alert() || t == Tier::NotChecked || (verbose && t == Tier::Minor);
    let mut members: Vec<&ScanResult> = scan
        .results
        .iter()
        .filter(|r| listed(Tier::of(r)))
        .collect();
    members.sort_by_key(|r| (Tier::of(r), Reverse(r.score), view.label(&r.path)));
    let colon = if members.is_empty() { "" } else { ":" };
    let mut lines = vec![format!("  {summary}{colon}")];
    for r in &members {
        lines.push(format!("  {}", view.name(r)));
        lines.extend(member_lines(view, r));
    }
    let minor = by(Tier::Minor);
    if minor > 0 && !verbose {
        lines.push(format!(
            "  {} with minor signals (--verbose lists them)",
            files(minor)
        ));
    }
    let clean: Vec<&ScanResult> = scan
        .results
        .iter()
        .filter(|r| Tier::of(r) == Tier::Clean)
        .collect();
    if !clean.is_empty() {
        lines.push(format!("  {} with no findings", files(clean.len())));
        if verbose {
            lines.extend(clean.iter().map(|r| format!("    {}", view.name(r))));
        }
    }
    lines
}

/// Links that stay inside a bundle or image are noted only with `--verbose`.
fn bundle_links(view: &View, verbose: bool) -> bool {
    verbose || (view.scan.kind != TargetKind::Bundle && view.image.is_none())
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}

/// Lines under a member of a bundle or image: its signals, or what was not
/// checked.
fn member_lines(view: &View, r: &ScanResult) -> Vec<String> {
    let mut lines = view.signal_lines(r, 6);
    if Tier::of(r) == Tier::NotChecked || r.completeness != ScanCompleteness::Complete {
        lines.extend(view.item_lines(r, 6, ""));
    }
    lines
}

/// Everything under the headline for a single file.
fn file_body(view: &View, r: &ScanResult, tier: Tier) -> Vec<String> {
    let style = view.style;
    let incomplete = r.completeness != ScanCompleteness::Complete;
    let mut lines = vec![headline(
        view,
        tier,
        &view.root(),
        tier.alert() && incomplete,
    )];
    match tier {
        Tier::Clean => {}
        Tier::Minor => {
            let sigs = view.weighted(r);
            let alerts = format!("alerts start at {MEDIUM_SCORE_THRESHOLD}");
            if let [only] = sigs.as_slice() {
                lines.push(format!(
                    "  {} ({}; {alerts})",
                    style.prose(&short_reason(only).what),
                    r.score
                ));
            } else {
                lines.extend(view.signal_lines(r, 2));
                lines.push(style.dim(&format!("  Score {}; {alerts}.", r.score)));
            }
        }
        _ => {
            lines.extend(view.signal_lines(r, 2));
            if incomplete || tier == Tier::NotChecked {
                lines.extend(view.item_lines(r, 2, ""));
            }
            if tier.alert() {
                lines.push(format!(
                    "  Full breakdown: {}",
                    style.paint("36", &terminal_safe(&command("rules test", &r.path)))
                ));
            }
        }
    }
    lines
}

// ---------------------------------------------------------- rules test

/// `rules test`: the headline, then a block per file that has something to
/// show, the clean names, notes and (for several files) how the score reads.
pub fn rules_test(view: &View) -> String {
    let scan = view.scan;
    let style = view.style;
    let tier = view.unit_tier();
    let worst = scan.worst().expect("non-empty results");
    let completeness = match worst.completeness {
        ScanCompleteness::Complete if view.unit_incomplete() => ScanCompleteness::Partial,
        c => c,
    };
    let dot = style.dot();
    let completeness = format!("completeness {}", completeness_str(completeness));

    if scan.kind == TargetKind::File && view.image.is_none() {
        return rules_test_file(view, tier, &completeness);
    }

    let unit = match (view.image, scan.kind) {
        (Some(_), _) => "Disk image".to_string(),
        (None, TargetKind::Bundle) => "App".to_string(),
        _ => "Folder".to_string(),
    };
    let mut what = format!("{unit}, {}", files(scan.results.len()));
    if let Some(p) = &scan.primary {
        what.push_str(&format!(", main executable {}", view.label(p)));
    }
    let head = vec![
        headline(
            view,
            tier,
            &view.root(),
            tier.alert() && view.unit_incomplete(),
        ),
        style.dim(&format!(
            "  {what} {dot} worst score {} {dot} {completeness}",
            worst.score
        )),
    ];
    let mut blocks = vec![head];
    blocks.extend(rules_test_blocks(view));
    blocks.push(target_notes(view, true));
    blocks.push(dim_all(
        style,
        vec![format!(
            "The score is the worst file's, never a sum. Suspicious from \
             {MEDIUM_SCORE_THRESHOLD}; high risk from {HIGH_SCORE_THRESHOLD} with two kinds of evidence."
        )],
    ));
    join_blocks(blocks)
}

/// `rules test` of a single file: the headline and its full breakdown.
fn rules_test_file(view: &View, tier: Tier, completeness: &str) -> String {
    let r = &view.scan.results[0];
    let dot = view.style.dot();
    let mut head = vec![
        headline(
            view,
            tier,
            &view.root(),
            tier.alert() && view.unit_incomplete(),
        ),
        view.style
            .dim(&format!("  Score {} {dot} {completeness}", r.score)),
    ];
    let body = block_body(view, r, 2);
    if !body.is_empty() {
        head.push(String::new());
        head.extend(body);
    }
    join_blocks(vec![head, target_notes(view, true)])
}

/// A block per file with findings, worst first, then the clean names.
fn rules_test_blocks(view: &View) -> Vec<Vec<String>> {
    let scan = view.scan;
    let style = view.style;
    let mut shown: Vec<&ScanResult> = scan
        .results
        .iter()
        .filter(|r| Tier::of(r) != Tier::Clean)
        .collect();
    shown.sort_by_key(|r| (Tier::of(r), Reverse(r.score), view.label(&r.path)));
    let mut blocks = Vec::new();
    for r in shown {
        let t = Tier::of(r);
        let title = format!(
            "  {}  {}",
            view.name(r),
            style.dim(&format!("{}, score {}", t.group_word(), r.score))
        );
        let mut lines = vec![title];
        lines.extend(block_body(view, r, 4));
        blocks.push(lines);
    }
    let clean: Vec<String> = scan
        .results
        .iter()
        .filter(|r| Tier::of(r) == Tier::Clean)
        .map(|r| view.name(r))
        .collect();
    if !clean.is_empty() {
        blocks.push(wrapped(&format!("No findings ({}): ", clean.len()), &clean));
    }
    blocks
}

/// A file's `+W  rule-id` entries with their indicators, then what was not
/// inspected.
fn block_body(view: &View, r: &ScanResult, indent: usize) -> Vec<String> {
    let mut sigs: Vec<&MatchedSignal> = r
        .signals
        .iter()
        .filter(|s| s.id != UNINSPECTED_CONTAINER_ID)
        .collect();
    sigs.sort_by_key(|s| Reverse(s.weight));
    let mut lines = Vec::new();
    for s in sigs {
        lines.push(format!(
            "{}{:>4}  {}{}",
            spaces(indent),
            format!("{:+}", s.weight),
            view.style.text(&s.id),
            view.unfinished_tag(r, &s.id)
        ));
        for clause in nav_core::reason_clauses(&s.description) {
            lines.push(format!(
                "{}{}",
                spaces(indent + 6),
                view.style.prose(&clause)
            ));
        }
    }
    lines.extend(view.item_lines(r, indent, "Not inspected: "));
    lines
}

/// `names` joined by `, ` and wrapped, the first line led by `lead`.
fn wrapped(lead: &str, names: &[String]) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = lead.to_string();
    let indent = width(lead).min(24);
    for (i, name) in names.iter().enumerate() {
        let piece = if i + 1 < names.len() {
            format!("{name}, ")
        } else {
            name.clone()
        };
        if width(&cur) + width(piece.trim_end()) > WRAP && cur.trim() != lead.trim() {
            lines.push(cur.trim_end().to_string());
            cur = spaces(indent);
        }
        cur.push_str(&piece);
    }
    lines.push(cur.trim_end().to_string());
    lines
}

fn completeness_str(c: ScanCompleteness) -> &'static str {
    match c {
        ScanCompleteness::Complete => "Complete",
        ScanCompleteness::Partial => "Partial",
        ScanCompleteness::Indeterminate => "Indeterminate",
    }
}

#[cfg(test)]
mod tests;
