//! `scan` of a folder.

use super::*;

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
