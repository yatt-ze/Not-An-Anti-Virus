//! `rules test` rendering.

use super::*;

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
pub(super) fn wrapped(lead: &str, names: &[String]) -> Vec<String> {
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
