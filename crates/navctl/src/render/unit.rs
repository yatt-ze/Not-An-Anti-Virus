//! `scan` of one file, a bundle or a mounted image.

use super::*;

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
