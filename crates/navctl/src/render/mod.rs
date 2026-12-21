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
use crate::shellquote::shell_arg;
use crate::ui::Ui;
use crate::walk_images::WalkImages;

/// Longest path shown in the path column before the reason moves to the next line.
const PATH_CAP: usize = 40;
/// Longest reason padded in a column; a longer one just overflows.
const REASON_CAP: usize = 64;
/// Width at which the list of clean names wraps.
const WRAP: usize = 78;

mod folder;
mod notes;
mod rules_test;
mod style;
mod unit;
mod view;

pub use folder::scan_folder;
pub use notes::{budget_labels, budget_warning, target_notes, unreadable_note, walk_notes};
pub use rules_test::rules_test;
pub use style::Style;
use style::Tier;
pub use unit::scan_unit;

/// What is rendered: the scan, the mounted image it came from if any, the
/// images a walk mounted if any, and the style.
pub struct View<'a> {
    pub scan: &'a TargetScan,
    pub image: Option<&'a ImageReport>,
    pub walk: Option<&'a WalkImages>,
    pub style: Style,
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

fn dim_all(style: Style, lines: Vec<String>) -> Vec<String> {
    lines.into_iter().map(|l| style.dim(&l)).collect()
}

#[cfg(test)]
mod tests;
