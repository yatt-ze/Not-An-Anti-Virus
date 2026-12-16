//! `corpus compare`: build base and new navctl, scan the corpus with each,
//! diff.

use std::path::Path;
use std::process::ExitCode;

use anyhow::Result;

use super::diff::DiffReport;
use super::scan::Summary;
use super::{diff, parse, scan, CompareArgs};
use crate::build::{build_pair, repo_root, resolve_dirs, PairSpec};
use crate::compare_tail::{warm_up, write_report};

pub fn run(args: CompareArgs) -> Result<ExitCode> {
    // Before resolve_dirs, which may create the output dir inside a root.
    let planned = scan::plan_roots(&args.tuning)?;
    let repo = repo_root(Path::new("."))?;
    let (target_dir, out_dir) = resolve_dirs(&repo, args.out_dir.as_deref(), "xtask-corpus")?;
    let (navctl_base, navctl_new) = build_pair(&PairSpec {
        repo: &repo,
        base_rev: &args.base,
        out_dir: &out_dir,
        new_target: &target_dir,
        base_target: &repo.join("target/xtask-corpus/base-target"),
        stale_root: &repo.join("target/xtask-corpus"),
    })?;
    let base_jsonl = out_dir.join("base.jsonl");
    let new_jsonl = out_dir.join("new.jsonl");
    warm_up(&navctl_base, &out_dir, |t| {
        scan::run(t, &planned, args.tuning.jobs)
    })?;
    let targets = [
        scan::Target {
            navctl: &navctl_base,
            out: &base_jsonl,
        },
        scan::Target {
            navctl: &navctl_new,
            out: &new_jsonl,
        },
    ];
    let summaries = scan::run(&targets, &planned, args.tuning.jobs)?;

    let report = diff::diff_scans(
        &parse::load_scan(&base_jsonl)?,
        &parse::load_scan(&new_jsonl)?,
    );
    let (text, code) = finish(&report, &summaries);
    write_report(&out_dir, "diff.txt", &text)?;
    Ok(code)
}

/// The `diff.txt` text and exit status: the diff, then a line per failed
/// chunk. Exit 2 unless the diff passes and no chunk failed on either build.
pub(super) fn finish(report: &DiffReport, summaries: &[Summary]) -> (String, ExitCode) {
    let mut text = diff::render(report, false);
    text.push_str(&scan::failure_lines(summaries));
    let code = diff::gate_exit(scan::all_clean(summaries) && report.passed());
    (text, code)
}

#[cfg(test)]
mod tests;
