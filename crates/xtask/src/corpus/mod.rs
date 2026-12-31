//! `cargo xtask corpus`: scan a large set of real files with navctl builds
//! and diff the verdicts, as the benign false-positive regression gate.
//! Exit status: 0 gate passed, 2 gate failed (see `diff`), 1 tool error.

mod compare;
pub(crate) mod diff;
pub(crate) mod parse;
pub(crate) mod plan;
pub(crate) mod scan;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Subcommand};

#[derive(Subcommand)]
pub enum CorpusCommand {
    /// Scan roots with one navctl build into a JSONL file; exit 2 if navctl
    /// failed on a chunk.
    Scan(ScanArgs),
    /// Diff two JSONL scans; exit 2 on a regression, a missing file, lost
    /// target coverage, conflicting rows for one path or an empty base.
    Diff(DiffArgs),
    /// Build base and new navctl, scan both, diff.
    Compare(CompareArgs),
}

/// Options shared by every command that runs scans.
#[derive(Args, Clone)]
pub struct Tuning {
    /// Worker threads (default: available parallelism).
    #[arg(long)]
    pub jobs: Option<usize>,
    /// Directories with this many files or more are split into children
    /// (keeps chunks parallel, and under the 50,000-file default for a base
    /// navctl without budget flags).
    #[arg(long, default_value_t = 45_000)]
    pub split_at: usize,
    /// Files or directories to scan (default on macOS: system and app dirs).
    pub roots: Vec<PathBuf>,
}

#[derive(Args)]
pub struct ScanArgs {
    /// navctl binary to run.
    #[arg(long)]
    navctl: PathBuf,
    /// Output JSONL path; per-chunk errors go to `<out>.err`.
    #[arg(long)]
    out: PathBuf,
    #[command(flatten)]
    tuning: Tuning,
}

#[derive(Args)]
pub struct DiffArgs {
    base: PathBuf,
    new: PathBuf,
    /// Print every changed file instead of the first 200.
    #[arg(long)]
    all: bool,
}

#[derive(Args)]
pub struct CompareArgs {
    /// Git revision of the base build.
    #[arg(long, default_value = "origin/main")]
    base: String,
    /// Output directory (default: `target/xtask-corpus/<unix-seconds>[-N]`).
    #[arg(long)]
    out_dir: Option<PathBuf>,
    #[command(flatten)]
    tuning: Tuning,
}

pub fn run(cmd: CorpusCommand) -> Result<ExitCode> {
    match cmd {
        CorpusCommand::Scan(a) => {
            let planned = scan::plan_roots(&a.tuning)?;
            let target = scan::Target {
                navctl: &a.navctl,
                out: &a.out,
            };
            let summaries = scan::run(&[target], &planned, a.tuning.jobs)?;
            Ok(diff::gate_exit(scan::all_clean(&summaries)))
        }
        CorpusCommand::Diff(a) => {
            let base = parse::load_scan(&a.base)?;
            let new = parse::load_scan(&a.new)?;
            let report = diff::diff_scans(&base, &new);
            print!("{}", diff::render(&report, a.all));
            Ok(report.exit_code())
        }
        CorpusCommand::Compare(a) => compare::run(a),
    }
}
