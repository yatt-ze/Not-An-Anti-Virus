//! `cargo xtask benign`: fetch, verify, prepare, survey and compare the benign set
//! (§11.1b). Exit status: 0 ok, 2 an item is missing, unrecorded or corrupt,
//! 1 tool error. Items needing a refresh are reported, not failed.

mod compare;
mod fetch;
mod manifest;
mod prepare;
pub(crate) mod vm;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};

use crate::build::require_utf8;
use crate::paths::or_home;
use manifest::Manifest;

#[derive(Subcommand)]
pub enum BenignCommand {
    /// Fill the download cache from the manifest (VM only).
    Fetch(FetchArgs),
    /// Re-hash the download cache; no network (VM only).
    Verify(CommonArgs),
    /// Unpack cached items under `~/nav-benign/<id>/` for the survey script (VM only).
    Prepare(PrepareArgs),
    /// Build base and new navctl, scan the cached set with both, diff (VM only).
    Compare(CompareArgs),
    /// Run the survey or the comparison in a throwaway clone of the golden Tart VM (host side).
    #[command(subcommand)]
    Vm(vm::VmCommand),
}

#[derive(Args)]
pub struct CompareArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// Git revision of the base build.
    #[arg(long, default_value = "origin/main")]
    base: String,
    /// Output directory (default: `target/xtask-benign/<unix-seconds>[-N]`).
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// Staging directory for the scanned files (default: ~/nav-benign-scan).
    #[arg(long)]
    stage: Option<PathBuf>,
    /// Worker threads (default: available parallelism).
    #[arg(long)]
    jobs: Option<usize>,
}

#[derive(Args)]
pub struct PrepareArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// Output dir (default: ~/nav-benign).
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Args)]
pub struct CommonArgs {
    /// Manifest path (default: nav-core/fixtures/real-world/benign.toml).
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Cache dir (default: ~/nav-benign-cache).
    #[arg(long)]
    cache: Option<PathBuf>,
}

#[derive(Args)]
pub struct FetchArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// Accept new bytes and rewrite sha256/bytes in the manifest file.
    #[arg(long)]
    record: bool,
}

impl CommonArgs {
    fn manifest_path(&self) -> PathBuf {
        self.manifest
            .clone()
            .unwrap_or_else(|| crate::malware::real_world_dir().join("benign.toml"))
    }

    fn cache_dir(&self) -> Result<PathBuf> {
        text_dir(
            "cache dir",
            or_home(self.cache.clone(), "nav-benign-cache")?,
        )
    }
}

/// `dir` made absolute; fails if that is not valid UTF-8, because paths under
/// it are passed to git as text. `what` names it in the error.
fn text_dir(what: &str, dir: PathBuf) -> Result<PathBuf> {
    let dir = std::path::absolute(dir).context("reading current directory")?;
    require_utf8(what, &dir)?;
    Ok(dir)
}

/// Design section cited when a command refuses to run outside the VM.
const SECTION: &str = "§11.1b";

fn ensure_vm() -> Result<()> {
    crate::vm::ensure_vm(SECTION)
}

pub fn run(cmd: BenignCommand) -> Result<ExitCode> {
    match cmd {
        BenignCommand::Fetch(a) => {
            ensure_vm()?;
            let path = a.common.manifest_path();
            let manifest = Manifest::load(&path)?;
            let items = manifest.refs();
            let record = fetch::Record { manifest: &path };
            let cache = a.common.cache_dir()?;
            let summary = fetch::fetch(&items, &cache, &fetch::REAL, a.record.then_some(&record))?;
            Ok(summary.finish())
        }
        BenignCommand::Verify(a) => {
            ensure_vm()?;
            let manifest = Manifest::load(&a.manifest_path())?;
            let items = manifest.refs();
            Ok(fetch::verify(&items, &a.cache_dir()?)?.finish())
        }
        BenignCommand::Prepare(a) => {
            ensure_vm()?;
            let manifest = Manifest::load(&a.common.manifest_path())?;
            let items = manifest.refs();
            let out = or_home(a.out, "nav-benign")?;
            let report = prepare::prepare(&items, &a.common.cache_dir()?, &out)?;
            println!("{} ok, {} failed", report.ok, report.failed);
            Ok(ExitCode::from(if report.failed > 0 { 2 } else { 0 }))
        }
        BenignCommand::Compare(a) => {
            ensure_vm()?;
            let manifest = Manifest::load(&a.common.manifest_path())?;
            let items = manifest.refs();
            let stage_dir = text_dir("stage dir", or_home(a.stage.clone(), "nav-benign-scan")?)?;
            compare::run(&compare::CompareOpts {
                items: &items,
                cache: &a.common.cache_dir()?,
                stage_dir: &stage_dir,
                base: &a.base,
                out_dir: a.out_dir.as_deref(),
                jobs: a.jobs,
            })
        }
        BenignCommand::Vm(cmd) => vm::run(cmd),
    }
}

#[cfg(test)]
mod tests;
