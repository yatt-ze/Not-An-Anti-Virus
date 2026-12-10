//! `benign vm survey` and `benign vm compare`: run the survey set in a
//! throwaway clone of the golden Tart VM, from the host (§11.1b). Only
//! commits go in; only UTF-8 text results come back.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Context, Result};
use clap::{Args, Subcommand};

use super::manifest::Manifest;
use crate::build::{git, make_bundle, resolve_dirs, resolve_sha};
use crate::vm::{
    boot, check_tart, copy_in, copy_text, map_exit, tart, Rejected, TempFile, MAX_RESULT,
    RESULT_FILES,
};

const VM_PREFIX: &str = "nav-benign-run-";
const REF_NS: &str = "xtask-benign-vm";
/// Largest survey output accepted from the guest.
const MAX_OUTPUT: u64 = 16 << 20;
#[derive(Subcommand)]
pub enum VmCommand {
    /// Prepare the set in a clone of the golden VM and run a script over it (host side).
    Survey(SurveyArgs),
    /// Fetch, then build base and new navctl and diff their scans of the set (host side).
    Compare(VmCompareArgs),
}

#[derive(Args)]
pub struct VmCompareArgs {
    /// Revision under test.
    #[arg(long, default_value = "HEAD")]
    branch: String,
    /// Base revision (`origin/*` is fetched first).
    #[arg(long, default_value = "origin/main")]
    base: String,
    /// Keep the cloned VM instead of deleting it.
    #[arg(long)]
    keep: bool,
    /// Golden Tart VM to clone.
    #[arg(long, default_value = "nav-bench-golden")]
    golden: String,
}

/// Guest script for `compare`. Positionals: new commit, base commit, bundle
/// ref namespace. `fetch` exiting 2 does not stop the run: `compare` reports
/// every item it could not stage.
const COMPARE_SCRIPT: &str = r#"set -eu
if [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi
cd "$HOME"
new=$1; base=$2; ns=$3
rm -rf nav out
git init --quiet nav
cd nav
git fetch --quiet ../nav.bundle "refs/$ns/*:refs/$ns/*"
git checkout --quiet --detach "$new"
st=0
cargo xtask benign fetch || st=$?
case $st in 0|2) ;; *) exit 1 ;; esac
st=0
cargo xtask benign compare --base "$base" --out-dir "$HOME/out" || st=$?
exit $st
"#;

/// Positional args for [`COMPARE_SCRIPT`] after the `zsh` argv0.
fn compare_args(new: &str, base: &str) -> Vec<String> {
    vec![new.to_string(), base.to_string(), REF_NS.to_string()]
}

#[derive(Args)]
pub struct SurveyArgs {
    /// Survey script, run in the VM as `<script> ~/nav-benign [<malware store>]`.
    script: PathBuf,
    /// Also fetch the §11.1a malware store and pass its path as the second argument.
    #[arg(long)]
    with_malware: bool,
    /// Keep the cloned VM instead of deleting it.
    #[arg(long)]
    keep: bool,
    /// Golden Tart VM to clone.
    #[arg(long, default_value = "nav-bench-golden")]
    golden: String,
}

/// Guest script. Positionals: commit, bundle ref namespace, `yes`/`no`
/// (fetch the malware store). `fetch` and `prepare` exiting 2 (an item
/// missing) does not stop the run; the script's own status is the result.
const GUEST_SCRIPT: &str = r#"set -eu
if [ -f "$HOME/.cargo/env" ]; then . "$HOME/.cargo/env"; fi
cd "$HOME"
sha=$1; ns=$2; with_malware=$3
rm -rf nav out
mkdir out
git init --quiet nav
cd nav
git fetch --quiet ../nav.bundle "refs/$ns/*:refs/$ns/*"
git checkout --quiet --detach "$sha"
st=0
cargo xtask benign fetch || st=$?
case $st in 0|2) ;; *) exit 1 ;; esac
st=0
cargo xtask benign prepare || st=$?
case $st in 0|2) ;; *) exit 1 ;; esac
store=
if [ "$with_malware" = yes ]; then
  st=0
  cargo xtask malware fetch || st=$?
  case $st in 0|2) ;; *) exit 1 ;; esac
  store="$HOME/nav/crates/nav-core/fixtures/real-world/store"
fi
chmod 700 "$HOME/survey-script"
cd "$HOME"
st=0
"$HOME/survey-script" "$HOME/nav-benign" ${store:+"$store"} > "$HOME/out/survey.txt" 2>&1 || st=$?
exit $st
"#;

/// Positional args for [`GUEST_SCRIPT`] after the `zsh` argv0.
fn guest_args(commit: &str, with_malware: bool) -> Vec<String> {
    vec![
        commit.to_string(),
        REF_NS.to_string(),
        if with_malware { "yes" } else { "no" }.to_string(),
    ]
}

/// Fails if HEAD's manifest has an unrecorded url item: the survey VM would
/// have to download it, and recording happens in the golden image first.
fn check_recorded(repo: &Path) -> Result<()> {
    let spec = "HEAD:crates/nav-core/fixtures/real-world/benign.toml";
    let manifest = Manifest::parse(&git(repo, &["show", spec])?)?;
    let missing: Vec<&str> = manifest
        .items
        .iter()
        .filter(|i| !i.recorded())
        .map(|i| i.id.as_str())
        .collect();
    ensure!(
        missing.is_empty(),
        "unrecorded manifest items: {}; boot the golden image, run `cargo xtask benign fetch --record` there and commit the rewritten benign.toml",
        missing.join(", ")
    );
    Ok(())
}

pub fn run(cmd: VmCommand) -> Result<ExitCode> {
    match cmd {
        VmCommand::Survey(a) => survey(a),
        VmCommand::Compare(a) => compare(a),
    }
}

/// Rejects a golden VM name that `tart` would read as a flag.
fn check_golden(golden: &str) -> Result<()> {
    ensure!(
        !golden.starts_with('-'),
        "--golden {golden:?} looks like a flag"
    );
    Ok(())
}

fn compare(a: VmCompareArgs) -> Result<ExitCode> {
    check_tart()?;
    check_golden(&a.golden)?;
    let repo = PathBuf::from(git(Path::new("."), &["rev-parse", "--show-toplevel"])?);
    if a.base.starts_with("origin/") {
        git(&repo, &["fetch", "origin"])?;
    }
    let secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let new = resolve_sha(&repo, &a.branch)?;
    let base = resolve_sha(&repo, &a.base)?;
    println!("new: {} ({new})\nbase: {} ({base})", a.branch, a.base);
    let dirty = !git(&repo, &["status", "--porcelain"])?.is_empty();
    if dirty && new == resolve_sha(&repo, "HEAD")? {
        println!("note: working tree is dirty; uncommitted changes are NOT in the VM run");
    }
    let (_, out_dir) = resolve_dirs(&repo, None, REF_NS)?;
    let bundle = out_dir.join("src.bundle");
    let _bundle_file = TempFile(bundle.clone());
    make_bundle(&repo, REF_NS, &new, &base, &bundle, secs)?;

    let guard = boot(VM_PREFIX, &a.golden, secs, a.keep, &out_dir)?;
    let name = guard.name.clone();
    copy_in(&name, &bundle, "nav.bundle")?;
    let status = tart()
        .args(["exec", &name, "/bin/zsh", "-c", COMPARE_SCRIPT, "zsh"])
        .args(compare_args(&new, &base))
        .status()
        .context("spawning tart exec")?;
    let mut rejected = false;
    for f in RESULT_FILES {
        if let Err(e) = copy_text(&name, f, &out_dir.join(f), MAX_RESULT) {
            eprintln!("warning: could not copy {f} out of the VM: {e:#}");
            rejected |= e.is::<Rejected>();
        }
    }
    println!("results: {}", out_dir.display());
    if rejected {
        eprintln!("error: a result file was not text or too large and was discarded");
        return Ok(ExitCode::from(1));
    }
    Ok(ExitCode::from(map_exit(status.code())))
}

fn survey(a: SurveyArgs) -> Result<ExitCode> {
    check_tart()?;
    ensure!(a.script.is_file(), "{} is not a file", a.script.display());
    check_golden(&a.golden)?;
    let repo = PathBuf::from(git(Path::new("."), &["rev-parse", "--show-toplevel"])?);
    let secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let commit = resolve_sha(&repo, "HEAD")?;
    check_recorded(&repo)?;
    println!("commit: HEAD ({commit})");
    if !git(&repo, &["status", "--porcelain"])?.is_empty() {
        println!("note: working tree is dirty; uncommitted changes are NOT in the VM run");
    }
    let (_, out_dir) = resolve_dirs(&repo, None, REF_NS)?;
    let bundle = out_dir.join("src.bundle");
    let _bundle_file = TempFile(bundle.clone());
    make_bundle(&repo, REF_NS, &commit, &commit, &bundle, secs)?;

    let guard = boot(VM_PREFIX, &a.golden, secs, a.keep, &out_dir)?;
    let name = guard.name.clone();
    copy_in(&name, &bundle, "nav.bundle")?;
    copy_in(&name, &a.script, "survey-script")?;
    let status = tart()
        .args(["exec", &name, "/bin/zsh", "-c", GUEST_SCRIPT, "zsh"])
        .args(guest_args(&commit, a.with_malware))
        .status()
        .context("spawning tart exec")?;
    let dest = out_dir.join("survey.txt");
    let guest = map_exit(status.code());
    match copy_text(&name, "survey.txt", &dest, MAX_OUTPUT) {
        Ok(()) => {
            println!("results: {}", dest.display());
            Ok(ExitCode::from(guest))
        }
        Err(e) => {
            eprintln!("error: survey output discarded; nothing was copied out of the VM: {e:#}");
            if guest != 0 {
                eprintln!("error: the guest run itself exited with status {guest}");
            }
            Ok(ExitCode::from(1))
        }
    }
}

#[cfg(test)]
mod tests;
