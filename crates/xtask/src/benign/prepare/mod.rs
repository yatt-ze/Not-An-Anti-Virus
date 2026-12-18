//! `benign prepare`: unpack cached items under `<out>/<id>/` for the survey
//! script (§11.1b). Nothing is executed and no script inside an item runs.
//!
//! Layout per kind: `dmg` mounted at `mnt/`, `pkg` expanded to `pkg/`,
//! `zip`/`app`/`tar` unpacked to `files/`, `script` copied by file name,
//! `git` checked out at `repo/`.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};

use super::fetch::{blob_path, bundle_path, check_blob, git_step, PIN_REF};
use super::manifest::{Item, Kind};
use crate::malware::{Problem, Report};

/// `url`'s last path segment cut to `[A-Za-z0-9._-]`, or `script`.
pub(super) fn script_name(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let last = path.rsplit('/').next().unwrap_or_default();
    let clean: String = last
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    if clean.is_empty() || clean.chars().all(|c| c == '.') {
        "script".into()
    } else {
        clean
    }
}

/// Runs `cmd`, failing with `what` and its stderr on nonzero exit.
fn run(cmd: &mut Command, what: &str) -> Result<(), Problem> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {what}"))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(Problem::Fail(format!("{what} failed: {}", err.trim())))
}

/// Mounts a disk image read-only; `Y` on stdin accepts any licence prompt.
fn attach(image: &Path, mnt: &Path) -> Result<(), Problem> {
    let mut child = Command::new("hdiutil")
        .args([
            "attach",
            "-readonly",
            "-nobrowse",
            "-noautoopen",
            "-mountpoint",
        ])
        .arg(mnt)
        .arg(image)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("running hdiutil")?;
    if let Some(mut stdin) = child.stdin.take() {
        // The image may not prompt and exit first; a broken pipe is fine.
        let _ = stdin.write_all(b"Y\n");
    }
    let out = child.wait_with_output().context("waiting for hdiutil")?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(Problem::Fail(format!(
        "hdiutil attach failed: {}",
        err.trim()
    )))
}

/// Removes a previous run's directory, detaching its image first.
fn clean(dir: &Path) -> Result<()> {
    let mnt = dir.join("mnt");
    if mnt.exists() {
        let _ = Command::new("hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(&mnt)
            .status();
    }
    if dir.symlink_metadata().is_ok() {
        std::fs::remove_dir_all(dir).with_context(|| format!("removing {}", dir.display()))?;
    }
    Ok(())
}

fn unpack(item: &Item, cache: &Path, dir: &Path) -> Result<(), Problem> {
    if item.kind == Kind::Git {
        let commit = item.commit.as_deref().unwrap();
        let bundle = bundle_path(cache, commit);
        if !bundle.is_file() {
            return Err(Problem::Fail("bundle not in the cache".into()));
        }
        let bundle = std::path::absolute(&bundle).context("reading current directory")?;
        let repo = dir.join("repo");
        std::fs::create_dir(&repo).with_context(|| format!("creating {}", repo.display()))?;
        let refspec = format!("{PIN_REF}:{PIN_REF}");
        git_step(&repo, &["init", "--quiet"], "git init")?;
        let b = bundle.to_string_lossy();
        git_step(&repo, &["fetch", "--quiet", &b, &refspec], "git fetch")?;
        return git_step(
            &repo,
            &["checkout", "--quiet", "--detach", commit],
            "git checkout",
        );
    }
    let sha = item.sha256.as_deref().filter(|_| item.recorded());
    let sha = sha.ok_or_else(|| Problem::Fail("not recorded in the manifest".into()))?;
    let blob = blob_path(cache, sha);
    if !blob.is_file() {
        return Err(Problem::Fail("not in the cache".into()));
    }
    check_blob(item, &blob)?;
    let blob = std::path::absolute(&blob).context("reading current directory")?;
    match item.kind {
        Kind::Dmg => {
            let mnt = dir.join("mnt");
            std::fs::create_dir(&mnt).with_context(|| format!("creating {}", mnt.display()))?;
            attach(&blob, &mnt)
        }
        Kind::Pkg => run(
            Command::new("pkgutil")
                .arg("--expand-full")
                .arg(&blob)
                .arg(dir.join("pkg")),
            "pkgutil",
        ),
        Kind::Zip | Kind::App => run(
            Command::new("ditto")
                .args(["-x", "-k"])
                .arg(&blob)
                .arg(dir.join("files")),
            "ditto",
        ),
        Kind::Tar => {
            let files = dir.join("files");
            std::fs::create_dir(&files).with_context(|| format!("creating {}", files.display()))?;
            run(
                Command::new("tar")
                    .arg("-xf")
                    .arg(&blob)
                    .arg("-C")
                    .arg(&files)
                    .arg("--no-same-owner"),
                "tar",
            )
        }
        Kind::Script => {
            let dest = dir.join(script_name(item.url.as_deref().unwrap_or_default()));
            std::fs::copy(&blob, &dest)
                .with_context(|| format!("copying to {}", dest.display()))?;
            Ok(())
        }
        Kind::Git => unreachable!("handled above"),
    }
}

/// Unpacks each item from `cache` into `out/<id>/`, one line per item, and
/// lists the prepared ones in `out/index.tsv` as `id<TAB>category<TAB>kind`.
/// Each cached file is re-hashed first; a corrupt one fails its item.
pub fn prepare(items: &[&Item], cache: &Path, out: &Path) -> Result<Report> {
    std::fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let mut report = Report::default();
    let mut index = String::new();
    for item in items {
        let dir = out.join(&item.id);
        clean(&dir)?;
        std::fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
        match unpack(item, cache, &dir) {
            Ok(()) => {
                report.pass(&item.id);
                let (c, k) = (item.category.label(), item.kind.label());
                index.push_str(&format!("{}\t{c}\t{k}\n", item.id));
            }
            Err(Problem::Fail(why)) => report.fail(&item.id, &why),
            Err(Problem::Tool(e)) => return Err(e),
        }
    }
    let path = out.join("index.tsv");
    std::fs::write(&path, index).with_context(|| format!("writing {}", path.display()))?;
    Ok(report)
}

#[cfg(test)]
mod tests;
