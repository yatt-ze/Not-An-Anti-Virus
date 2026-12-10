//! Tart VM plumbing shared by the host-side VM runners (§11.1a, §11.1b):
//! throwaway-clone lifecycle and guest file copy.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};

use crate::build::{git, make_bundle, resolve_dirs, resolve_sha};

const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const AGENT_TIMEOUT: Duration = Duration::from_secs(180);
/// Largest compare result file accepted; JSONL over the large items is big.
pub const MAX_RESULT: u64 = 256 << 20;

/// Result files a guest compare leaves in `$HOME/out`.
pub const RESULT_FILES: [&str; 3] = ["report.txt", "base.jsonl", "new.jsonl"];

/// Refuses to run outside a VM so fetched bytes never touch the host; `section`
/// is the design section cited in the error.
pub fn ensure_vm(section: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let mut val: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>();
        // SAFETY: the name is NUL-terminated and `val`/`len` describe a valid
        // c_int buffer.
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.hv_vmm_present".as_ptr(),
                (&mut val as *mut libc::c_int).cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || val != 1 {
            bail!(
                "this command only runs inside the macOS benchmark VM (kern.hv_vmm_present != 1), {section}"
            );
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    bail!("this command only runs inside the macOS benchmark VM, {section}")
}

/// Accepts exactly 40 lowercase hex digits.
pub fn validate_sha(s: &str) -> Result<()> {
    if s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        bail!("not a full 40-hex commit id: {s:?}")
    }
}

/// The run's VM name, `<prefix><secs>`.
pub fn vm_name(prefix: &str, secs: u64) -> String {
    format!("{prefix}{secs}")
}

/// Names from `tart list --quiet` output that start with `prefix` and aren't `own`.
fn stale_vms(list: &str, prefix: &str, own: &str) -> Vec<String> {
    list.lines()
        .map(str::trim)
        .filter(|l| l.starts_with(prefix) && *l != own)
        .map(String::from)
        .collect()
}

/// Warns about leftover VMs named `<prefix>*` other than `own`.
pub fn warn_stale_vms(prefix: &str, own: &str) {
    match tart().args(["list", "--quiet"]).output() {
        Ok(o) if o.status.success() => {
            for old in stale_vms(&String::from_utf8_lossy(&o.stdout), prefix, own) {
                eprintln!(
                    "warning: VM {old} exists (leftover, or another run still going); if leftover: tart delete {old}"
                );
            }
        }
        _ => eprintln!("warning: could not list VMs; stale {prefix}* VMs not checked"),
    }
}

/// Guest exit status to host exit status: 0 and 2 pass through, else 1.
pub fn map_exit(code: Option<i32>) -> u8 {
    match code {
        Some(0) => 0,
        Some(2) => 2,
        _ => 1,
    }
}

pub fn tart() -> Command {
    Command::new("tart")
}

/// Runs `cmd` with null stdio; true if it exits 0 within `limit` (killed after).
fn ok_within(cmd: &mut Command, limit: Duration) -> bool {
    let Ok(mut child) = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return st.success(),
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn tart_ok(args: &[&str]) -> bool {
    ok_within(tart().args(args), Duration::from_secs(120))
}

/// Removes a file on drop.
pub struct TempFile(pub PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Stops and (unless `keep`) deletes the VM on drop. `child`, when set, must
/// be the `tart run` process so [`wait_for_agent`] can detect an early exit.
pub struct VmGuard {
    pub name: String,
    pub keep: bool,
    pub child: Option<Child>,
}

impl Drop for VmGuard {
    fn drop(&mut self) {
        if !tart_ok(&["stop", &self.name]) {
            eprintln!("warning: `tart stop {}` failed", self.name);
        }
        if let Some(c) = &mut self.child {
            let _ = c.kill();
            let _ = c.wait();
        }
        if self.keep {
            println!(
                "kept VM {}; remove it with: tart delete {}",
                self.name, self.name
            );
            return;
        }
        if !tart_ok(&["delete", &self.name]) {
            eprintln!(
                "warning: could not delete VM {}; run: tart delete {}",
                self.name, self.name
            );
        }
    }
}

/// Polls `tart exec` until the guest agent answers; fails if `tart run` exits.
pub fn wait_for_agent(g: &mut VmGuard) -> Result<()> {
    let start = Instant::now();
    loop {
        let left = AGENT_TIMEOUT.saturating_sub(start.elapsed());
        let limit = PROBE_TIMEOUT.min(left.max(Duration::from_secs(1)));
        if ok_within(tart().args(["exec", &g.name, "/usr/bin/true"]), limit) {
            return Ok(());
        }
        if let Some(c) = &mut g.child {
            if let Some(st) = c.try_wait()? {
                bail!("`tart run` exited early ({st}); see tart-run.log");
            }
        }
        if start.elapsed() > AGENT_TIMEOUT {
            bail!("guest agent not ready after {}s", AGENT_TIMEOUT.as_secs());
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Streams `src` into `dest` (a path under the guest's `$HOME`).
pub fn copy_in(name: &str, src: &Path, dest: &str) -> Result<()> {
    let file = File::open(src).with_context(|| src.display().to_string())?;
    let st = tart()
        .args([
            "exec",
            "-i",
            name,
            "/bin/sh",
            "-c",
            "cat > \"$HOME/$1\"",
            "sh",
            dest,
        ])
        .stdin(file)
        .status()
        .context("spawning tart exec")?;
    if !st.success() {
        bail!("copying {} into the VM failed ({st})", src.display());
    }
    Ok(())
}

/// Fails unless `tart` is installed and answers `--version`.
pub fn check_tart() -> Result<()> {
    match tart_ok(&["--version"]) {
        true => Ok(()),
        false => bail!("`tart` not found on PATH; install it (brew install cirruslabs/cli/tart)"),
    }
}

/// Clones `golden` as `<prefix><secs>`, boots it headless (log in
/// `out_dir/tart-run.log`) and waits for the guest agent.
pub fn boot(prefix: &str, golden: &str, secs: u64, keep: bool, out_dir: &Path) -> Result<VmGuard> {
    let name = vm_name(prefix, secs);
    warn_stale_vms(prefix, &name);
    let st = tart().args(["clone", golden, &name]).status()?;
    if !st.success() {
        bail!("`tart clone {golden} {name}` failed ({st})");
    }
    let mut guard = VmGuard {
        name: name.clone(),
        keep,
        child: None,
    };
    let log = File::create(out_dir.join("tart-run.log"))?;
    guard.child = Some(
        tart()
            .args(["run", "--no-graphics", &name])
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .context("spawning tart run")?,
    );
    wait_for_agent(&mut guard)?;
    Ok(guard)
}

/// Reads `r` to the end as UTF-8, failing if it holds more than `max` bytes
/// or is not valid UTF-8. Never reads more than `max + 1` bytes.
fn read_text(r: impl Read, max: u64) -> Result<String> {
    let mut buf = Vec::new();
    r.take(max + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() as u64 <= max, "output exceeds {max} bytes");
    String::from_utf8(buf).context("output is not valid UTF-8")
}

/// A guest file that was too big or not UTF-8; nothing was written.
#[derive(Debug)]
pub struct Rejected(String);

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Rejected {}

/// Copies `$HOME/out/<file>` from the guest to `dest`, only if it passes
/// [`read_text`] with `max`; otherwise nothing is written and a rejection
/// is a [`Rejected`] error.
pub fn copy_text(name: &str, file: &str, dest: &Path, max: u64) -> Result<()> {
    let mut child = tart()
        .args([
            "exec",
            name,
            "/bin/sh",
            "-c",
            "cat \"$HOME/out/$1\"",
            "sh",
            file,
        ])
        .stdout(Stdio::piped())
        .spawn()
        .context("spawning tart exec")?;
    let out = child.stdout.take().context("no stdout pipe")?;
    let text = read_text(out, max).map_err(|e| anyhow::Error::new(Rejected(format!("{e:#}"))));
    if text.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let text = text?;
    ensure!(
        status.success(),
        "reading {file} in the VM failed ({status})"
    );
    std::fs::write(dest, text).with_context(|| dest.display().to_string())
}

/// A host-side compare run: both commits resolved and bundled into `out_dir`.
pub struct CompareRun {
    pub secs: u64,
    pub new: String,
    pub base: String,
    pub out_dir: PathBuf,
    pub bundle: PathBuf,
    _bundle_file: TempFile,
}

/// Resolves `branch` and `base` (fetching `origin/*` first), notes a dirty
/// tree, makes `out_dir` (default `target/<ns>/<secs>`) and bundles both
/// commits there under `refs/<ns>/`.
pub fn prepare_compare(
    ns: &str,
    branch: &str,
    base: &str,
    out_dir: Option<&Path>,
) -> Result<CompareRun> {
    let repo = PathBuf::from(git(Path::new("."), &["rev-parse", "--show-toplevel"])?);
    if base.starts_with("origin/") {
        git(&repo, &["fetch", "origin"])?;
    }
    let secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let new_sha = resolve_sha(&repo, branch)?;
    let base_sha = resolve_sha(&repo, base)?;
    println!("new: {branch} ({new_sha})\nbase: {base} ({base_sha})");
    let dirty = !git(&repo, &["status", "--porcelain"])?.is_empty();
    if dirty && new_sha == resolve_sha(&repo, "HEAD")? {
        println!("note: working tree is dirty; uncommitted changes are NOT in the VM run");
    }
    let out_arg = match out_dir {
        Some(d) => d.to_path_buf(),
        None => repo.join(format!("target/{ns}/{secs}")),
    };
    let (_, out_dir) = resolve_dirs(&repo, Some(&out_arg), ns)?;
    let bundle = out_dir.join("src.bundle");
    let bundle_file = TempFile(bundle.clone());
    make_bundle(&repo, ns, &new_sha, &base_sha, &bundle, secs)?;
    Ok(CompareRun {
        secs,
        new: new_sha,
        base: base_sha,
        out_dir,
        bundle,
        _bundle_file: bundle_file,
    })
}

/// Copies [`RESULT_FILES`] from the guest into `out_dir`. Exit 1 if any
/// file was rejected, else the guest status through [`map_exit`].
pub fn collect_results(name: &str, out_dir: &Path, guest: Option<i32>) -> ExitCode {
    let mut rejected = false;
    for f in RESULT_FILES {
        if let Err(e) = copy_text(name, f, &out_dir.join(f), MAX_RESULT) {
            eprintln!("warning: could not copy {f} out of the VM: {e:#}");
            rejected |= e.is::<Rejected>();
        }
    }
    println!("results: {}", out_dir.display());
    if rejected {
        eprintln!("error: a result file was not text or too large and was discarded");
        return ExitCode::from(1);
    }
    ExitCode::from(map_exit(guest))
}

#[cfg(test)]
mod tests;
