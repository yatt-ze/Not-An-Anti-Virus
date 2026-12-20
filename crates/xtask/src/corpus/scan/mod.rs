//! Running navctl over planned chunks on a worker pool.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use super::parse::{parse_line, Line};
use super::plan::{plan, Chunk, Plan};
use super::Tuning;

/// Default scan roots on macOS.
fn default_roots() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    vec![
        "/usr/bin".into(),
        "/Library/Apple".into(),
        "/System/Library/CoreServices".into(),
        "/Applications".into(),
        "/opt/homebrew/Cellar".into(),
        home.join(".cargo/bin"),
        home.join("Library/Application Support/Steam"),
    ]
}

/// Roots to scan: `tuning.roots`, else the macOS defaults.
pub fn resolve_roots(tuning: &Tuning) -> Result<Vec<PathBuf>> {
    if !tuning.roots.is_empty() {
        return tuning
            .roots
            .iter()
            .map(|r| std::path::absolute(r).context("reading current directory"))
            .collect();
    }
    if cfg!(target_os = "macos") {
        Ok(default_roots())
    } else {
        bail!("no ROOTS given and there are no default roots on this platform")
    }
}

/// Plans `tuning`'s roots, printing the planner's notes. Errors if nothing
/// is left to scan or a root named in `tuning` is unavailable.
pub fn plan_roots(tuning: &Tuning) -> Result<Plan> {
    let planned = plan(&resolve_roots(tuning)?, tuning.split_at);
    for note in &planned.notes {
        println!("note: {note}");
    }
    check_plan(planned, !tuning.roots.is_empty())
}

/// Rejects `planned` if it is empty, or if `explicit` (roots were named, not
/// the optional defaults) and any root is unavailable.
fn check_plan(planned: Plan, explicit: bool) -> Result<Plan> {
    if explicit && !planned.unavailable.is_empty() {
        let roots: Vec<_> = planned
            .unavailable
            .iter()
            .map(|r| r.display().to_string())
            .collect();
        bail!("requested roots unavailable: {}", roots.join(", "));
    }
    if planned.chunks.is_empty() {
        bail!("nothing to scan: every root is missing or empty");
    }
    Ok(planned)
}

/// One navctl build and where its results go.
pub struct Target<'a> {
    pub navctl: &'a Path,
    pub out: &'a Path,
}

#[derive(Debug, Default)]
pub struct Summary {
    pub files: usize,
    /// Chunks that exited outside 0–3 (including death by signal) or whose
    /// output failed [`chunk_outcome`]'s check.
    pub failed: usize,
    /// The paths of those chunks.
    pub failed_paths: Vec<PathBuf>,
    pub with_stderr: usize,
}

/// One `navctl (base|new) failed on <path>` line per failed chunk, labelling
/// `summaries` by position (base first).
pub fn failure_lines(summaries: &[Summary]) -> String {
    let mut text = String::new();
    for (s, which) in summaries.iter().zip(["base", "new"]) {
        for p in &s.failed_paths {
            text.push_str(&format!("navctl ({which}) failed on {}\n", p.display()));
        }
    }
    text
}

/// Whether no chunk failed in any of `summaries`.
pub fn all_clean(summaries: &[Summary]) -> bool {
    summaries.iter().all(|s| s.failed == 0)
}

struct Sink {
    out: BufWriter<File>,
    err: BufWriter<File>,
    err_path: PathBuf,
    summary: Summary,
}

/// Runs every chunk of `planned` with each target's navctl, back to back per
/// chunk so the builds see the same files. Appends each accepted run's stdout
/// to the target's `out` and failure/stderr records to `<out>.err`.
pub fn run(targets: &[Target], planned: &Plan, jobs: Option<usize>) -> Result<Vec<Summary>> {
    let start = Instant::now();
    let total = planned.chunks.len();
    let jobs = worker_count(jobs, total)?;
    let mut sinks = Vec::new();
    let mut navctls = Vec::new();
    for t in targets {
        let (navctl, sink) = open_target(t)?;
        navctls.push(navctl);
        sinks.push(sink);
    }
    println!(
        "{total} chunk(s) x {} build(s) on {jobs} worker(s)",
        targets.len()
    );
    run_pool(jobs, planned, &navctls, &sinks)?;
    let summaries = finish_sinks(targets, sinks)?;
    println!("elapsed {:.1?}", start.elapsed());
    Ok(summaries)
}

/// Worker threads: `jobs` or the available parallelism, capped at `total`
/// chunks. `Some(0)` is an error.
fn worker_count(jobs: Option<usize>, total: usize) -> Result<usize> {
    let jobs = match jobs {
        Some(0) => bail!("--jobs must be at least 1"),
        Some(n) => n,
        None => std::thread::available_parallelism().map_or(1, |n| n.get()),
    };
    Ok(jobs.min(total.max(1)))
}

/// A navctl binary and the budget flags it supports.
type Navctl = (PathBuf, Vec<String>);

/// Resolves the target's navctl and budget flags and opens its output and
/// `.err` files.
fn open_target(t: &Target) -> Result<(Navctl, Mutex<Sink>)> {
    let navctl = std::path::absolute(t.navctl).context("reading current directory")?;
    let budget = unlimited_budget_args(&navctl)?;
    if budget.is_empty() {
        println!(
            "note: {} has no budget flags; large bundles may stop at its default budget",
            navctl.display()
        );
    }
    let out = std::path::absolute(t.out).context("reading current directory")?;
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut err_path = out.clone().into_os_string();
    err_path.push(".err");
    let err_path = PathBuf::from(err_path);
    let sink = Sink {
        out: BufWriter::new(File::create(&out).with_context(|| out.display().to_string())?),
        err: BufWriter::new(
            File::create(&err_path).with_context(|| err_path.display().to_string())?,
        ),
        err_path,
        summary: Summary::default(),
    };
    Ok(((navctl, budget), Mutex::new(sink)))
}

/// Runs the chunks on `jobs` threads, every navctl on a chunk before the
/// next chunk. Stops early and returns the first spawn or write error.
fn run_pool(jobs: usize, planned: &Plan, navctls: &[Navctl], sinks: &[Mutex<Sink>]) -> Result<()> {
    let chunks = &planned.chunks;
    let total = chunks.len();
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let failure: Mutex<Option<anyhow::Error>> = Mutex::new(None);
    let step = (total / 20).max(1);
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(chunk) = chunks.get(i) else { break };
                if failure.lock().unwrap().is_some() {
                    break;
                }
                for ((navctl, budget), sink) in navctls.iter().zip(sinks) {
                    if let Err(e) = run_chunk(navctl, budget, planned.mount_images, chunk, sink) {
                        failure.lock().unwrap().get_or_insert(e);
                        return;
                    }
                }
                let d = done.fetch_add(1, Ordering::Relaxed) + 1;
                if d.is_multiple_of(step) || d == total {
                    println!("{d}/{total} chunks");
                }
            });
        }
    });
    failure.into_inner().unwrap().map_or(Ok(()), Err)
}

/// Flushes each sink, prints its totals and returns the summaries in target
/// order.
fn finish_sinks(targets: &[Target], sinks: Vec<Mutex<Sink>>) -> Result<Vec<Summary>> {
    let mut summaries = Vec::new();
    for (t, sink) in targets.iter().zip(sinks) {
        let mut sink = sink.into_inner().unwrap();
        sink.out.flush()?;
        sink.err.flush()?;
        let s = sink.summary;
        println!(
            "{}: {} file(s); {} chunk(s) failed, {} with stderr (see {})",
            t.navctl.display(),
            s.files,
            s.failed,
            s.with_stderr,
            sink.err_path.display(),
        );
        summaries.push(s);
    }
    Ok(summaries)
}

/// Runs `run`, retrying for about a second while it fails with ETXTBSY: an
/// executable written just before (a test stub, a fresh build) can still be
/// open for writing in a forked child (#616). Other errors return at once.
fn retry_etxtbsy<T>(mut run: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..100 {
        match run() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
    run()
}

/// Flags lifting navctl's walk budget so no corpus target is cut short and a
/// missing file is always a real loss (§11.12). Empty for an older navctl
/// without the flags (e.g. a base revision that predates them).
fn unlimited_budget_args(navctl: &Path) -> Result<Vec<String>> {
    let help = retry_etxtbsy(|| Command::new(navctl).args(["scan", "--help"]).output())
        .with_context(|| format!("running {} scan --help", navctl.display()))?;
    let text = String::from_utf8_lossy(&help.stdout);
    let supported =
        help.status.success() && text.contains("--max-files") && text.contains("--max-total-bytes");
    Ok(if supported {
        vec![
            "--max-files".into(),
            usize::MAX.to_string(),
            "--max-total-bytes".into(),
            u64::MAX.to_string(),
        ]
    } else {
        Vec::new()
    })
}

/// Runs navctl on one chunk and records its output. Errors only if navctl
/// can't be spawned or a sink can't be written. Without `mount_images`, disk
/// images are scanned as files (`--no-mount`), keeping corpus results per
/// file on both sides (#347).
fn run_chunk(
    navctl: &Path,
    budget: &[String],
    mount_images: bool,
    chunk: &Chunk,
    sink: &Mutex<Sink>,
) -> Result<()> {
    let mut cmd = Command::new(navctl);
    cmd.arg("scan").args(budget);
    if !mount_images {
        cmd.arg("--no-mount");
    }
    if chunk.recursive {
        cmd.arg("--recursive");
    }
    cmd.arg("--json").arg(&chunk.path);
    let output =
        retry_etxtbsy(|| cmd.output()).with_context(|| format!("running {}", navctl.display()))?;
    let code = output.status.code();
    let stderr = String::from_utf8_lossy(&output.stderr);
    // A directory or bundle target ends in a summary, a file does not (§8).
    let folder = std::fs::metadata(&chunk.path).is_ok_and(|m| m.is_dir());
    let outcome = chunk_outcome(code, &chunk.path, folder, &output.stdout);

    let mut s = sink.lock().unwrap();
    // A failed chunk's stdout stays out of `out`: a half-written line would
    // stop the JSONL parser before the report is written.
    if outcome.failure.is_none() {
        s.out.write_all(&output.stdout)?;
        if !output.stdout.is_empty() && !output.stdout.ends_with(b"\n") {
            s.out.write_all(b"\n")?;
        }
        s.summary.files += outcome.files;
    }
    let has_stderr = !stderr.trim().is_empty();
    if outcome.failure.is_some() || has_stderr {
        if outcome.failure.is_some() {
            s.summary.failed += 1;
            s.summary.failed_paths.push(chunk.path.clone());
        }
        s.summary.with_stderr += usize::from(has_stderr);
        let code = code.map_or_else(|| "signal".to_string(), |c| c.to_string());
        let why = match &outcome.failure {
            Some(why) => format!(
                "why: {why}; stdout: {} bytes discarded\n",
                output.stdout.len()
            ),
            None => String::new(),
        };
        writeln!(
            s.err,
            "path: {}\nexit: {code}\n{why}stderr: {}\n",
            chunk.path.display(),
            stderr.trim_end()
        )?;
    }
    Ok(())
}

/// What one navctl run on a chunk produced.
#[derive(Debug, PartialEq)]
pub(crate) struct Outcome {
    /// Per-file result lines, excluding the target summary.
    pub files: usize,
    /// Why the run counts as failed, if it does.
    pub failure: Option<String>,
}

/// First schema version whose folder and bundle scans always end with the
/// target summary and whose summary is complete (§8).
const SUMMARY_SINCE: u64 = 2;

/// Judges a chunk from navctl's exit `code` (`None`: killed by a signal) and
/// `stdout`. Exits 0–3 are verdicts, valid only if the output is UTF-8 and
/// every line starting with `{` passes [`parse_line`], with at least one
/// object, one schema version and nothing after the summary. From
/// [`SUMMARY_SINCE`] output needs a summary unless it is one row for
/// `target` itself (a plain file); a `folder` (directory or bundle) always
/// needs one, and the summary must be well-formed and count the rows.
pub(crate) fn chunk_outcome(
    code: Option<i32>,
    target: &Path,
    folder: bool,
    stdout: &[u8],
) -> Outcome {
    let failed = |why: String| Outcome {
        files: 0,
        failure: Some(why),
    };
    if !matches!(code, Some(0..=3)) {
        return failed("exit code".into());
    }
    let Ok(text) = std::str::from_utf8(stdout) else {
        return failed("output is not UTF-8".into());
    };
    let (mut rows, mut version, mut summary, mut sole) = (0u64, 0, None, None);
    for (i, line) in text.lines().enumerate() {
        let (n, line) = (i + 1, line.trim());
        if !line.starts_with('{') {
            continue;
        }
        if summary.is_some() {
            return failed(format!("line {n}: output after the target summary"));
        }
        let (v, parsed) = match parse_line(line) {
            Ok(p) => p,
            Err(e) => return failed(format!("line {n}: {e:#}")),
        };
        if version != 0 && v != version {
            return failed(format!("line {n}: schema_version {v} after {version}"));
        }
        version = v;
        match parsed {
            Line::Row(r) => (rows, sole) = (rows + 1, Some(r.path)),
            Line::Summary(s) => summary = Some(s),
        }
    }
    let problem = match summary {
        None if rows == 0 => Some("no JSON output".to_string()),
        // A mounted image's member rows (`image!member`) need a summary too.
        None if version >= SUMMARY_SINCE
            && (folder
                || rows > 1
                || sole.is_some_and(|p| p.to_string_lossy() != target.to_string_lossy())) =>
        {
            Some("no target summary".to_string())
        }
        None => None,
        Some(s) => summary_problem(version, &s, rows, target),
    };
    match problem {
        Some(why) => failed(why),
        None => Outcome {
            files: rows as usize,
            failure: None,
        },
    }
}

/// Why a target summary of schema `version` is invalid for `rows` rows of
/// chunk `target`. A v1 summary may omit `files`, `coverage_complete` and
/// `target`; later ones need a known `kind`, a boolean `coverage_complete`,
/// a string `target` and `files`. A `target` present must be the chunk path
/// as navctl writes it (lossy, as given).
fn summary_problem(
    version: u64,
    summary: &serde_json::Value,
    rows: u64,
    target: &Path,
) -> Option<String> {
    let files = summary.get("files");
    let named = summary.get("target");
    if version >= SUMMARY_SINCE {
        let kind = summary.get("kind").and_then(|k| k.as_str());
        let complete = summary.get("coverage_complete").and_then(|c| c.as_bool());
        if !matches!(kind, Some("directory" | "bundle" | "disk-image"))
            || complete.is_none()
            || !named.is_some_and(|t| t.is_string())
        {
            return Some("invalid target summary".into());
        }
    }
    if let Some(t) = named.and_then(|t| t.as_str()) {
        if t != target.to_string_lossy() {
            return Some(format!("summary names target {t}, not the chunk"));
        }
    }
    match files {
        None if version < SUMMARY_SINCE => None,
        Some(n) if n.as_u64() == Some(rows) => None,
        _ => Some(format!(
            "summary counts {} files, output has {rows}",
            files.map_or("no".to_string(), |n| n.to_string())
        )),
    }
}

#[cfg(test)]
mod tests;
