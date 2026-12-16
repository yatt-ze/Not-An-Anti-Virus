//! Splitting scan roots into navctl invocations of a manageable size (file
//! count and approximate bytes), mirroring navctl's traversal rules
//! (nav-core `engine/target/walk.rs`). Corpus runs lift navctl's budget, so
//! splits only keep chunks parallel; a navctl without the budget flags may
//! still stop a chunk.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use nav_core::engine::context::MAX_STREAM_BYTES;
use nav_core::{BundleLayout, ScanBudget};

/// One navctl invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub path: PathBuf,
    /// `scan --recursive` over a directory or bundle; otherwise one file, or
    /// a directory's top-level files only.
    pub recursive: bool,
}

#[derive(Debug, Default)]
pub struct Plan {
    pub chunks: Vec<Chunk>,
    /// Human-readable notes: skipped roots/dirs, oversize bundles.
    pub notes: Vec<String>,
    /// Roots that are missing, neither file nor directory, or cannot be
    /// read, listed or searched. Each also has a note giving the reason.
    pub unavailable: Vec<PathBuf>,
    /// Let navctl mount disk images; false passes `--no-mount` (#347).
    pub mount_images: bool,
}

/// Files and approximate bytes (see [`charged`]) under a directory, possibly
/// stopped early.
#[derive(Debug, Clone, Copy, Default)]
struct Size {
    files: usize,
    bytes: u64,
}

/// Split thresholds: `split_at` files, or 7/8 of navctl's default byte budget.
#[derive(Debug, Clone, Copy)]
struct Limits {
    files: usize,
    bytes: u64,
}

impl Limits {
    fn new(split_at: usize) -> Self {
        Self {
            files: split_at,
            bytes: ScanBudget::default().max_total_bytes / 8 * 7,
        }
    }

    fn fits(&self, s: Size) -> bool {
        s.files < self.files && s.bytes < self.bytes
    }
}

/// A file's size for splitting: its length, clipped to `MAX_STREAM_BYTES`.
/// navctl's real charge is bytes read (§11.12) and can be more.
fn charged(len: u64) -> u64 {
    len.min(MAX_STREAM_BYTES)
}

/// Plans scans for `roots`. A root is followed even if it is a symlink
/// (navctl follows the named target); symlinks met while walking are skipped.
/// Directories over `split_at` files or the byte limit are split into their
/// children; an `.app` bundle is never split.
pub fn plan(roots: &[PathBuf], split_at: usize) -> Plan {
    plan_with(roots, Limits::new(split_at))
}

fn plan_with(roots: &[PathBuf], limits: Limits) -> Plan {
    let mut plan = Plan::default();
    for root in roots {
        match fs::metadata(root) {
            Ok(m) if m.is_file() => match fs::File::open(root) {
                Ok(_) => plan.chunks.push(Chunk {
                    path: root.clone(),
                    recursive: false,
                }),
                Err(e) => plan.skip_root(root, e),
            },
            // Stat through the root so a listable but unsearchable one fails.
            Ok(m) if m.is_dir() => match fs::metadata(root.join(".")) {
                Ok(_) => plan_dir(root, limits, &mut plan, true),
                Err(e) => plan.skip_root(root, e),
            },
            Ok(_) => plan.skip_root(root, "not a file or directory"),
            Err(e) => plan.skip_root(root, e),
        }
    }
    plan
}

impl Plan {
    fn skip_root(&mut self, root: &Path, why: impl std::fmt::Display) {
        self.notes
            .push(format!("skipped {}: {why}", root.display()));
        self.unavailable.push(root.to_path_buf());
    }
}

/// Collects directory entries, failing on the first entry error.
fn all_entries<T>(it: impl Iterator<Item = io::Result<T>>) -> io::Result<Vec<T>> {
    it.collect()
}

/// Plans `dir`. A listing error on a root makes it unavailable; below the
/// root it is only a note.
fn plan_dir(dir: &Path, limits: Limits, plan: &mut Plan, is_root: bool) {
    let size = match measure(dir, limits, is_root) {
        Ok(size) => size,
        Err(e) => return plan.skip_root(dir, e),
    };
    if BundleLayout::detect(dir).is_some() {
        if !limits.fits(size) {
            plan.notes.push(format!(
                "{} is a bundle over the split limit; scanned whole",
                dir.display()
            ));
        }
        plan.chunks.push(Chunk {
            path: dir.to_path_buf(),
            recursive: true,
        });
        return;
    }
    if size.files == 0 {
        plan.notes
            .push(format!("skipped {}: no files", dir.display()));
        return;
    }
    if limits.fits(size) {
        plan.chunks.push(Chunk {
            path: dir.to_path_buf(),
            recursive: true,
        });
        return;
    }
    let listed = fs::read_dir(dir).and_then(|rd| {
        if is_root {
            all_entries(rd)
        } else {
            Ok(rd.filter_map(Result::ok).collect())
        }
    });
    let mut children = match listed {
        Ok(children) => children,
        Err(e) if is_root => return plan.skip_root(dir, e),
        Err(e) => {
            plan.notes.push(format!("skipped {}: {e}", dir.display()));
            return;
        }
    };
    children.sort_by_key(|e| e.file_name());
    let mut loose = Vec::new();
    let mut loose_size = Size::default();
    for child in children {
        let Ok(ft) = child.file_type() else { continue };
        if ft.is_file() {
            loose_size.files += 1;
            loose_size.bytes += child.metadata().map_or(0, |m| charged(m.len()));
            loose.push(child.path());
        } else if ft.is_dir() {
            plan_dir(&child.path(), limits, plan, false);
        }
    }
    if loose.is_empty() {
        return;
    }
    if limits.fits(loose_size) {
        // A non-recursive directory scan covers just its top-level files.
        plan.chunks.push(Chunk {
            path: dir.to_path_buf(),
            recursive: false,
        });
    } else {
        plan.chunks.extend(loose.into_iter().map(|path| Chunk {
            path,
            recursive: false,
        }));
    }
}

/// Regular files under `dir` and their charged bytes (symlinks not
/// followed); stops early once `limits` no longer fit. If `strict`, errors
/// when `dir` itself cannot be fully listed; unreadable entries and
/// subdirectories are otherwise skipped.
fn measure(dir: &Path, limits: Limits, strict: bool) -> io::Result<Size> {
    let mut size = Size::default();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries: Box<dyn Iterator<Item = fs::DirEntry>> = if strict && d == dir {
            Box::new(all_entries(fs::read_dir(&d)?)?.into_iter())
        } else {
            let Ok(rd) = fs::read_dir(&d) else { continue };
            Box::new(rd.filter_map(Result::ok))
        };
        for entry in entries {
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_file() {
                size.files += 1;
                size.bytes += entry.metadata().map_or(0, |m| charged(m.len()));
                if !limits.fits(size) {
                    return Ok(size);
                }
            } else if ft.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    Ok(size)
}

#[cfg(test)]
mod tests;
