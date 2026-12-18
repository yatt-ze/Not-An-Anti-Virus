//! The filesystem walk that lists a target's regular files within budget.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use rustix::fs::FileType;

use super::{BudgetLimit, BudgetLimits, ScanBudget};
use crate::engine::context::beneath::ScanRoot;

/// Counts of directory entries a target walk did not enter or follow (#159).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NotWalked {
    /// Subdirectories not entered because the walk was not recursive.
    pub subdirs: usize,
    /// Symlinks, sockets, FIFOs and devices, which are never followed.
    pub links_and_special: usize,
    /// Of those, symlinks that resolve outside the target.
    pub links_outside: usize,
}

/// What [`collect_files`] found.
pub(super) struct Walk {
    /// Regular files, sorted.
    pub(super) files: Vec<PathBuf>,
    /// The budget ceilings the walk hit; empty if none.
    pub(super) limits: BudgetLimits,
    /// Directories that could not be listed, sorted.
    pub(super) unreadable: Vec<PathBuf>,
    pub(super) not_walked: NotWalked,
}

/// Sorted regular files under `root` (the path `anchor` was opened from),
/// each directory listed beneath `anchor` with no symlink followed (§11.7).
/// Returned paths are `root` joined with the path beneath it, plus every
/// budget limit hit. Errors only if `root` itself can't be listed; a deeper
/// directory or entry that fails is recorded as unreadable (§11.8).
pub(super) fn collect_files(
    anchor: &ScanRoot,
    root: &Path,
    recursive: bool,
    budget: &ScanBudget,
) -> io::Result<Walk> {
    walk_files(anchor, root, recursive, budget, |_| {})
}

/// [`collect_files`], calling `after_list` with each directory's path beneath
/// the root once it has been listed (a test seam for swaps mid-walk).
pub(super) fn walk_files(
    anchor: &ScanRoot,
    root: &Path,
    recursive: bool,
    budget: &ScanBudget,
    mut after_list: impl FnMut(&Path),
) -> io::Result<Walk> {
    let mut out = Vec::new();
    let mut limits_hit = BudgetLimits::default();
    let mut unreadable: BTreeSet<PathBuf> = BTreeSet::new();
    let mut not_walked = NotWalked::default();
    // Every directory entry examined, across the whole walk — bounds breadth
    // (and, since each queued directory was itself one such entry, the stack)
    // so an all-empty-directory tree can't run unbounded past `max_files`.
    let mut entries_seen = 0usize;
    // Relative paths, not descriptors: the stack can hold `max_entries`
    // directories, so each is reopened beneath the anchor when popped.
    // Depth is measured relative to `root`, which sits at depth 0.
    let mut stack = vec![(PathBuf::new(), 0usize)];

    'walk: while let Some((rel, depth)) = stack.pop() {
        // Not `root.join("")`, which would add a trailing separator.
        let dir = if depth == 0 {
            root.to_path_buf()
        } else {
            root.join(&rel)
        };
        let listing = match anchor.list_dir(&rel) {
            Ok(list) => list,
            Err(e) => {
                if depth == 0 {
                    return Err(e);
                }
                unreadable.insert(dir);
                continue;
            }
        };

        for entry in listing {
            entries_seen += 1;
            if entries_seen > budget.max_entries {
                limits_hit.insert(BudgetLimit::Entries);
                break 'walk;
            }
            let (name, file_type) = match entry {
                Ok(e) => e,
                Err(_) => {
                    unreadable.insert(dir.clone());
                    continue;
                }
            };
            let child = rel.join(&name);

            match file_type {
                FileType::Directory => {
                    if recursive {
                        if depth < budget.max_depth {
                            stack.push((child, depth + 1));
                        } else {
                            limits_hit.insert(BudgetLimit::Depth);
                        }
                    } else {
                        not_walked.subdirs += 1;
                    }
                }
                FileType::RegularFile => {
                    if out.len() >= budget.max_files {
                        limits_hit.insert(BudgetLimit::Files);
                        break 'walk;
                    }
                    out.push(root.join(child));
                }
                other => {
                    not_walked.links_and_special += 1;
                    if other == FileType::Symlink
                        && points_outside(&root.join(child), anchor.path())
                    {
                        not_walked.links_outside += 1;
                    }
                }
            }
        }
        after_list(&rel);
    }

    out.sort();
    Ok(Walk {
        files: out,
        limits: limits_hit,
        unreadable: unreadable.into_iter().collect(),
        not_walked,
    })
}

/// Whether symlink `link` points outside `real_root` (a canonical path).
/// A link that won't resolve (dangling, looping, unreadable on the way) is
/// judged by its own text, read lexically from its real parent directory.
fn points_outside(link: &Path, real_root: &Path) -> bool {
    if let Ok(target) = link.canonicalize() {
        return !target.starts_with(real_root);
    }
    let (Ok(text), Some(Ok(parent))) = (
        std::fs::read_link(link),
        link.parent().map(Path::canonicalize),
    ) else {
        return true; // can't tell where it goes: don't call it inside
    };
    let mut resolved = PathBuf::new();
    for part in parent.join(text).components() {
        match part {
            std::path::Component::ParentDir => {
                resolved.pop();
            }
            std::path::Component::CurDir => {}
            other => resolved.push(other),
        }
    }
    !resolved.starts_with(real_root)
}
