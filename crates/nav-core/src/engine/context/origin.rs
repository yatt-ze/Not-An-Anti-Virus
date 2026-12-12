//! Where a context's bytes came from: content source, member labels, and the held-root origin.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use crate::engine::beneath::ScanRoot;

/// Where a [`ScanContext`](super::ScanContext)'s bytes came from. Rules must consult this before
/// reading meaning into `path`: container-extracted content has no file behind
/// it, so a filesystem check would be testing a label this crate invented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentSource {
    /// `path` names a real file read from disk.
    File,
    /// Bytes extracted from inside a container (§5.2, §6.1). `path` is a display
    /// label like `installer.pkg!Scripts/preinstall` and names nothing on disk,
    /// so path/filesystem rules must report `NotApplicable`.
    Embedded,
}

/// Names a container member: shown as `container!member`, while rules that
/// test the name read `member` alone (#420).
#[derive(Debug, Clone)]
pub struct MemberLabel {
    pub(super) container: PathBuf,
    pub(super) member: String,
}

impl MemberLabel {
    pub fn new(container: &Path, member: impl Into<String>) -> Self {
        MemberLabel {
            container: container.to_path_buf(),
            member: member.into(),
        }
    }

    /// The member `name` beneath this one: `container!member/name`.
    pub fn join(&self, name: &str) -> Self {
        MemberLabel::new(&self.container, format!("{}/{name}", self.member))
    }
}

/// Where a loaded file sits: `rel`, symlink-free, beneath a held root.
#[derive(Debug, Clone)]
pub(crate) struct Origin {
    pub(crate) root: Arc<ScanRoot>,
    pub(crate) rel: PathBuf,
}

/// Resolve `path` once (a named symlink is the caller's intent) and split it
/// into its held parent and leaf name.
pub(super) fn anchor(path: &Path) -> Option<Origin> {
    let real = path.canonicalize().ok()?;
    let rel = PathBuf::from(real.file_name()?);
    let root = Arc::new(ScanRoot::open(real.parent()?).ok()?);
    Some(Origin { root, rel })
}

/// A nested zip's masked copy before masking, and the cut-line budget every
/// nested copy in one zip read shares (§6.2, #492).
pub(crate) struct NestedZip {
    pub(crate) unmasked: Arc<crate::formats::zip::Unmasked>,
    /// Read then written back, not atomically: the members of one zip read
    /// are scanned in turn by its visitor.
    pub(crate) cut_budget: Arc<AtomicUsize>,
}
