//! Temp paths that remove themselves on drop.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

/// `.<prefix>-<pid>-<n>`: a name unique within this process.
pub fn unique_name(prefix: &str) -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    format!(
        ".{prefix}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

/// Removes a file or directory tree on drop, so no error path leaves temp
/// files behind. Errors on removal are ignored.
pub struct Cleanup {
    path: PathBuf,
    is_dir: bool,
}

impl Cleanup {
    pub fn file(path: PathBuf) -> Cleanup {
        Cleanup {
            path,
            is_dir: false,
        }
    }

    pub fn dir(path: PathBuf) -> Cleanup {
        Cleanup { path, is_dir: true }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = if self.is_dir {
            std::fs::remove_dir_all(&self.path)
        } else {
            std::fs::remove_file(&self.path)
        };
    }
}
