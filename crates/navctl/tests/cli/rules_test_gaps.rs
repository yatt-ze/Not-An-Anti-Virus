//! `navctl rules test` lists the coverage gaps behind a non-Complete result (§5.5, #146).

use std::path::{Path, PathBuf};
use std::process::Command;

const GAP: &str = "Not inspected: ZIP-format file not fully inspected";
/// No end-of-central-directory record, so the scan is `Partial`.
const BROKEN_ZIP: &[u8] = b"PK\x03\x04not-a-real-zip";

/// A throwaway directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        // Timestamps alone collide across threads (macOS clocks are µs).
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "navctl-rules-test-gaps-{tag}-{}-{}-{:?}",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rules_test(path: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_navctl"))
        .args(["rules", "test"])
        .arg(path)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap()
}

/// How many lines of `out` say the zip was only partly inspected.
fn zip_gap_lines(out: &str) -> usize {
    out.lines().filter(|l| l.contains(GAP)).count()
}

#[test]
fn single_file_gaps() {
    let dir = TempDir::new("single");
    let zip = dir.path().join("broken.zip");
    let notes = dir.path().join("notes.txt");
    std::fs::write(&zip, BROKEN_ZIP).unwrap();
    std::fs::write(&notes, "plain notes\n").unwrap();

    let out = rules_test(&zip);
    assert_eq!(zip_gap_lines(&out), 1, "{out}");
    assert!(out.contains("completeness Partial"), "{out}");
    assert!(out.contains("Extract it and scan the files."), "{out}");

    let out = rules_test(&notes);
    assert_eq!(zip_gap_lines(&out), 0, "{out}");
    // Off macOS some rules can't run, so the file is not fully checked there.
    #[cfg(target_os = "macos")]
    {
        assert!(out.contains("completeness Complete"), "{out}");
        assert!(!out.contains("Not inspected"), "{out}");
    }
}

#[test]
fn multi_file_gaps() {
    let dir = TempDir::new("multi");
    std::fs::write(dir.path().join("a.zip"), BROKEN_ZIP).unwrap();
    std::fs::write(dir.path().join("b.zip"), BROKEN_ZIP).unwrap();
    std::fs::write(dir.path().join("notes.txt"), "plain notes\n").unwrap();

    let out = rules_test(dir.path());
    // One block per zip, each followed by its own gap line, and no
    // `All files:` roll-up.
    let lines: Vec<&str> = out.lines().collect();
    for name in ["a.zip", "b.zip"] {
        let at = lines
            .iter()
            .position(|l| l.trim_start().starts_with(name))
            .unwrap_or_else(|| panic!("no block for {name} in:\n{out}"));
        assert!(lines[at + 1].contains(GAP), "{name}: {out}");
    }
    assert_eq!(zip_gap_lines(&out), 2, "{out}");
    assert!(!out.contains("All files:"), "{out}");
    #[cfg(target_os = "macos")]
    assert!(out.contains("No findings (1): notes.txt"), "{out}");
}
