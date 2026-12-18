//! `.app` bundle awareness (§5.8). A bundle is scanned as one target — every
//! file inside it (a trojanized `.app` hides its payload in
//! `Contents/Resources/` or a helper, not the main binary), verdict is the
//! worst single file's, and the main executable is called out for context.
//!
//! The main executable is resolved from `Contents/Info.plist`'s
//! `CFBundleExecutable` via [`crate::formats::plist`], falling back to the
//! `Contents/MacOS/<name>` convention. An Info.plist that exists but can't be
//! used sets [`BundleLayout::info_plist_unread`] (§11.8). Resolution decides
//! which member is *labelled* primary and judged by the bundle rules; the whole
//! bundle is scanned regardless.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::engine::context::beneath::ScanRoot;

/// Cap on the `Contents/Info.plist` read; a larger one is unread (the
/// convention fallback guesses).
const MAX_INFO_PLIST_BYTES: u64 = 1 << 20; // 1 MiB

/// The structure of an `.app` bundle target, as far as NAV needs it.
#[derive(Debug, Clone)]
pub struct BundleLayout {
    /// The `.app` directory itself.
    pub root: PathBuf,
    /// `Contents/MacOS/<executable>`, from `CFBundleExecutable` or the naming
    /// convention. `None` = couldn't identify one; never a reason to skip the scan.
    pub main_executable: Option<PathBuf>,
    /// `Contents/Info.plist` exists but couldn't be read or parsed, so `main_executable` is a guess.
    pub info_plist_unread: bool,
}

impl BundleLayout {
    /// Recognize `path` as an `.app` bundle and resolve its main executable.
    /// Returns `None` if `path` is not a directory named `*.app` with a
    /// `Contents/` directory — callers then treat it as a plain file or
    /// directory.
    pub fn detect(path: &Path) -> Option<BundleLayout> {
        if !path.is_dir() {
            return None;
        }
        let name = path.file_name()?.to_str()?;
        if !name.to_ascii_lowercase().ends_with(".app") {
            return None;
        }
        let contents = path.join("Contents");
        if !is_real_dir(&contents) {
            return None;
        }

        let stem = &name[..name.len() - ".app".len()];
        let (named, info_plist_unread) = match executable_from_info_plist(path, &contents) {
            Ok(named) => (named, false),
            Err(()) => (None, true),
        };
        let main_executable = named.or_else(|| resolve_main_executable(&contents, stem));

        Some(BundleLayout {
            root: path.to_path_buf(),
            main_executable,
            info_plist_unread,
        })
    }
}

/// `Contents/MacOS/<CFBundleExecutable>` if the plist names a regular file
/// there. The value is reduced to its final component, so a hostile
/// `../../elsewhere` can't escape `Contents/MacOS/`. `Ok(None)`: no Info.plist,
/// or it parses but names nothing usable (CoreFoundation sees the same).
/// `Err`: it exists but is a symlink, unreadable, over the cap or unparseable.
fn executable_from_info_plist(bundle: &Path, contents: &Path) -> Result<Option<PathBuf>, ()> {
    let rel = Path::new("Contents/Info.plist");
    match std::fs::symlink_metadata(contents.join("Info.plist")) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    }
    let mut buf = Vec::new();
    ScanRoot::open(bundle)
        .map_err(drop)?
        .open_file(rel)
        .map_err(drop)?
        .take(MAX_INFO_PLIST_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(drop)?;
    if buf.len() as u64 > MAX_INFO_PLIST_BYTES {
        return Err(());
    }

    let info = crate::formats::plist::parse(&buf).ok_or(())?;
    Ok(named_executable(&info, &buf, contents))
}

/// The `CFBundleExecutable` file under `Contents/MacOS`, if `info` names one.
fn named_executable(
    info: &crate::formats::plist::PlistValue,
    buf: &[u8],
    contents: &Path,
) -> Option<PathBuf> {
    let key = "CFBundleExecutable";
    // CoreFoundation keeps the first of a repeated key in a binary plist and
    // the last in XML (#183); `get` is last-wins.
    let exe = if buf.starts_with(b"bplist00") {
        info.as_dict()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    } else {
        info.get(key)
    };
    let name = exe?.as_str()?.to_string();
    let leaf = Path::new(&name).file_name()?;
    let candidate = contents.join("MacOS").join(leaf);
    is_real_file(&candidate).then_some(candidate)
}

/// `Contents/MacOS/<stem>` if it exists as a file; otherwise, if
/// `Contents/MacOS/` holds exactly one regular file, that file; otherwise
/// `None`.
fn resolve_main_executable(contents: &Path, stem: &str) -> Option<PathBuf> {
    let macos = contents.join("MacOS");
    if !is_real_dir(&macos) {
        return None;
    }

    let by_name = macos.join(stem);
    if is_real_file(&by_name) {
        return Some(by_name);
    }

    let mut only_file = None;
    for entry in std::fs::read_dir(&macos).ok()? {
        let entry = entry.ok()?;
        if entry.file_type().ok()?.is_file() {
            if only_file.is_some() {
                return None; // more than one candidate — don't guess
            }
            only_file = Some(entry.path());
        }
    }
    only_file
}

/// A directory that is not a symlink. Bundle members are never followed out
/// of the bundle, matching the walk in `engine/target/walk.rs`.
fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// A regular file that is not a symlink (so never a FIFO or device to block on).
fn is_real_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

/// Whether a bundle member is a code-signature manifest, the one member
/// traversed but not scored (§5.8): `rel` (beneath the bundle `root`) ends in
/// `_CodeSignature/CodeResources`, and opens without following a symlink as a
/// regular file whose content starts `<?xml` or `bplist00`. Anything
/// unreadable or mismatched returns `false`, so it is scored (§11.8).
pub(crate) fn is_signature_manifest(root: &ScanRoot, rel: &Path) -> bool {
    let mut tail = rel.components().rev();
    let named = matches!(
        (tail.next(), tail.next()),
        (Some(Component::Normal(f)), Some(Component::Normal(d)))
            if f == "CodeResources" && d == "_CodeSignature"
    );
    named && starts_as_plist(root, rel)
}

fn starts_as_plist(root: &ScanRoot, rel: &Path) -> bool {
    let Ok(file) = root.open_file(rel) else {
        return false;
    };
    let mut head = Vec::with_capacity(8);
    if file.take(8).read_to_end(&mut head).is_err() {
        return false;
    }
    head.starts_with(b"<?xml") || head.starts_with(b"bplist00")
}

#[cfg(test)]
mod tests;
