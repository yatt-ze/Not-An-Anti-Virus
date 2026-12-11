//! Removing the installer's PATH line from the user's rc file (§8, §13).

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::lifecycle::{io_text, san, Failure, Receipt};
use crate::ui::Ui;

use super::Env;

/// Contract with `install.sh` (§13): matched exactly.
pub(super) const PATH_MARKER: &str = "# Added by the NAV installer; navctl uninstall removes it";

/// `data` without each marker line that is directly followed by a line
/// `is_export` accepts, or `None` if there is no such pair.
pub(super) fn strip_block(data: &[u8], is_export: &dyn Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
    let lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
    let mut keep: Vec<&[u8]> = Vec::with_capacity(lines.len());
    let mut removed = false;
    let mut i = 0;
    while i < lines.len() {
        if lines[i] == PATH_MARKER.as_bytes() && lines.get(i + 1).is_some_and(|l| is_export(l)) {
            removed = true;
            i += 2;
            continue;
        }
        keep.push(lines[i]);
        i += 1;
    }
    removed.then(|| keep.join(&b'\n'))
}

/// True if `line` is the export line install.sh writes for install directory
/// `dir`: `export PATH="<dir>:$PATH"`, with `$` and backtick escaped, or the
/// literal `$HOME/.local/bin` when that is the directory. The directory is
/// compared after resolving symlinks, since the user may have given a link.
fn is_export(env: &Env, dir: &Path, line: &[u8]) -> bool {
    let Some(value) = std::str::from_utf8(line)
        .ok()
        .and_then(|s| s.strip_prefix("export PATH=\""))
        .and_then(|s| s.strip_suffix(":$PATH\""))
    else {
        return false;
    };
    if value == "$HOME/.local/bin" {
        let default = env.home.join(".local/bin");
        return dir == default
            || dir == env.home_canon.join(".local/bin")
            || fs::canonicalize(&default).is_ok_and(|c| c == dir);
    }
    let mut path = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(e @ ('$' | '`')) => path.push(e),
                _ => return false,
            },
            '$' | '`' | '"' => return false,
            _ => path.push(c),
        }
    }
    Path::new(&path).is_absolute() && fs::canonicalize(&path).is_ok_and(|c| c == dir)
}

/// Replaces `path` through a same-directory temp file, keeping mode and owner.
fn rewrite(path: &Path, data: &[u8], meta: &fs::Metadata) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = dir.join(format!(".{name}.nav-uninstall.{}", std::process::id()));
    let result = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.set_permissions(fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Removes the installer's PATH block when it is safe to, and otherwise keeps
/// it without a word (§8). A write error keeps the receipt.
pub(super) fn remove_path_block(env: &Env, ui: &Ui, r: &Receipt) -> Result<(), Failure> {
    let Some(edit) = &r.path_edit else {
        return Ok(());
    };
    let rc = Path::new(edit);
    let shown = env.show(rc);
    let name = rc.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let parent = rc.parent().unwrap_or(rc);
    if !rc.is_absolute() || !matches!(name, ".zshrc" | ".bash_profile") || !env.within_home(parent)
    {
        return Ok(());
    }
    let meta = match fs::symlink_metadata(rc) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(path_failure(&shown, &io_text(&e))),
    };
    if !meta.file_type().is_file() || !env.owned(&meta) {
        return Ok(());
    }

    let bin = Path::new(&r.binary_path);
    let dir = bin.parent().unwrap_or(bin);
    let others = match fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(Result::ok)
            .any(|e| !matches!(e.file_name().to_str(), Some("navctl" | ".DS_Store"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    };
    if others {
        return Ok(());
    }

    let data = fs::read(rc).map_err(|e| path_failure(&shown, &io_text(&e)))?;
    if let Some(new) = strip_block(&data, &|l| is_export(env, dir, l)) {
        rewrite(rc, &new, &meta).map_err(|e| path_failure(&shown, &io_text(&e)))?;
        ui.step(&format!("Removed the PATH line from {shown}"));
    }
    Ok(())
}

fn path_failure(shown: &str, why: &str) -> Failure {
    Failure::new(
        format!("could not update {shown}: {}", san(why)),
        "navctl was removed and the install receipt kept. To finish, delete the NAV marker line and the line after it.",
    )
}
