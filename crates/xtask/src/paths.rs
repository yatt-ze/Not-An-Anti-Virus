//! Default locations under the user's home directory.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// `$HOME`; errors if unset.
pub fn home() -> Result<PathBuf> {
    Ok(PathBuf::from(
        std::env::var_os("HOME").context("HOME is not set")?,
    ))
}

/// `arg` if given, else `$HOME/<rel>`; `$HOME` is only read in the latter case.
pub fn or_home(arg: Option<PathBuf>, rel: impl AsRef<Path>) -> Result<PathBuf> {
    match arg {
        Some(p) => Ok(p),
        None => Ok(home()?.join(rel)),
    }
}
