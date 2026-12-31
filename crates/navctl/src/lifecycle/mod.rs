//! Pieces `navctl uninstall` and `navctl update` share: failure reporting,
//! shell quoting and the install receipt (§13).
//!
//! Debug builds read `NAV_TEST_ROOT` (act as root).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};

use crate::shellquote;

pub(crate) const RECEIPT_REL: &str = ".local/share/nav/install-receipt.json";
pub(crate) const RECEIPT_MAX: u64 = 64 * 1024;

/// The receipt's `channel` (§13): absent or `"stable"` is stable, `"nightly"`
/// is nightly, anything else, `null` included, is unknown.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) enum RecordedChannel {
    #[default]
    Stable,
    Nightly,
    Unknown,
}

/// The `channel` of `receipt`, whose other fields already parsed: any value
/// that can't be read as a string is unknown, never an error.
fn read_channel(receipt: &[u8]) -> RecordedChannel {
    #[derive(Deserialize)]
    struct Probe {
        #[serde(default, deserialize_with = "present")]
        channel: Option<String>,
    }
    // Without this, `null` would read as absent.
    fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
        String::deserialize(d).map(Some)
    }
    match serde_json::from_slice::<Probe>(receipt) {
        Ok(Probe { channel: None }) => RecordedChannel::Stable,
        Ok(Probe { channel: Some(c) }) if c == "stable" => RecordedChannel::Stable,
        Ok(Probe { channel: Some(c) }) if c == "nightly" => RecordedChannel::Nightly,
        _ => RecordedChannel::Unknown,
    }
}

#[derive(Deserialize)]
pub(crate) struct Receipt {
    pub(crate) schema: u32,
    #[serde(default)]
    pub(crate) target: String,
    pub(crate) binary_path: String,
    pub(crate) binary_sha256: String,
    /// Read separately by `load_receipt`, so no value makes the receipt unreadable.
    #[serde(skip)]
    pub(crate) channel: RecordedChannel,
    pub(crate) path_edit: Option<String>,
}

/// A failure: one `error:` line, optional detail lines, then the next step.
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) msg: String,
    pub(crate) detail: Vec<String>,
    pub(crate) next: String,
    pub(crate) cmd: Option<String>,
}

impl Failure {
    pub(crate) fn new(msg: impl Into<String>, next: impl Into<String>) -> Self {
        Failure {
            msg: msg.into(),
            detail: Vec::new(),
            next: next.into(),
            cmd: None,
        }
    }

    pub(crate) fn cmd(mut self, cmd: String) -> Self {
        self.cmd = Some(cmd);
        self
    }
}

/// `s` with control characters replaced, for text from paths and I/O errors.
pub(crate) fn san(s: &str) -> String {
    nav_core::terminal_safe(s).into_owned()
}

/// An I/O error's text without Rust's ` (os error N)` suffix.
pub(crate) fn io_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(i) if s.ends_with(')') => s[..i].to_string(),
        _ => s,
    }
}

/// True if `e` is a permissions failure, which a plain rerun repeats.
pub(crate) fn denied(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied
}

/// Root for update/uninstall decisions; debug builds honour `NAV_TEST_ROOT`.
/// Syscalls that need a real euid 0 use `service::is_root` instead.
pub(crate) fn acts_as_root() -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("NAV_TEST_ROOT").is_some() {
        return true;
    }
    crate::service::is_root()
}

pub(crate) enum ReceiptState {
    Missing,
    Unreadable(String),
    Found(Receipt),
}

pub(crate) fn load_receipt(env: &Who) -> ReceiptState {
    let path = env.receipt_path();
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ReceiptState::Missing,
        Err(e) => return ReceiptState::Unreadable(io_text(&e)),
    };
    if !meta.file_type().is_file() {
        return ReceiptState::Unreadable("not a regular file".into());
    }
    if meta.len() > RECEIPT_MAX {
        return ReceiptState::Unreadable("too large".into());
    }
    if !env.owned(&meta) {
        return ReceiptState::Unreadable("not owned by you".into());
    }
    if !env.within_home(path.parent().unwrap_or(&path)) {
        return ReceiptState::Unreadable("outside your home directory".into());
    }
    match fs::read(&path) {
        Ok(b) => match serde_json::from_slice::<Receipt>(&b) {
            Ok(r) if r.schema == 1 && Path::new(&r.binary_path).is_absolute() => {
                ReceiptState::Found(Receipt {
                    channel: read_channel(&b),
                    ..r
                })
            }
            Ok(_) => ReceiptState::Unreadable("unsupported contents".into()),
            Err(e) => ReceiptState::Unreadable(e.to_string()),
        },
        Err(e) => ReceiptState::Unreadable(io_text(&e)),
    }
}

pub(crate) fn sha256_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Whose files are being worked on: the invoking user, or under root the
/// `sudo` user (§8).
pub(crate) struct Who {
    pub(crate) root: bool,
    pub(crate) uid: Option<u32>,
    pub(crate) home: PathBuf,
    pub(crate) home_canon: PathBuf,
}

impl Who {
    /// A `Who` for `home`, with its canonical form.
    pub(crate) fn new(root: bool, uid: Option<u32>, home: PathBuf) -> Who {
        let home_canon = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
        Who {
            root,
            uid,
            home,
            home_canon,
        }
    }

    /// The invoking user, with the home directory from `$HOME`, which must
    /// be absolute.
    pub(crate) fn from_home() -> Result<Who, Failure> {
        match std::env::var_os("HOME").map(PathBuf::from) {
            Some(h) if h.is_absolute() => Ok(Who::new(false, None, h)),
            _ => Err(Failure::new(
                "HOME is not set to an absolute path",
                "Set HOME to your home directory and rerun.",
            )),
        }
    }

    pub(crate) fn receipt_path(&self) -> PathBuf {
        self.home.join(RECEIPT_REL)
    }

    /// `p` with the home directory shown as `~`, safe to print.
    pub(crate) fn show(&self, p: &Path) -> String {
        for h in [&self.home, &self.home_canon] {
            if let Ok(rest) = p.strip_prefix(h) {
                return san(&format!("~/{}", rest.display()));
            }
        }
        san(&p.display().to_string())
    }

    /// `p` as a shell word: `~/…` or bare when plain, else single-quoted.
    pub(crate) fn shell_arg(&self, p: &Path) -> String {
        for h in [&self.home, &self.home_canon] {
            if let Ok(rest) = p.strip_prefix(h) {
                let t = format!("~/{}", rest.display());
                if shellquote::is_home_relative(&t) {
                    return t;
                }
            }
        }
        shellquote::shell_arg(p)
    }

    /// `p` is inside the user's home, with symlinks resolved.
    pub(crate) fn within_home(&self, p: &Path) -> bool {
        fs::canonicalize(p).is_ok_and(|c| c.starts_with(&self.home_canon))
    }

    /// Under root, `meta` must belong to the invoking user.
    pub(crate) fn owned(&self, meta: &fs::Metadata) -> bool {
        !self.root || Some(meta.uid()) == self.uid
    }
}

/// The Homebrew formula name when `exe` sits in a `Cellar/<name>/…` path.
pub(crate) fn brew_formula(exe: &Path) -> Option<String> {
    let comps: Vec<_> = exe.components().collect();
    let i = comps.iter().position(|c| c.as_os_str() == "Cellar")?;
    let name = comps.get(i + 1)?.as_os_str().to_str()?;
    let plain = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.@+".contains(c));
    plain.then(|| name.to_string())
}

/// `pid` may exist: anything but `ESRCH` from `kill(pid, 0)` counts.
pub(crate) fn pid_alive(pid: libc::pid_t) -> bool {
    // SAFETY: signal 0 sends nothing; it only checks that the pid exists.
    let r = unsafe { libc::kill(pid, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// `s` as a positive pid, or `None`.
pub(crate) fn parse_pid(s: &str) -> Option<libc::pid_t> {
    s.parse().ok().filter(|p| *p > 0)
}

#[cfg(test)]
mod tests;
