//! The evidence a rule gets to look at. A `ScanContext` is built once per scan
//! from a bounded read, so every rule sees the same evidence and none re-reads
//! the filesystem on its own (which would make TOCTOU — §11.7 — unreasonable).
//! Reads past that prefix ([`ScanContext::read_at`], [`ScanContext::for_each_window`])
//! go through the context's own file handle, never a fresh open by path (§11.7).

use std::borrow::Cow;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use crate::beneath::ScanRoot;

/// Cap on how much of a file is read into memory for content rules. Static
/// analysis never needs the whole file, and an unbounded read of hostile input
/// is what §3/§11.9 warn against.
pub const MAX_CONTENT_BYTES: usize = 8 * 1024 * 1024; // 8 MiB

/// Largest single range [`ScanContext::read_at`] will serve in one call.
pub const MAX_RANGE_READ: usize = 16 * 1024 * 1024; // 16 MiB

/// Size of each window [`ScanContext::for_each_window`] reads per iteration.
pub const STREAM_CHUNK: usize = 1024 * 1024; // 1 MiB

/// Most bytes [`ScanContext::for_each_window`] will stream in one call.
pub const MAX_STREAM_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

/// A best-effort stable identity for a file on disk, captured at load so an
/// external check (codesign/spctl), which must run by path, can confirm the
/// path still names the object read (§11.7). The re-check runs *after* the
/// tool, so it narrows, not closes, that window. ctime catches an in-place
/// rewrite with mtime restored and a rename swap-and-back (#380), down to the
/// filesystem's timestamp granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectIdentity {
    pub dev: u64,
    pub inode: u64,
    pub size: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub ctime_secs: i64,
    pub ctime_nanos: i64,
}

impl ObjectIdentity {
    /// Snapshot the identity of the file at `path`, or `None` if it can't be
    /// stat'd (missing, permission, race).
    pub fn of_path(path: &Path) -> Option<Self> {
        Some(Self::from_metadata(&std::fs::metadata(path).ok()?))
    }

    fn from_metadata(md: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: md.dev(),
            inode: md.ino(),
            size: md.size(),
            mtime_secs: md.mtime(),
            mtime_nanos: md.mtime_nsec(),
            ctime_secs: md.ctime(),
            ctime_nanos: md.ctime_nsec(),
        }
    }
}

/// Whether an opened file carries `SF_RESTRICTED` (SIP-protected) and lives
/// on the same volume as `/`: a foreign volume's flags prove nothing.
#[cfg(target_os = "macos")]
fn restricted_on_boot_volume(md: &std::fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    const SF_RESTRICTED: u32 = 0x0008_0000;
    static ROOT_DEV: OnceLock<Option<u64>> = OnceLock::new();
    md.st_flags() & SF_RESTRICTED != 0
        && *ROOT_DEV.get_or_init(|| std::fs::metadata("/").ok().map(|m| m.st_dev()))
            == Some(md.st_dev())
}

#[cfg(not(target_os = "macos"))]
fn restricted_on_boot_volume(_md: &std::fs::Metadata) -> bool {
    false
}

/// Where a [`ScanContext`]'s bytes came from. Rules must consult this before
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
    container: PathBuf,
    member: String,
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
fn anchor(path: &Path) -> Option<Origin> {
    let real = path.canonicalize().ok()?;
    let rel = PathBuf::from(real.file_name()?);
    let root = Arc::new(ScanRoot::open(real.parent()?).ok()?);
    Some(Origin { root, rel })
}

/// A nested zip's masked copy before masking, and the cut-line budget every
/// nested copy in one zip read shares (§6.2, #492).
pub(crate) struct NestedZip {
    pub(crate) unmasked: Arc<crate::zip::Unmasked>,
    /// Read then written back, not atomically: the members of one zip read
    /// are scanned in turn by its visitor.
    pub(crate) cut_budget: Arc<AtomicUsize>,
}

pub struct ScanContext {
    /// The file this content came from, or — when `source` is
    /// [`ContentSource::Embedded`] — a display label that names nothing on
    /// disk.
    pub path: PathBuf,
    /// Bounded prefix of file content. `None` if the file couldn't be read
    /// at all (permissions, FDA gap on macOS, race) — rules must treat that
    /// as "not applicable," never as "clean."
    pub content: Option<Vec<u8>>,
    /// True if `content` was truncated relative to the file's actual size.
    pub truncated: bool,
    pub file_len: Option<u64>,
    /// Identity of the file when its bytes were read, for a real file — used to
    /// confirm a later path-based tool (codesign/spctl) sees the same object
    /// (§11.7). `None` for embedded content or when the stat failed at load.
    pub identity: Option<ObjectIdentity>,
    pub source: ContentSource,
    /// True when the file sits directly in the top level of a mounted disk
    /// image volume, set by [`crate::scan_volumes`] (§6.2).
    pub(crate) image_root: bool,
    /// The opened file carries `SF_RESTRICTED` and is on the boot volume;
    /// see `rules::codesign::sip_protected` (§5.2, #482).
    pub(crate) restricted: bool,
    /// A member's name inside its container, set by
    /// [`ScanContext::from_member`]; `None` otherwise.
    pub(crate) member_name: Option<PathBuf>,
    /// Set for a nested zip's masked copy.
    pub(crate) nested_zip: Option<NestedZip>,
    /// The handle `content` was read through, for a real file — kept so
    /// [`ScanContext::read_at`] and [`ScanContext::for_each_window`] read the
    /// same object `identity` describes, never a fresh open by path (§11.7).
    /// `None` for embedded content or when the open/read failed.
    pub(crate) file: Option<std::fs::File>,
    /// How `file` was reached, so a later check re-opens the same way (§11.7).
    /// `None` wherever `file` is.
    pub(crate) origin: Option<Origin>,
    /// Memoized `codesign -dv` spawn (§5.2) — `None` means the spawn failed
    /// or the platform can't run it. Several rules ask about the same file.
    /// `pub(crate)` so test helpers elsewhere can build a `ScanContext` by
    /// struct literal; use [`ScanContext::codesign_dv`] to read it.
    pub(crate) codesign_dv_cache: OnceLock<Option<(bool, String)>>,
    /// Memoized `spctl` assessment spawn (§5.2), same reasoning as above.
    pub(crate) spctl_cache: OnceLock<Option<String>>,
    /// Memoized signer check (`codesign --verify --all-architectures
    /// -R=...`, §5.2): exit code and stderr. `None` as for the caches above.
    pub(crate) signer_check_cache: OnceLock<Option<(Option<i32>, String)>>,
    /// Memoized strict Apple-anchor check exit code (§5.2, #106).
    pub(crate) strict_anchor_cache: OnceLock<Option<i32>>,
    /// Memoized Apple's-own-signature check exit code (§5.2, #305).
    pub(crate) apple_own_cache: OnceLock<Option<i32>>,
    /// Memoized `suspicious-strings` scan, shared with `credential-phish`;
    /// `None` inside: not applicable (§5.2, #305).
    pub(crate) strings_cache: OnceLock<Option<(crate::rules::StringHits, bool)>>,
    /// Memoized offset-based Mach-O scan (§5.2, #45) — several rules ask
    /// about the same file. `pub(crate)` for the same reason as the caches
    /// above; use [`ScanContext::macho`] to read it.
    pub(crate) macho_cache: OnceLock<crate::macho::MachOScan>,
    /// Memoized ZIP read (§6.2, #86): the member rule and the container rule
    /// both use it. `None` inside: not read.
    pub(crate) zip_cache: OnceLock<Option<crate::rules::ZipInspection>>,
    /// Memoized ZIP-format detection, shared by the same two rules.
    pub(crate) zip_format_cache: OnceLock<Option<bool>>,
    /// Memoized streaming pass shared by `suspicious-strings` and
    /// `high-entropy-content` (§11.12, #53). `None` inside: it doesn't apply.
    pub(crate) shared_stream_cache: OnceLock<Option<crate::rules::SharedStream>>,
    /// Ids of rules that evaluated but could not cover everything they should
    /// have this scan (§10/§11.8). Keyed per rule so one rule's gap can't
    /// clobber another's.
    pub(crate) incomplete_rules: std::sync::Mutex<Vec<&'static str>>,
    /// Bytes this scan read from disk; see [`Self::bytes_read`].
    pub(crate) bytes_read: AtomicU64,
    /// Bytes container readers decompressed; see [`Self::decoded_bytes`].
    pub(crate) decoded_bytes: AtomicU64,
    /// Bytes this scan may still read or decode (§11.12); see
    /// [`Self::allowance_left`].
    pub(crate) allowance: AtomicU64,
    /// Set when work was refused for want of allowance.
    pub(crate) allowance_hit: AtomicBool,
}

impl ScanContext {
    pub fn load(path: &Path) -> Self {
        Self::load_if(path, u64::MAX, |_| true).expect("admit always accepts")
    }

    /// Like [`Self::load`], but calls `admit` with the opened file's length
    /// before reading anything, and returns `None` without reading if it
    /// refuses. A file that can't be opened or stat'd is never refused. The
    /// scan may read and decode at most `allowance` bytes, prefix included.
    pub(crate) fn load_if(
        path: &Path,
        allowance: u64,
        admit: impl FnOnce(u64) -> bool,
    ) -> Option<Self> {
        match anchor(path) {
            Some(o) => Self::load_beneath(&o.root, &o.rel, path.to_path_buf(), allowance, admit),
            None => Some(ScanContext {
                allowance: AtomicU64::new(allowance),
                ..Self::empty(path.to_path_buf(), ContentSource::File)
            }),
        }
    }

    /// [`Self::load_if`] for the file at `rel` beneath `root`, opened without
    /// following a symlink in any component (§11.7); `path` is the label
    /// reported. A file that can't be opened that way, or isn't a regular
    /// file, loads as unreadable — a gap, never clean (§11.8).
    pub(crate) fn load_beneath(
        root: &Arc<ScanRoot>,
        rel: &Path,
        path: PathBuf,
        allowance: u64,
        admit: impl FnOnce(u64) -> bool,
    ) -> Option<Self> {
        let unreadable = || ScanContext {
            allowance: AtomicU64::new(allowance),
            ..Self::empty(path.clone(), ContentSource::File)
        };
        // Identity and length come from the *opened* handle, and the bytes are
        // read through it, so a pre-open `stat` can't be raced (§11.7).
        let Ok(mut f) = root.open_file(rel) else {
            return Some(unreadable());
        };
        let Ok(md) = f.metadata() else {
            return Some(unreadable());
        };
        if !admit(md.len()) {
            return None;
        }
        let file_len = md.len();
        let cap = allowance.min(MAX_CONTENT_BYTES as u64);
        let mut buf = Vec::new();
        let read = (&mut f).take(cap).read_to_end(&mut buf);
        // On error `buf` still holds what was read before it; charge that.
        let loaded = buf.len() as u64;
        let ctx = ScanContext {
            bytes_read: AtomicU64::new(loaded),
            allowance: AtomicU64::new(allowance - loaded),
            // A file exactly `cap` long was read in full; one that stats 0 can't tell.
            allowance_hit: AtomicBool::new(
                cap < MAX_CONTENT_BYTES as u64 && loaded == cap && loaded != file_len,
            ),
            ..unreadable()
        };
        if read.is_err() {
            return Some(ctx);
        }
        Some(ScanContext {
            truncated: loaded < file_len,
            content: Some(buf),
            file_len: Some(file_len),
            identity: Some(ObjectIdentity::from_metadata(&md)),
            restricted: restricted_on_boot_volume(&md),
            file: Some(f),
            origin: Some(Origin {
                root: Arc::clone(root),
                rel: rel.to_path_buf(),
            }),
            ..ctx
        })
    }

    /// Build a context over bytes that never existed as a file — how container
    /// members get scored (Phase 0a writes nothing to disk). `label` is for
    /// display only; [`ContentSource::Embedded`] stops rules treating it as a
    /// path. Set `truncated` when extraction stopped at a budget (§10, §11.8).
    pub fn from_embedded_bytes(
        label: impl Into<PathBuf>,
        content: Vec<u8>,
        truncated: bool,
    ) -> Self {
        let len = content.len() as u64;
        ScanContext {
            content: Some(content),
            truncated,
            file_len: Some(len),
            ..Self::empty(label.into(), ContentSource::Embedded)
        }
    }

    /// [`Self::from_embedded_bytes`] for a container member, labelled
    /// `container!member` and keeping the member's own name for rules.
    pub fn from_member(label: MemberLabel, content: Vec<u8>, truncated: bool) -> Self {
        let shown = format!("{}!{}", label.container.display(), label.member);
        ScanContext {
            member_name: Some(PathBuf::from(label.member)),
            ..Self::from_embedded_bytes(shown, content, truncated)
        }
    }

    /// No content, no file, empty caches: the base every constructor fills
    /// in, so the field list lives in one place.
    fn empty(path: PathBuf, source: ContentSource) -> Self {
        ScanContext {
            path,
            content: None,
            truncated: false,
            file_len: None,
            identity: None,
            source,
            image_root: false,
            restricted: false,
            member_name: None,
            nested_zip: None,
            file: None,
            origin: None,
            codesign_dv_cache: OnceLock::new(),
            spctl_cache: OnceLock::new(),
            signer_check_cache: OnceLock::new(),
            strict_anchor_cache: OnceLock::new(),
            apple_own_cache: OnceLock::new(),
            strings_cache: OnceLock::new(),
            macho_cache: OnceLock::new(),
            zip_cache: OnceLock::new(),
            zip_format_cache: OnceLock::new(),
            shared_stream_cache: OnceLock::new(),
            incomplete_rules: std::sync::Mutex::new(Vec::new()),
            bytes_read: AtomicU64::new(0),
            decoded_bytes: AtomicU64::new(0),
            allowance: AtomicU64::new(u64::MAX),
            allowance_hit: AtomicBool::new(false),
        }
    }

    /// True when this content came from a real file on disk.
    pub fn is_file_backed(&self) -> bool {
        self.source == ContentSource::File
    }

    /// True when [`Self::read_at`]/[`Self::for_each_window`] can actually
    /// reach bytes past `content`: a real, opened file. A rule deciding whether
    /// it can stream/range-read past the prefix should check this, not
    /// [`Self::is_file_backed`] alone.
    pub fn supports_ranged_reads(&self) -> bool {
        self.file.is_some()
    }

    pub fn readable(&self) -> bool {
        self.content.is_some()
    }

    /// Reads exactly `len` bytes starting at `offset`. Served from `content`
    /// when the whole range lies inside it; otherwise read through the file
    /// handle captured at [`Self::load`] (§11.7) — never a fresh open by path.
    ///
    /// Returns `None` if `len > MAX_RANGE_READ`, if `offset + len` overflows
    /// or exceeds the file's length, or if there is no file to fall back to
    /// (embedded content, or a platform with no `read_at`-style syscall) once
    /// the range extends past `content`.
    pub fn read_at(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        self.read_range_cow(offset, len).map(Cow::into_owned)
    }

    /// Core of [`Self::read_at`] and [`ByteSource::read_range`]: borrows
    /// straight from `content` when the whole range is already held there,
    /// so a caller making many small ranged reads (`macho::scan_ranged`)
    /// doesn't copy on every one of them (§5.2).
    fn read_range_cow(&self, offset: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        match self.locate(offset, len)? {
            Some(held) => Some(Cow::Borrowed(held)),
            None => self.read_at_file(offset, len).map(Cow::Owned),
        }
    }

    /// Validates `[offset, offset + len)` for a ranged read: `None` if `len >
    /// MAX_RANGE_READ`, it overflows or passes `file_len`; else the held
    /// bytes, or `Some(None)` when the range must be read from the file.
    fn locate(&self, offset: u64, len: usize) -> Option<Option<&[u8]>> {
        if len > MAX_RANGE_READ {
            return None;
        }
        let end = offset.checked_add(len as u64)?;
        if end > self.file_len? {
            return None;
        }
        let held = self.content.as_deref().and_then(|c| {
            let start = usize::try_from(offset).ok()?;
            c.get(start..start.checked_add(len)?)
        });
        Some(held)
    }

    fn read_at_file(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        if !self.supports_ranged_reads() || !self.spend(len as u64) {
            return None;
        }
        let mut buf = vec![0u8; len];
        self.read_spent_into(offset, &mut buf)?;
        Some(buf)
    }

    fn read_file_into(&self, offset: u64, buf: &mut [u8]) -> Option<()> {
        if !self.supports_ranged_reads() || !self.spend(buf.len() as u64) {
            return None;
        }
        self.read_spent_into(offset, buf)
    }

    /// The disk read behind [`Self::read_file_into`], its allowance already
    /// spent.
    fn read_spent_into(&self, offset: u64, buf: &mut [u8]) -> Option<()> {
        use std::os::unix::fs::FileExt;
        let file = self.file.as_ref()?;
        // Charged on attempt: a read that fails partway may still have read.
        self.bytes_read
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        file.read_exact_at(buf, offset).ok()
    }

    /// Streams `range` to `f` as successive overlapping windows: each window
    /// is the previous window's last `overlap` bytes followed by up to
    /// `STREAM_CHUNK` new bytes, so any byte string of length `<= overlap + 1`
    /// lying in `range` appears whole in at least one window. At most one
    /// window is alive at a time. `overlap` must be `< STREAM_CHUNK`
    /// (debug-asserted; clamped in release). `f`'s bool argument is `true`
    /// only for the window that ends at `range.end` — the true end of the
    /// streamed range, as opposed to a window edge that a later window will
    /// still extend.
    ///
    /// Returns `true` only if the whole range was delivered. Returns `false`,
    /// having delivered whatever it already had, if the range is inverted,
    /// `range.end` exceeds the file's length, the range is longer than
    /// `MAX_STREAM_BYTES` (checked up front — nothing is delivered in that
    /// case), or a chunk read fails. An empty range returns `true` without
    /// calling `f`.
    pub fn for_each_window(
        &self,
        range: std::ops::Range<u64>,
        overlap: usize,
        mut f: impl FnMut(&[u8], bool),
    ) -> bool {
        self.for_each_window_at(range, overlap, |_, window, is_last| f(window, is_last))
    }

    /// [`Self::for_each_window`] whose callback also receives the absolute
    /// file offset of the window's first byte (its carry included).
    pub fn for_each_window_at(
        &self,
        range: std::ops::Range<u64>,
        overlap: usize,
        mut f: impl FnMut(u64, &[u8], bool),
    ) -> bool {
        debug_assert!(overlap < STREAM_CHUNK);
        let overlap = overlap.min(STREAM_CHUNK.saturating_sub(1));

        if range.start == range.end {
            return true;
        }
        if range.start > range.end {
            return false;
        }
        if range.end - range.start > MAX_STREAM_BYTES {
            return false;
        }
        let Some(file_len) = self.file_len else {
            return false;
        };
        if range.end > file_len {
            return false;
        }

        // A window is `[pos - carry, pos + want)`: borrowed from `content`
        // while its chunk is held there, else assembled in `buf`, carry first.
        let mut buf: Vec<u8> = Vec::new();
        let mut prev_held: Option<&[u8]> = None;
        let mut prev_len = 0usize;
        let mut carry = 0usize;
        let mut pos = range.start;
        while pos < range.end {
            let want = STREAM_CHUNK.min((range.end - pos) as usize);
            let len = carry + want;
            let window: &[u8] = match self.locate(pos, want) {
                None => return false,
                Some(Some(_)) => {
                    // `content` is a prefix, so the carry before a held chunk is held too.
                    let start = (pos - carry as u64) as usize;
                    let held = &self.content.as_deref().unwrap_or_default()[start..start + len];
                    prev_held = Some(held);
                    held
                }
                Some(None) => {
                    if buf.is_empty() {
                        buf = vec![0u8; overlap + STREAM_CHUNK];
                    }
                    match prev_held.take() {
                        Some(prev) => buf[..carry].copy_from_slice(&prev[prev.len() - carry..]),
                        None => buf.copy_within(prev_len - carry..prev_len, 0),
                    }
                    if self.read_file_into(pos, &mut buf[carry..len]).is_none() {
                        return false;
                    }
                    &buf[..len]
                }
            };
            let window_start = pos - carry as u64;
            pos += want as u64;
            f(window_start, window, pos == range.end);
            prev_len = len;
            carry = overlap.min(len);
        }
        true
    }

    /// Runs `spawn` at most once per scan and returns the cached
    /// `codesign -dv` result. `None` means the spawn failed, doesn't apply on
    /// this platform, or the file changed identity between the content read
    /// and the tool call (§11.7) — in which case the result can't be trusted.
    pub fn codesign_dv(
        &self,
        spawn: impl FnOnce() -> Option<(bool, String)>,
    ) -> Option<(bool, String)> {
        self.codesign_dv_cache
            .get_or_init(|| self.spawn_if_object_stable(spawn))
            .clone()
    }

    /// Runs `spawn` at most once per scan and returns the cached `spctl`
    /// assessment output. `None` means the spawn failed, doesn't apply on
    /// this platform, or the object changed under the path (§11.7).
    pub fn spctl_assessment(&self, spawn: impl FnOnce() -> Option<String>) -> Option<String> {
        self.spctl_cache
            .get_or_init(|| self.spawn_if_object_stable(spawn))
            .clone()
    }

    /// Runs `spawn` at most once per scan and returns the cached signer check:
    /// `codesign`'s exit code (`None` if killed by a signal) and its stderr.
    /// `None` on the same terms as [`Self::codesign_dv`].
    pub fn signer_check(
        &self,
        spawn: impl FnOnce() -> Option<(Option<i32>, String)>,
    ) -> Option<(Option<i32>, String)> {
        self.signer_check_cache
            .get_or_init(|| self.spawn_if_object_stable(spawn))
            .clone()
    }

    /// Runs `spawn` at most once per scan and returns the cached strict
    /// Apple-anchor check exit code. `None` on the same terms as
    /// [`Self::codesign_dv`].
    pub fn strict_anchor_check(&self, spawn: impl FnOnce() -> Option<i32>) -> Option<i32> {
        *self
            .strict_anchor_cache
            .get_or_init(|| self.spawn_if_object_stable(spawn))
    }

    /// [`Self::strict_anchor_check`] for the `anchor apple` requirement.
    pub fn apple_own_check(&self, spawn: impl FnOnce() -> Option<i32>) -> Option<i32> {
        *self
            .apple_own_cache
            .get_or_init(|| self.spawn_if_object_stable(spawn))
    }

    /// Run a path-based external check bound to the scanned object's identity,
    /// the same guarantee [`Self::codesign_dv`]/[`Self::spctl_assessment`] give
    /// through their caches — for a check that isn't memoized on the context
    /// (e.g. `codesign --verify`). The result is dropped (`None`) if the file
    /// changed identity since load, so a tool that inspected a swapped object
    /// is treated as inconclusive, not trusted (§11.7). Embedded content and
    /// files whose identity couldn't be captured pass through unchanged.
    pub fn run_object_bound<T>(&self, spawn: impl FnOnce() -> Option<T>) -> Option<T> {
        self.spawn_if_object_stable(spawn)
    }

    /// Run a path-based external check, then drop its result if the file no
    /// longer matches the identity captured at load — the tool would have
    /// inspected a different object than the one this scan read, so its verdict
    /// is inconclusive, not clean (§10/§11.7/§11.8). Embedded content and files
    /// whose identity couldn't be captured pass through unchanged.
    fn spawn_if_object_stable<T>(&self, spawn: impl FnOnce() -> Option<T>) -> Option<T> {
        if !self.tool_allowed() {
            return None;
        }
        let out = spawn()?;
        match self.identity {
            Some(at_load) if self.identity_now() != Some(at_load) => None,
            _ => Some(out),
        }
    }

    /// Identity of what the loaded path names now: re-opened the same no-follow
    /// way it was loaded, and also `stat`ed by path as the tool resolved it.
    /// `None` unless both agree; only the `stat` for a context without an origin.
    fn identity_now(&self) -> Option<ObjectIdentity> {
        let by_path = ObjectIdentity::of_path(&self.path)?;
        let Some(o) = &self.origin else {
            return Some(by_path);
        };
        let md = o.root.open_file(&o.rel).ok()?.metadata().ok()?;
        let held = ObjectIdentity::from_metadata(&md);
        (held == by_path).then_some(held)
    }

    /// Runs [`crate::macho::scan_ranged`] against this context at most once
    /// per scan and returns the cached result — the offset-based Mach-O scan
    /// several rules ask about (§5.2, #45). An unreadable context (no
    /// `file_len`) scans as `is_macho: false` rather than panicking.
    pub fn macho(&self) -> &crate::macho::MachOScan {
        self.macho_cache
            .get_or_init(|| crate::macho::scan_ranged(self))
    }

    /// Records that `rule_id` evaluated but could not cover everything it
    /// should have this scan.
    pub fn mark_incomplete(&self, rule_id: &'static str) {
        let mut marked = self
            .incomplete_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !marked.contains(&rule_id) {
            marked.push(rule_id);
        }
    }

    /// Bytes this scan read from disk itself, for the target byte budget
    /// (§11.12): the prefix load and every read past it (counted when
    /// attempted, re-reads again). Reads served from `content` are free;
    /// external tools (`codesign`, `spctl`) are not counted.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }

    /// Bytes this scan's container readers decompressed (zip, xar entries
    /// and TOC, nested layers), for the target byte budget (§11.12). Stored
    /// members are not counted: their bytes were already read.
    pub fn decoded_bytes(&self) -> u64 {
        self.decoded_bytes.load(Ordering::Relaxed)
    }

    /// Adds `n` to [`Self::decoded_bytes`] and takes it from the allowance,
    /// which saturates at zero (recorded as a hit) if `n` does not fit.
    pub(crate) fn add_decoded(&self, n: usize) {
        self.decoded_bytes.fetch_add(n as u64, Ordering::Relaxed);
        if !self.spend(n as u64) {
            self.allowance.store(0, Ordering::Relaxed);
        }
    }

    /// Whether a path-based tool (`codesign`, `spctl`) may run: false, and a
    /// hit recorded, when a real file's allowance left is below its length.
    /// The tool's own reads are not charged (#106).
    pub(crate) fn tool_allowed(&self) -> bool {
        let allowed = !self.is_file_backed() || self.allowance_left() >= self.file_len.unwrap_or(0);
        if !allowed {
            self.note_allowance_hit();
        }
        allowed
    }

    /// `cap` lowered to the allowance left: the most a container decode may
    /// spend, input re-reads included. Returns the cap and whether it was
    /// lowered.
    pub(crate) fn decode_cap(&self, cap: usize) -> (usize, bool) {
        let left = usize::try_from(self.allowance_left()).unwrap_or(usize::MAX);
        (cap.min(left), left < cap)
    }

    /// Bytes this scan may still read from disk or decode (§11.12):
    /// `u64::MAX` for an unbounded scan.
    pub fn allowance_left(&self) -> u64 {
        self.allowance.load(Ordering::Relaxed)
    }

    /// Whether a read, decode or tool run was refused, or a container read
    /// cut short, for want of allowance: the scan did not get the work it
    /// needed (§11.12).
    pub fn allowance_hit(&self) -> bool {
        self.allowance_hit.load(Ordering::Relaxed)
    }

    /// Records that a decode under a lowered [`Self::decode_cap`] stopped
    /// short.
    pub(crate) fn note_allowance_hit(&self) {
        self.allowance_hit.store(true, Ordering::Relaxed);
    }

    /// Takes `n` from the allowance, or refuses (and records it) without
    /// taking anything if fewer than `n` are left.
    fn spend(&self, n: u64) -> bool {
        // A CAS loop rather than `fetch_update`, deprecated on newer stable.
        let mut left = self.allowance.load(Ordering::Relaxed);
        loop {
            let Some(rest) = left.checked_sub(n) else {
                self.note_allowance_hit();
                return false;
            };
            match self.allowance.compare_exchange_weak(
                left,
                rest,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(now) => left = now,
            }
        }
    }

    /// Distinct rules marked incomplete this scan, in marking order.
    pub fn incomplete_rules(&self) -> Vec<&'static str> {
        self.incomplete_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether `rule_id` was marked incomplete this scan.
    pub fn marked_incomplete(&self, rule_id: &'static str) -> bool {
        self.incomplete_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&rule_id)
    }
}

/// Test base for struct literals: an unreadable real-file context with empty
/// caches. Literals set what they need and take the rest with `..Default::default()`.
#[cfg(test)]
impl Default for ScanContext {
    fn default() -> Self {
        Self::empty(PathBuf::new(), ContentSource::File)
    }
}

impl crate::source::ByteSource for ScanContext {
    fn source_len(&self) -> u64 {
        self.file_len.unwrap_or(0)
    }

    fn held_len(&self) -> u64 {
        self.content.as_ref().map_or(0, |c| c.len() as u64)
    }

    fn source_len_is_authoritative(&self) -> bool {
        // A real file's `file_len` is always the true stat'd size, even
        // though `content` is capped. Embedded content's `file_len` is just
        // how much was captured — the real member may be bigger — but only
        // when extraction actually stopped short (`truncated`).
        !(self.source == ContentSource::Embedded && self.truncated)
    }

    fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        self.read_range_cow(off, len)
    }

    fn read_exact_at(&self, off: u64, buf: &mut [u8]) -> Option<()> {
        match self.locate(off, buf.len())? {
            Some(held) => {
                buf.copy_from_slice(held);
                Some(())
            }
            None => self.read_file_into(off, buf),
        }
    }
}

#[cfg(test)]
mod tests;
