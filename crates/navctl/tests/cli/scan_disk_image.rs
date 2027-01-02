//! End-to-end coverage for `navctl scan` / `rules test` on disk images
//! (§6.2, #86): images are built with `hdiutil create`, and every test
//! checks that nothing stays mounted under its private scratch root. They
//! run one at a time: under concurrent load hdiutil fails with EAGAIN and
//! `create` can leave its own temporary attach behind.
//!
//! Locally they are opt-in (`NAV_DISK_IMAGE_TESTS=1`): mounting can raise a
//! removable-volume prompt (#187) and flakes under load (#243). CI always runs them.
#![cfg(target_os = "macos")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nav_core::PlistValue;

const DROPPER_SH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../nav-core/fixtures/suspicious/dropper/dropper.sh"
);

/// `Sandbox::new(tag)`, or returns from the calling test when disk-image
/// tests are off (see the module doc).
macro_rules! sandbox {
    ($tag:expr) => {
        // SAFETY: getuid takes no arguments and never fails.
        if enabled(tests_wanted(), unsafe { libc::getuid() }) {
            Sandbox::new($tag)
        } else {
            nav_core::safe_eprintln!("skipped: set NAV_DISK_IMAGE_TESTS=1 to run disk-image tests");
            return;
        }
    };
}

fn tests_wanted() -> bool {
    std::env::var_os("CI").is_some()
        || std::env::var_os("NAV_DISK_IMAGE_TESTS").is_some_and(|v| v == "1")
}

/// Whether to run the disk-image tests. Panics if they are wanted as root,
/// whose scratch root ignores `TMPDIR` and so is not the sandbox's (§6.2).
fn enabled(wanted: bool, uid: libc::uid_t) -> bool {
    assert!(!wanted || uid != 0, "disk-image tests can't run as root");
    wanted
}

#[test]
#[should_panic(expected = "can't run as root")]
fn root_refused() {
    enabled(true, 0);
}

/// Longest any helper tool may take.
const TOOL_BOUND: Duration = Duration::from_secs(120);

/// How long a killed process may take to be reaped before it is abandoned.
const REAP_BOUND: Duration = Duration::from_secs(5);

/// Runs `program args` with empty stdin; `None` if it couldn't start or was
/// killed at `bound`. Never panics and never blocks for much longer.
fn try_tool(program: &str, args: &[&std::ffi::OsStr], bound: Duration) -> Option<Output> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take().and_then(drain);
    let stderr = child.stderr.take().and_then(drain);
    let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
        wait_child(&mut child, Duration::ZERO);
        return None;
    };
    let status = wait_child(&mut child, bound)?;
    // A helper that outlives the tool may hold the pipes open.
    Some(Output {
        status,
        stdout: stdout.recv_timeout(REAP_BOUND).ok()?,
        stderr: stderr.recv_timeout(REAP_BOUND).ok()?,
    })
}

/// Reads `pipe` to its end on a thread; `None` if the thread can't start.
fn drain(
    mut pipe: impl std::io::Read + Send + 'static,
) -> Option<std::sync::mpsc::Receiver<Vec<u8>>> {
    let (tx, rx) = std::sync::mpsc::channel();
    // `thread::spawn` would panic instead.
    std::thread::Builder::new()
        .spawn(move || {
            let mut all = Vec::new();
            let _ = pipe.read_to_end(&mut all);
            let _ = tx.send(all);
        })
        .ok()?;
    Some(rx)
}

/// As [`try_tool`] within [`TOOL_BOUND`]; panics if it was killed.
fn tool(program: &str, args: &[&std::ffi::OsStr]) -> Output {
    try_tool(program, args, TOOL_BOUND)
        .unwrap_or_else(|| panic!("{program} {args:?} still running after {TOOL_BOUND:?}"))
}

/// Waits up to `bound` for `child`, then kills it and returns `None`.
fn wait_child(child: &mut Child, bound: Duration) -> Option<std::process::ExitStatus> {
    let child = std::cell::RefCell::new(child);
    wait_or_kill(
        || child.borrow_mut().try_wait().ok().flatten(),
        || {
            let _ = child.borrow_mut().kill();
        },
        bound,
        REAP_BOUND,
    )
}

/// Polls `exited` for up to `bound`; then calls `kill`, polls for up to
/// `reap` more so the process is reaped, and returns `None` either way.
fn wait_or_kill<T>(
    mut exited: impl FnMut() -> Option<T>,
    kill: impl FnOnce(),
    bound: Duration,
    reap: Duration,
) -> Option<T> {
    let mut poll = |bound: Duration| {
        let deadline = Instant::now() + bound;
        loop {
            let status = exited();
            if status.is_some() || Instant::now() >= deadline {
                return status;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let status = poll(bound);
    if status.is_none() {
        kill();
        poll(reap);
    }
    status
}

/// A process that never reports its exit, even once killed, is abandoned.
#[test]
fn unreaped_child_abandoned() {
    let mut killed = false;
    let ms = Duration::from_millis(50);
    let start = Instant::now();
    assert!(wait_or_kill(|| None::<()>, || killed = true, ms, ms).is_none());
    assert!(killed);
    assert!(start.elapsed() < Duration::from_secs(10));
}

/// The pid of a process that has exited.
fn dead_pid() -> u32 {
    let mut gone = Command::new("/usr/bin/true").spawn().unwrap();
    assert!(wait_child(&mut gone, TOOL_BOUND).is_some());
    gone.id()
}

#[test]
fn hung_tool_killed() {
    let start = Instant::now();
    assert!(try_tool("/bin/sleep", &[os("60")], Duration::from_millis(200)).is_none());
    assert!(start.elapsed() < Duration::from_secs(30));
}

/// A private temp tree; navctl runs with `TMPDIR` inside it, so its scratch
/// root is per test. Drop detaches anything left mounted there, then
/// removes the tree, or keeps it if something may still be attached.
struct Sandbox {
    root: PathBuf,
    _serial: std::sync::MutexGuard<'static, ()>,
}

impl Sandbox {
    fn new(tag: &str) -> Self {
        static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        static N: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "navctl-dmg-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        Sandbox {
            root,
            _serial: serial,
        }
    }

    fn src(&self) -> PathBuf {
        self.root.join("src")
    }

    fn scratch(&self) -> PathBuf {
        self.root.join("tmp/navctl-scratch")
    }

    /// `hdiutil create -srcfolder src` in `format`.
    fn image(&self, name: &str, format: &str) -> PathBuf {
        let out = self.root.join(name);
        let src = self.src();
        let created = hdiutil(&[
            os("create"),
            os("-volname"),
            os("NavTest"),
            os("-format"),
            os(format),
            os("-srcfolder"),
            os(&src),
            os(&out),
        ]);
        assert!(created, "hdiutil create {format}");
        self.wait_released();
        out
    }

    /// Waits until nothing under the sandbox is attached: `hdiutil create`
    /// attaches internally and may detach after it returns, or not at all.
    fn wait_released(&self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.mounts().is_empty() {
            if Instant::now() >= deadline {
                self.detach_all();
                assert_eq!(self.mounts(), Vec::new(), "could not release");
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn detach_all(&self) {
        for (device, _) in self.mounts() {
            hdiutil(&[os("detach"), os(&device), os("-force")]);
        }
    }

    fn navctl(&self, args: &[&str], target: &Path) -> Output {
        Spawned::start(self, args, target).finish(RUN_BOUND)
    }

    fn mounts(&self) -> Vec<(String, String)> {
        mounts_under(&self.root)
    }

    /// Nothing mounted under the sandbox, and no run directory left.
    fn assert_clean(&self) {
        assert_eq!(self.mounts(), Vec::new(), "mount left behind");
        if let Ok(entries) = std::fs::read_dir(self.scratch()) {
            let left: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            assert!(left.is_empty(), "scratch entries left: {left:?}");
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // No panicking helper: this also runs while a failed test unwinds.
        let detach = |device: &str| {
            hdiutil(&[os("detach"), os(device), os("-force")]);
        };
        if !teardown(&self.root, || try_mounts_under(&self.root), detach) {
            nav_core::safe_eprintln!(
                "kept {}: an image may still be attached under it",
                self.root.display()
            );
        }
    }
}

/// Detaches what `lookup` lists, then deletes `root`. Returns false and keeps
/// `root` unless a lookup confirmed that nothing is attached: the delete would
/// go into a mounted volume.
fn teardown(
    root: &Path,
    mut lookup: impl FnMut() -> Option<Vec<(String, String)>>,
    mut detach: impl FnMut(&str),
) -> bool {
    let Some(attached) = lookup() else {
        return false;
    };
    for (device, _) in &attached {
        detach(device);
    }
    if !attached.is_empty() && !lookup().is_some_and(|left| left.is_empty()) {
        return false;
    }
    let _ = try_tool(
        "/usr/bin/chflags",
        &[os("-R"), os("nouchg,nouappnd"), os(root)],
        TOOL_BOUND,
    );
    let _ = std::fs::remove_dir_all(root);
    true
}

/// Teardown deletes the tree only after a lookup that lists nothing.
#[test]
fn teardown_keeps_unsure() {
    let image = || Some(vec![("/dev/disk9".to_string(), String::new())]);
    let none = || Some(Vec::new());
    for (name, lookups, detached, deleted) in [
        ("nothing attached", vec![none()], 0, true),
        ("detached", vec![image(), none()], 1, true),
        ("first lookup failed", vec![None], 0, false),
        ("still attached", vec![image(), image()], 1, false),
        ("second lookup failed", vec![image(), None], 1, false),
    ] {
        let root = std::env::temp_dir().join(format!("navctl-teardown-{}", std::process::id()));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let mut lookups = lookups.into_iter();
        let mut devices = Vec::new();
        let done = teardown(
            &root,
            || lookups.next().expect("an extra lookup"),
            |device| devices.push(device.to_string()),
        );
        let exists = root.join("sub").exists();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!((done, exists), (deleted, !deleted), "{name}");
        assert_eq!(devices, vec!["/dev/disk9"; detached], "{name}");
    }
}

/// Runs `/usr/bin/hdiutil args`, retrying while concurrent runs make it
/// fail with EAGAIN, or a race with a scanner (XProtect on CI runners) with
/// EBUSY. Never pass `-quiet`: it closes stderr, which hides
/// the error and disables the retry (#243). False if it failed or hung.
fn hdiutil(args: &[&std::ffi::OsStr]) -> bool {
    for attempt in 1..=10 {
        let Some(out) = try_tool("/usr/bin/hdiutil", args, TOOL_BOUND) else {
            nav_core::safe_eprintln!("hdiutil {args:?} hung");
            return false;
        };
        if out.status.success() {
            return true;
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        nav_core::safe_eprintln!(
            "hdiutil {args:?} attempt {attempt}: {}: {}",
            out.status,
            stderr.trim()
        );
        if !stderr.contains("temporarily unavailable") && !stderr.contains("Resource busy") {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200 * attempt));
    }
    false
}

fn os<S: AsRef<std::ffi::OsStr> + ?Sized>(s: &S) -> &std::ffi::OsStr {
    s.as_ref()
}

/// (whole-disk device, mount point) of each image mounted under `dir`, or
/// whose image file is under it (mount point then empty).
fn mounts_under(dir: &Path) -> Vec<(String, String)> {
    try_mounts_under(dir).expect("hdiutil info plist")
}

/// As [`mounts_under`]; `None` if `hdiutil info` hung, failed or gave no
/// image list.
fn try_mounts_under(dir: &Path) -> Option<Vec<(String, String)>> {
    let args = [os("info"), os("-plist")];
    let out = try_tool("/usr/bin/hdiutil", &args, TOOL_BOUND)?;
    listed_under(&out, dir)
}

/// [`attached_under`] for the finished `hdiutil info`; `None` if it failed.
fn listed_under(out: &Output, dir: &Path) -> Option<Vec<(String, String)>> {
    if !out.status.success() {
        nav_core::safe_eprintln!("hdiutil info: {}: {}", out.status, stderr(out).trim());
        return None;
    }
    attached_under(&out.stdout, dir)
}

/// The [`mounts_under`] entries in `plist`, the output of `hdiutil info -plist`.
/// `dir` may be an image file, which matches only that image's attachments.
fn attached_under(plist: &[u8], dir: &Path) -> Option<Vec<(String, String)>> {
    let info = nav_core::formats::plist::parse(plist)?;
    let mut found = Vec::new();
    for img in info.get("images").and_then(PlistValue::as_array)? {
        let entities = img
            .get("system-entities")
            .and_then(PlistValue::as_array)
            .unwrap_or_default();
        let device = entities
            .first()
            .and_then(|e| e.get("dev-entry"))
            .and_then(PlistValue::as_str)
            .unwrap_or_default();
        let mounted = entities.iter().find_map(|e| {
            e.get("mount-point")
                .and_then(PlistValue::as_str)
                .filter(|mp| Path::new(mp).starts_with(dir))
        });
        let image = img.get("image-path").and_then(PlistValue::as_str);
        if let Some(mp) = mounted {
            found.push((device.to_string(), mp.to_string()));
        } else if image.is_some_and(|p| Path::new(p).starts_with(dir)) {
            found.push((device.to_string(), String::new()));
        }
    }
    Some(found)
}

/// `hdiutil info -plist` output for unmounted `(image path, device)` pairs.
fn info_plist(images: &[(&str, &str)]) -> String {
    let images: String = images
        .iter()
        .map(|(path, device)| {
            format!(
                "<dict><key>image-path</key><string>{path}</string>\
                 <key>system-entities</key><array><dict>\
                 <key>dev-entry</key><string>{device}</string></dict></array></dict>"
            )
        })
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <plist version=\"1.0\"><dict><key>images</key><array>{images}</array></dict></plist>"
    )
}

/// An image's own attachment is told apart from an unmounted one of its clone.
#[test]
fn clone_not_matched() {
    let plist = info_plist(&[
        ("/t/tmp/navctl-scratch/run/race.dmg", "/dev/disk7"),
        ("/t/race.dmg", "/dev/disk9"),
    ]);
    let under = |dir: &str| attached_under(plist.as_bytes(), Path::new(dir)).unwrap();
    assert_eq!(under("/t").len(), 2);
    assert_eq!(
        under("/t/race.dmg"),
        [("/dev/disk9".to_string(), String::new())]
    );
}

/// A failed `hdiutil info`, or one without an image list, isn't "none attached".
#[test]
fn failed_lookup_is_none() {
    use std::os::unix::process::ExitStatusExt;
    let listed = |code: i32, plist: &str| {
        let out = Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: plist.as_bytes().to_vec(),
            stderr: Vec::new(),
        };
        listed_under(&out, Path::new("/t"))
    };
    let empty = info_plist(&[]);
    assert_eq!(listed(0, &empty), Some(Vec::new()));
    assert_eq!(listed(1, &empty), None);
    assert_eq!(listed(0, &empty.replace("images", "other")), None);
    assert_eq!(listed(0, ""), None);
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Neither stream mentions the scratch mount.
fn assert_no_scratch_path(o: &Output) {
    for text in [stdout(o), stderr(o)] {
        assert!(!text.contains("navctl-scratch"), "{text}");
    }
}

#[test]
fn a_clean_image_is_complete_in_both_formats() {
    let sb = sandbox!("clean");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    for format in ["UDZO", "UDRW"] {
        let image = sb.image(&format!("clean-{format}.dmg"), format);
        let out = sb.navctl(&["scan"], &image);
        assert_eq!(out.status.code(), Some(0), "{format}: {}", stderr(&out));
        let lines: Vec<_> = stdout(&out).lines().map(str::to_owned).collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("No findings  "), "{lines:?}");
        assert!(lines[0].contains(image.to_str().unwrap()), "{lines:?}");
        assert!(lines[0].ends_with("(disk image, 1 file)"), "{lines:?}");
        assert!(!stderr(&out).contains("not inspected"), "{}", stderr(&out));
        assert_no_scratch_path(&out);

        let verbose = sb.navctl(&["scan", "--verbose"], &image);
        let member = format!("{}!readme.txt", image.display());
        let short = format!(
            "{}!readme.txt",
            image.file_name().unwrap().to_string_lossy()
        );
        assert!(stdout(&verbose).contains(&short), "{}", stdout(&verbose));

        let rules = sb.navctl(&["rules", "test"], &image);
        assert_eq!(rules.status.code(), Some(0), "{}", stdout(&rules));
        assert!(
            stdout(&rules).contains("Disk image, 1 file"),
            "{}",
            stdout(&rules)
        );
        assert!(!stdout(&rules).contains(UNINSPECTED), "{}", stdout(&rules));
        assert_no_scratch_path(&rules);

        let json = sb.navctl(&["rules", "test", "--json"], &image);
        let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(v["kind"], "disk-image");
        assert_eq!(v["coverage_complete"], true);
        assert_eq!(v["volumes"], 1);
        assert_eq!(v["results"][0]["path"], member.as_str());
        sb.assert_clean();
    }
}

const UNINSPECTED: &str = "uninspected-container";

#[test]
fn a_dropper_inside_an_image_is_found() {
    let sb = sandbox!("dropper");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    std::fs::copy(DROPPER_SH, sb.src().join("install.sh")).unwrap();
    let image = sb.image("dropper.dmg", "UDZO");

    let out = sb.navctl(&["scan"], &image);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.starts_with("Suspicious  "), "{text}");
    assert!(text.contains("dropper.dmg!install.sh"), "{text}");
    assert_no_scratch_path(&out);

    let json = sb.navctl(&["scan", "--json"], &image);
    let objects: Vec<serde_json::Value> = stdout(&json)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // Members first, then the target summary (#51).
    let (summary, members) = objects.split_last().unwrap();
    assert_eq!(summary["kind"], "disk-image");
    assert_eq!(summary["files"], 2);
    assert!(summary["volumes"].is_number() && summary["mount_gaps"].is_array());
    let paths: Vec<String> = members
        .iter()
        .map(|v| v["path"].as_str().unwrap().to_owned())
        .collect();
    let label = |n: &str| format!("{}!{n}", image.display());
    assert_eq!(paths, vec![label("install.sh"), label("readme.txt")]);

    let rules = sb.navctl(&["rules", "test"], &image);
    assert_eq!(rules.status.code(), Some(1));
    assert!(
        stdout(&rules).contains("dropper.dmg!install.sh  Suspicious, score"),
        "{}",
        stdout(&rules)
    );
    sb.assert_clean();
}

#[test]
fn no_mount_keeps_the_image_unread() {
    let sb = sandbox!("no-mount");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let image = sb.image("plain.dmg", "UDZO");
    for cmd in [
        &["scan", "--no-mount"][..],
        &["rules", "test", "--no-mount"][..],
    ] {
        let out = sb.navctl(cmd, &image);
        assert_eq!(out.status.code(), Some(3), "{cmd:?}");
        let text = stdout(&out) + &stderr(&out);
        assert!(text.contains("not inspected"), "{cmd:?}: {text}");
        assert!(
            text.contains("disk image not mounted: --no-mount"),
            "{cmd:?}: {text}"
        );
    }
    assert!(!sb.scratch().exists(), "--no-mount must not create scratch");
}

#[test]
fn a_corrupted_image_is_partial_with_a_reason() {
    let sb = sandbox!("corrupt");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let image = sb.image("corrupt.dmg", "UDZO");
    let mut bytes = std::fs::read(&image).unwrap();
    for b in &mut bytes[2000..2200] {
        *b = 0xff;
    }
    std::fs::write(&image, bytes).unwrap();

    let out = sb.navctl(&["scan"], &image);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("disk image not mounted"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("not inspected"), "{}", stdout(&out));
    assert!(
        stdout(&out).starts_with("Not fully checked"),
        "{}",
        stdout(&out)
    );

    assert_no_scratch_path(&out);

    let rules = sb.navctl(&["rules", "test"], &image);
    assert_eq!(rules.status.code(), Some(3));
    assert!(
        stdout(&rules).contains("Not inspected: disk image not mounted: "),
        "{}",
        stdout(&rules)
    );
    assert_no_scratch_path(&rules);
    sb.assert_clean();
}

/// An AES-128 encrypted UDZO image of `sb.src()`, password `pw`.
fn encrypted_image(sb: &Sandbox, name: &str) -> PathBuf {
    use std::io::Write;
    let image = sb.root.join(name);
    let mut child = Command::new("/usr/bin/hdiutil")
        .args(["create", "-quiet", "-encryption", "AES-128", "-stdinpass"])
        .args(["-format", "UDZO", "-srcfolder"])
        .arg(sb.src())
        .arg(&image)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"pw").unwrap();
    let status = wait_child(&mut child, TOOL_BOUND).expect("hdiutil create hung");
    assert!(status.success());
    sb.wait_released();
    image
}

/// An encrypted image stops at `hdiutil isencrypted`, never reaching
/// `imageinfo` or `attach`, so no passphrase prompt can appear; it scans
/// `Partial` through `uninspected-container`.
#[test]
fn an_encrypted_image_is_never_attached() {
    let sb = sandbox!("encrypted");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let image = encrypted_image(&sb, "enc.dmg");

    let start = Instant::now();
    let out = sb.navctl(&["scan"], &image);
    assert!(start.elapsed() < Duration::from_secs(20));
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("disk image not mounted: image is encrypted"),
        "{text}"
    );
    assert!(
        text.contains("disk image (encrypted) not inspected"),
        "{text}"
    );
    sb.assert_clean();
}

/// `Applications -> /Applications` (in every app DMG) and a link to a host
/// file are not followed, and do not make the image `Partial`.
#[test]
fn symlinks_do_not_leave_the_volume() {
    let sb = sandbox!("symlinks");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    std::os::unix::fs::symlink("/Applications", sb.src().join("Applications")).unwrap();
    std::os::unix::fs::symlink(DROPPER_SH, sb.src().join("host.sh")).unwrap();
    let image = sb.image("links.dmg", "UDZO");

    let out = sb.navctl(&["scan", "--json"], &image);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let lines: Vec<_> = stdout(&out).lines().map(str::to_owned).collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("links.dmg!readme.txt"), "{lines:?}");
    assert!(lines[1].contains("\"kind\":\"disk-image\""), "{lines:?}");
    sb.assert_clean();
}

/// One `ScanBudget` covers the image: a file limit below its file count
/// makes it `Partial`.
#[test]
fn the_scan_budget_applies_to_the_image() {
    let sb = sandbox!("budget");
    std::fs::write(sb.src().join("a.txt"), "a\n").unwrap();
    std::fs::write(sb.src().join("b.txt"), "b\n").unwrap();
    let image = sb.image("budget.dmg", "UDZO");
    let out = sb.navctl(&["scan", "--max-files", "1"], &image);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stdout(&out).starts_with("Not fully checked"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("max-files"), "{}", stdout(&out));
    assert_no_scratch_path(&out);
    sb.assert_clean();
}

/// A directory on the volume that can't be read (as with a denied
/// removable-volume prompt, #187) makes the image `Partial`, never clean,
/// and names the directory (§11.8).
#[test]
fn an_unreadable_directory_is_a_gap() {
    let sb = sandbox!("unreadable");
    let (rw, mnt, image) = (
        sb.root.join("rw.dmg"),
        sb.root.join("m"),
        sb.root.join("locked.dmg"),
    );
    let run = |a: &str| assert!(hdiutil(&a.split(' ').map(os).collect::<Vec<_>>()), "{a}");
    let (rw_s, mnt_s) = (rw.to_str().unwrap(), mnt.to_str().unwrap());
    std::fs::create_dir(&mnt).unwrap();
    run(&format!("create -size 2m -fs HFS+ -volname NavTest {rw_s}"));
    run(&format!(
        "attach -nobrowse -owners on -mountpoint {mnt_s} {rw_s}"
    ));
    std::fs::write(mnt.join("ok.txt"), "ok\n").unwrap();
    std::fs::create_dir(mnt.join("locked")).unwrap();
    std::fs::copy(DROPPER_SH, mnt.join("locked/dropper.sh")).unwrap();
    std::fs::set_permissions(mnt.join("locked"), PermissionsExt::from_mode(0o000)).unwrap();
    run(&format!("detach {mnt_s}"));
    sb.wait_released();
    run(&format!(
        "convert -format UDZO -o {} {rw_s}",
        image.display()
    ));

    let out = sb.navctl(&["scan"], &image);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.starts_with("Not fully checked"), "{text}");
    assert!(
        text.contains("couldn't be read") && text.contains("locked.dmg!locked"),
        "{text}"
    );
    assert_no_scratch_path(&out);
    sb.assert_clean();
}

#[test]
fn an_image_over_the_size_caps_is_not_mounted() {
    let sb = sandbox!("caps");
    // Past the 16 GiB file cap: sparse, with a UDIF trailer magic.
    let huge = sb.root.join("huge.dmg");
    let f = std::fs::File::create(&huge).unwrap();
    let len = (16u64 << 30) + 4096;
    f.set_len(len).unwrap();
    use std::os::unix::fs::FileExt;
    f.write_all_at(b"koly", len - 512).unwrap();
    drop(f);
    // Past the 64 GiB logical cap: a sparse image with no filesystem.
    let wide = sb.root.join("wide");
    assert!(hdiutil(&[
        os("create"),
        os("-size"),
        os("65g"),
        os("-type"),
        os("SPARSE"),
        os("-layout"),
        os("NONE"),
        os(&wide),
    ]));
    sb.wait_released();

    for image in [huge, sb.root.join("wide.sparseimage")] {
        let out = sb.navctl(&["scan"], &image);
        assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
        assert!(
            stdout(&out).contains("extraction limit exceeded"),
            "{}",
            stdout(&out)
        );
    }
    sb.assert_clean();
}

/// Opens a run directory's lock file, creating it.
fn lock_file(dir: &Path) -> std::fs::File {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("lock"))
        .unwrap()
}

/// The sweep detaches and removes run directories whose lock is free, and
/// keeps locked ones; lockless ones go by pid (§6.2, #174).
#[test]
fn stale_mounts_from_a_dead_run_are_swept() {
    let sb = sandbox!("stale");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let image = sb.image("stale.dmg", "UDZO");
    std::fs::create_dir(sb.scratch()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(sb.scratch(), std::fs::Permissions::from_mode(0o700)).unwrap();

    let dead_pid = dead_pid();
    let live_pid = std::process::id();
    let run = |pid: u32, tag: &str| {
        let dir = sb.scratch().join(format!("{pid}-{tag}"));
        std::fs::create_dir(&dir).unwrap();
        dir
    };
    // Its pid is alive (ours), but nothing holds its lock.
    let mounted = run(live_pid, "0001");
    drop(lock_file(&mounted));
    let unmounted = run(live_pid, "0002");
    drop(lock_file(&unmounted));
    // Its pid is gone, but the lock is held.
    let locked = run(dead_pid, "0003");
    let held = lock_file(&locked);
    // SAFETY: flock on a descriptor we own.
    assert_eq!(
        unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&held), libc::LOCK_EX) },
        0
    );
    let legacy_dead = run(dead_pid, "0004");
    let legacy_live = run(live_pid, "0005");

    // One image can only be attached once at a time.
    for (dir, mount) in [(&mounted, true), (&unmounted, false), (&locked, false)] {
        let copy = dir.join("image.dmg");
        std::fs::copy(&image, &copy).unwrap();
        let mut args = vec![os("attach"), os("-readonly"), os("-nobrowse")];
        if mount {
            args.extend([os("-mountrandom"), os(dir)]);
        } else {
            args.push(os("-nomount"));
        }
        args.push(os(&copy));
        assert!(hdiutil(&args), "attach in {}", dir.display());
    }
    assert_eq!(sb.mounts().len(), 3, "{:?}", sb.mounts());

    let out = sb.navctl(&["scan"], &image);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("stale scratch mount"),
        "{}",
        stderr(&out)
    );
    let left = sb.mounts();
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(mounts_under(&locked), left);
    for (dir, kept) in [
        (&mounted, false),
        (&unmounted, false),
        (&locked, true),
        (&legacy_dead, false),
        (&legacy_live, true),
    ] {
        assert_eq!(dir.exists(), kept, "{}", dir.display());
    }
    drop(held);
}

/// SIGINT while the image is attaching: navctl exits 130. If the attach
/// was killed, the run directory is kept and the next run sweeps it.
#[test]
fn an_interrupted_scan_detaches_and_exits_130() {
    let sb = sandbox!("sigint");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let image = sb.image("sigint.dmg", "UDZO");
    let mut run = Spawned::start(&sb, &["scan"], &image);
    // Wait for the run directory, which exists for the whole attach.
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::fs::read_dir(sb.scratch()).map_or(true, |mut d| d.next().is_none()) {
        assert!(Instant::now() < deadline, "no run directory appeared");
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(300));
    run.signal(libc::SIGINT);
    let out = run.finish(RUN_BOUND);
    // The attach may already have finished and the scan with it.
    if out.status.code() != Some(0) {
        assert_eq!(out.status.code(), Some(130), "{}", stderr(&out));
        assert!(stderr(&out).contains("interrupted"), "{}", stderr(&out));
    }
    if stderr(&out).contains("may still be attached") {
        let next = sb.navctl(&["scan"], &image);
        assert_eq!(next.status.code(), Some(0), "{}", stderr(&next));
    }
    sb.assert_clean();
}

/// An image another process attached with `-nomount` is scanned through
/// navctl's own clone, and the other attachment is left alone (#175).
#[test]
fn an_image_attached_elsewhere_stays_attached() {
    let sb = sandbox!("held");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let image = sb.image("held.dmg", "UDZO");
    assert!(hdiutil(&[
        os("attach"),
        os("-nomount"),
        os("-readonly"),
        os(&image)
    ]));
    let held = sb.mounts();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].1, "", "{held:?}");

    let out = sb.navctl(&["scan"], &image);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).ends_with("(disk image, 1 file)\n"),
        "{}",
        stdout(&out)
    );
    assert_no_scratch_path(&out);
    assert_eq!(sb.mounts(), held);
    assert_eq!(mounts_under(&sb.scratch()), Vec::new());
    sb.detach_all();
    sb.assert_clean();
}

/// An image on another volume than the scratch directory cannot be cloned
/// and is never copied: it is `Partial` with the reason (#176).
#[test]
fn an_image_on_another_volume_is_not_copied() {
    let sb = sandbox!("off-volume");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let inner = sb.image("inner.dmg", "UDZO");
    let outer_src = sb.root.join("outer-src");
    std::fs::create_dir(&outer_src).unwrap();
    std::fs::rename(&inner, outer_src.join("inner.dmg")).unwrap();
    let outer = sb.root.join("outer.dmg");
    assert!(hdiutil(&[
        os("create"),
        os("-format"),
        os("UDZO"),
        os("-srcfolder"),
        os(&outer_src),
        os(&outer),
    ]));
    sb.wait_released();
    let vol = sb.root.join("vol");
    std::fs::create_dir(&vol).unwrap();
    assert!(hdiutil(&[
        os("attach"),
        os("-readonly"),
        os("-nobrowse"),
        os("-mountpoint"),
        os(&vol),
        os(&outer),
    ]));

    let out = sb.navctl(&["scan"], &vol.join("inner.dmg"));
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("different volume from the scratch directory and is not copied"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).starts_with("Not fully checked"));
    assert_eq!(mounts_under(&sb.scratch()), Vec::new());
    sb.detach_all();
    sb.assert_clean();
}

/// `uchg`/`uappnd` on the image do not keep its clone from being removed.
#[test]
fn an_immutable_image_leaves_no_clone_behind() {
    let sb = sandbox!("uchg");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let image = sb.image("locked.dmg", "UDZO");
    let locked = tool("/usr/bin/chflags", &[os("uchg,uappnd"), os(&image)]);
    assert!(locked.status.success());
    let out = sb.navctl(&["scan"], &image);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    sb.assert_clean();
}

/// A volume mounted at a mount point under a run directory.
fn scratch_volume(scratch: &Path) -> Option<PathBuf> {
    std::fs::read_dir(scratch).ok()?.flatten().find_map(|run| {
        std::fs::read_dir(run.path().join("mnt"))
            .ok()?
            .flatten()
            .map(|mp| mp.path())
            .find(|mp| is_mount_point(mp))
    })
}

/// Whether process `pid` has a child (navctl's `hdiutil`).
fn has_child(pid: i32) -> bool {
    tool("/usr/bin/pgrep", &[os("-P"), os(&pid.to_string())])
        .status
        .success()
}

fn is_mount_point(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: a zeroed statfs is a valid out-buffer and `c` is NUL-terminated.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut fs) } != 0 {
        return false;
    }
    let name = fs.f_mntonname.map(|c| c as u8);
    std::ffi::CStr::from_bytes_until_nul(&name)
        .is_ok_and(|on| on.to_bytes() == path.as_os_str().as_bytes())
}

/// An image of 5,000 small files, so its walk outlasts stopping navctl.
fn big_image(sb: &Sandbox) -> PathBuf {
    for d in 0..50 {
        let dir = sb.src().join(format!("d{d:02}"));
        std::fs::create_dir(&dir).unwrap();
        for f in 0..100 {
            std::fs::write(dir.join(format!("f{f:03}.txt")), "plain text\n").unwrap();
        }
    }
    sb.image("big.dmg", "UDZO")
}

/// Whether `pid` has a file open under `volume`, so its walk has begun
/// (after the mount checks, which only `statfs`).
fn reading_volume(pid: i32, volume: &Path) -> bool {
    let Ok(volume) = volume.canonicalize() else {
        return false;
    };
    let pid = pid.to_string();
    let out = tool("/usr/sbin/lsof", &[os("-a"), os("-p"), os(&pid), os("-Fn")]);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.strip_prefix('n'))
        .any(|name| Path::new(name).starts_with(&volume))
}

/// The process group of `pid`, or -1 if there is no such process.
fn process_group(pid: i32) -> i32 {
    // SAFETY: getpgid only reads.
    unsafe { libc::getpgid(pid) }
}

/// Whether our child `pid` is stopped within `bound`; false at once if it
/// has exited. Leaves its state for the next wait.
fn confirm_stopped(pid: i32, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    let flags = libc::WSTOPPED | libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
    loop {
        // SAFETY: a zeroed siginfo_t is a valid out-buffer.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid(2) on our own child with a valid out-pointer.
        let rc = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) };
        if rc == 0 && info.si_pid == pid {
            return info.si_code == libc::CLD_STOPPED;
        }
        if rc != 0 || Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Only a process that has really stopped counts as stopped.
#[test]
fn stop_confirmed() {
    let mut child = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let pid = child.id() as i32;
    let running = confirm_stopped(pid, Duration::from_millis(50));
    signal(pid, libc::SIGSTOP);
    let stopped = confirm_stopped(pid, REAP_BOUND);
    let again = confirm_stopped(pid, REAP_BOUND);
    signal(pid, libc::SIGCONT);
    let resumed = confirm_stopped(pid, Duration::from_millis(50));
    signal(pid, libc::SIGKILL);
    let exited = confirm_stopped(pid, REAP_BOUND);
    assert!(wait_child(&mut child, TOOL_BOUND).is_some());
    assert!(!running && stopped && again && !resumed && !exited);
}

/// Once navctl has exited nothing pins a child's pid, so even a process in
/// its group isn't signalled.
#[test]
fn orphan_not_signalled() {
    use std::os::unix::process::CommandExt;
    let sb = sandbox!("orphan");
    let image = small_image(&sb);
    let mut run = Spawned::start(&sb, &["scan"], &image);
    let mut orphan = Command::new("/bin/sleep")
        .arg("300")
        .process_group(run.pid())
        .spawn()
        .unwrap();
    let pid = orphan.id() as i32;
    let grouped = process_group(pid) == run.pid();
    let exited = wait_child(&mut run.child, RUN_BOUND).is_some();
    let sent = run.pause(pid) || run.resume(pid);
    let stopped = confirm_stopped(pid, Duration::from_millis(100));
    orphan.kill().unwrap();
    assert!(wait_child(&mut orphan, TOOL_BOUND).is_some());
    assert!(grouped && exited, "grouped {grouped}, exited {exited}");
    assert!(!sent && !stopped);
    sb.assert_clean();
}

/// A child paused before navctl died can't be resumed, but Drop still kills it.
#[test]
fn paused_orphan_killed() {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    let sb = sandbox!("paused-orphan");
    let image = small_image(&sb);
    let mut run = Spawned::start(&sb, &["scan"], &image);
    let mut orphan = Command::new("/bin/sleep")
        .arg("300")
        .process_group(run.pid())
        .spawn()
        .unwrap();
    let pid = orphan.id() as i32;
    let paused = run.pause(pid);
    run.signal(libc::SIGKILL);
    let exited = wait_child(&mut run.child, RUN_BOUND).is_some();
    let resumed = run.resume(pid);
    drop(run);
    let status = wait_child(&mut orphan, Duration::from_secs(10));
    assert!(paused && exited && !resumed);
    assert_eq!(status.and_then(|s| s.signal()), Some(libc::SIGKILL));
}

/// `waitpid` on our child `pid` without blocking: whether `flags` reports a
/// state change.
fn state_changed(pid: i32, flags: i32) -> bool {
    let mut status = 0;
    // SAFETY: plain waitpid(2) on our own child with a valid out-pointer.
    unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG | flags) != 0 }
}

/// A process outside navctl's group, as a reused pid would be, is neither
/// stopped nor continued.
#[test]
fn stranger_not_signalled() {
    let sb = sandbox!("stranger");
    let image = small_image(&sb);
    let mut run = Spawned::start(&sb, &["scan"], &image);
    let mut stranger = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let pid = stranger.id() as i32;
    let paused = run.pause(pid);
    std::thread::sleep(Duration::from_millis(100));
    let stopped = state_changed(pid, libc::WUNTRACED);
    signal(pid, libc::SIGSTOP);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !stopped && !state_changed(pid, libc::WUNTRACED) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let resumed = run.resume(pid);
    std::thread::sleep(Duration::from_millis(100));
    let continued = state_changed(pid, libc::WCONTINUED);
    let alive = !run.exited();
    stranger.kill().unwrap();
    assert!(wait_child(&mut stranger, TOOL_BOUND).is_some());
    assert!(alive, "navctl exited before the check");
    assert!(!paused && !stopped, "the stranger was stopped");
    assert!(!resumed && !continued, "the stranger was continued");
    run.finish(RUN_BOUND);
    sb.assert_clean();
}

/// Longest a normal navctl run may take before the test gives up on it.
const RUN_BOUND: Duration = Duration::from_secs(120);

/// `kill(2)` on a process this test started or stopped.
fn signal(pid: i32, sig: i32) -> bool {
    // SAFETY: plain kill(2); callers pass only pids the test owns.
    unsafe { libc::kill(pid, sig) == 0 }
}

/// A navctl the test started, in its own process group, with output in
/// files. Drop kills it and every child the test stopped, so no path leaves
/// a stopped process behind.
struct Spawned {
    child: Child,
    stopped: Vec<i32>,
    out: PathBuf,
    err: PathBuf,
}

impl Spawned {
    fn start(sb: &Sandbox, args: &[&str], image: &Path) -> Self {
        use std::os::unix::process::CommandExt;
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let (out, err) = (
            sb.root.join(format!("run{n}.out")),
            sb.root.join(format!("run{n}.err")),
        );
        let child = Command::new(env!("CARGO_BIN_EXE_navctl"))
            .args(args)
            .arg(image)
            .env("TMPDIR", sb.root.join("tmp"))
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out).unwrap())
            .stderr(std::fs::File::create(&err).unwrap())
            .process_group(0)
            .spawn()
            .expect("navctl spawns");
        Spawned {
            child,
            stopped: Vec::new(),
            out,
            err,
        }
    }

    fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    fn exited(&mut self) -> bool {
        self.child.try_wait().unwrap().is_some()
    }

    /// Signals navctl itself; false once it has exited.
    fn signal(&mut self, sig: i32) -> bool {
        !self.exited() && signal(self.pid(), sig)
    }

    /// Signals navctl's process group, as Ctrl-C does; false once navctl
    /// has exited.
    fn signal_group(&mut self, sig: i32) -> bool {
        !self.exited() && signal(-self.pid(), sig)
    }

    /// Pid of navctl's `hdiutil <verb>` child, once it exists; `None` if
    /// navctl exits first. Panics after `bound`.
    fn find_child(&mut self, verb: &str, bound: Duration) -> Option<i32> {
        let deadline = Instant::now() + bound;
        while !self.exited() {
            let (parent, name) = (self.pid().to_string(), format!("hdiutil {verb}"));
            let found = tool(
                "/usr/bin/pgrep",
                &[os("-P"), os(&parent), os("-f"), os(&name)],
            );
            let pid = String::from_utf8_lossy(&found.stdout)
                .lines()
                .find_map(|l| l.trim().parse::<i32>().ok());
            if pid.is_some() {
                return pid;
            }
            assert!(Instant::now() < deadline, "no hdiutil {verb} child");
            std::thread::sleep(Duration::from_millis(2));
        }
        None
    }

    /// Signals `pid` only if it is in navctl's process group, with navctl
    /// confirmed stopped so it can't reap the child and free its pid. Sends
    /// nothing and returns false if navctl has exited or doesn't stop.
    fn signal_child(&mut self, pid: i32, sig: i32) -> bool {
        if !self.signal(libc::SIGSTOP) {
            return false;
        }
        let sent = confirm_stopped(self.pid(), REAP_BOUND)
            && process_group(pid) == self.pid()
            && signal(pid, sig);
        self.signal(libc::SIGCONT);
        sent
    }

    /// SIGSTOPs one of navctl's children; false if it was already gone.
    fn pause(&mut self, pid: i32) -> bool {
        let stopped = self.signal_child(pid, libc::SIGSTOP);
        if stopped {
            self.stopped.push(pid);
        }
        stopped
    }

    /// SIGCONTs a paused child; if that fails, returns false and leaves it to
    /// Drop.
    fn resume(&mut self, pid: i32) -> bool {
        let resumed = self.signal_child(pid, libc::SIGCONT);
        if resumed {
            self.stopped.retain(|p| *p != pid);
        }
        resumed
    }

    /// Waits up to `bound` for navctl to exit, then returns its output. On
    /// expiry the test fails and Drop kills what is left.
    fn finish(mut self, bound: Duration) -> Output {
        let deadline = Instant::now() + bound;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "navctl still running after {bound:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        Output {
            status,
            stdout: std::fs::read(&self.out).unwrap(),
            stderr: std::fs::read(&self.err).unwrap(),
        }
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        let group = self.pid();
        // The group id can't be reused while navctl is unreaped or a stopped
        // child is still in the group.
        let live = matches!(self.child.try_wait(), Ok(None));
        if live || self.stopped.iter().any(|pid| process_group(*pid) == group) {
            signal(-group, libc::SIGKILL);
        }
        wait_child(&mut self.child, REAP_BOUND);
    }
}

/// Starts navctl `args image` and SIGSTOPs it once it is walking a volume
/// mounted under the scratch root. Also returns the mount point if the
/// volume was still mounted once navctl stopped. The guard exists before
/// the polling loop, so a panic there kills navctl.
fn stop_when_mounted(sb: &Sandbox, args: &[&str], image: &Path) -> (Spawned, Option<PathBuf>) {
    let mut run = Spawned::start(sb, args, image);
    let deadline = Instant::now() + Duration::from_secs(60);
    // The volume appears before `hdiutil attach` exits, and navctl checks its
    // mount flags before walking it: stopping earlier fails that check.
    let pid = run.pid();
    let walking = || {
        scratch_volume(&sb.scratch()).is_some_and(|v| !has_child(pid) && reading_volume(pid, &v))
    };
    while !walking() {
        assert!(
            Instant::now() < deadline,
            "navctl never walked a mounted volume (mounted: {:?})",
            scratch_volume(&sb.scratch())
        );
        if run.exited() {
            return (run, None);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    run.signal(libc::SIGSTOP);
    let mounted = scratch_volume(&sb.scratch());
    (run, mounted)
}

/// SIGINT while a volume is mounted under the scratch root: navctl
/// detaches it, removes the run directory, says so and exits 130 (#173).
#[test]
fn a_signal_after_the_mount_detaches_and_exits_130() {
    let sb = sandbox!("sigint-mounted");
    let image = big_image(&sb);
    for attempt in 1..=3 {
        let (mut run, mounted) = stop_when_mounted(&sb, &["scan"], &image);
        // The SIGINT is delivered on SIGCONT.
        run.signal(libc::SIGINT);
        run.signal(libc::SIGCONT);
        let out = run.finish(RUN_BOUND);
        if mounted.is_none() || out.status.code() == Some(0) {
            // The walk finished first; nothing was interrupted.
            sb.assert_clean();
            assert!(attempt < 3, "never interrupted during the walk");
            continue;
        }
        assert_eq!(out.status.code(), Some(130), "{}", stderr(&out));
        assert!(
            stderr(&out).contains("scan interrupted; scratch mounts detached"),
            "{}",
            stderr(&out)
        );
        sb.assert_clean();
        return;
    }
}

/// A volume detached by someone else while navctl walks it is a mount gap,
/// so `coverage_complete` is false (#177).
#[test]
fn a_volume_unmounted_during_the_scan_is_a_gap() {
    let sb = sandbox!("vanished");
    let image = big_image(&sb);
    for attempt in 1..=3 {
        let (mut run, mounted) = stop_when_mounted(&sb, &["rules", "test", "--json"], &image);
        if let Some(mp) = &mounted {
            assert!(hdiutil(&[os("detach"), os(mp), os("-force")]));
        }
        run.signal(libc::SIGCONT);
        let out = run.finish(RUN_BOUND);
        sb.assert_clean();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let gaps = v["mount_gaps"].to_string();
        if mounted.is_none() || !gaps.contains("unmounted during the scan") {
            // The walk had finished when navctl stopped.
            assert!(attempt < 3, "never detached during the walk: {gaps}");
            continue;
        }
        assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
        assert_eq!(v["coverage_complete"], false);
        assert_eq!(gaps, r#"["volume 1 was unmounted during the scan"]"#);
        return;
    }
}

/// navctl's `hdiutil attach` timeout (60 s) and the 5 s it waits for a cut
/// attach to land, plus margin.
const HANG_BOUND: Duration = Duration::from_secs(100);

/// Whether a run directory is left under the scratch root.
fn run_dir_kept(sb: &Sandbox) -> bool {
    std::fs::read_dir(sb.scratch()).is_ok_and(|mut d| d.next().is_some())
}

/// A hung `hdiutil attach` ends the scan `Partial` at the 60 s timeout. Per
/// §6.2 an attach cut short that never lands keeps its run directory with a
/// warning; one that lands is detached. The next scan's sweep clears either.
#[test]
fn hung_attach_times_out() {
    let sb = sandbox!("hang-attach");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let image = sb.image("hang.dmg", "UDZO");
    let mut run = Spawned::start(&sb, &["scan"], &image);
    let attach = run
        .find_child("attach", Duration::from_secs(30))
        .expect("navctl exited before attaching");
    assert!(run.pause(attach), "the attach child was already gone");
    let start = Instant::now();
    let out = run.finish(HANG_BOUND);
    assert!(
        start.elapsed() >= Duration::from_secs(55),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("mount did not finish within 60 s"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("not inspected"), "{}", stdout(&out));
    assert_eq!(sb.mounts(), Vec::new(), "something is attached");
    let retained = run_dir_kept(&sb);
    if retained {
        assert!(
            stderr(&out).contains("attach was cut short"),
            "{}",
            stderr(&out)
        );
    }
    nav_core::safe_eprintln!("hung attach: run directory retained: {retained}");

    // The sweep of an ordinary scan clears what the cut attach left.
    let next = Spawned::start(&sb, &["scan"], &image).finish(RUN_BOUND);
    assert_eq!(next.status.code(), Some(0), "{}", stderr(&next));
    sb.assert_clean();
}

/// An image attached with `-nomount` while navctl's own attach is held up
/// stays attached once navctl finishes; navctl scans its clone (#175).
#[test]
fn foreign_attach_survives() {
    let sb = sandbox!("race-nomount");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let image = sb.image("race.dmg", "UDZO");
    let mut run = Spawned::start(&sb, &["scan"], &image);
    let attach = run
        .find_child("attach", Duration::from_secs(30))
        .expect("navctl exited before attaching");
    assert!(run.pause(attach), "the attach child was already gone");
    assert!(hdiutil(&[
        os("attach"),
        os("-nomount"),
        os("-readonly"),
        os(&image)
    ]));
    // navctl's paused attach may already have a device for its clone.
    let held = mounts_under(&image);
    assert_eq!(held.len(), 1, "{:?}", sb.mounts());
    assert_eq!(held[0].1, "", "mounted despite -nomount");
    assert!(run.resume(attach), "the attach child was gone");
    let out = run.finish(RUN_BOUND);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).ends_with("(disk image, 1 file)\n"),
        "{}",
        stdout(&out)
    );
    assert_eq!(sb.mounts(), held);
    assert_eq!(mounts_under(&sb.scratch()), Vec::new());
    sb.detach_all();
    sb.assert_clean();
}

/// A second scan of the same image runs to completion while the first sits
/// stopped on its mounted volume, and neither disturbs the other.
#[test]
fn two_scans_overlap() {
    let sb = sandbox!("concurrent");
    let image = big_image(&sb);
    for attempt in 1..=3 {
        let (mut first, mounted) = stop_when_mounted(&sb, &["scan"], &image);
        let Some(mount) = mounted else {
            // The first scan finished before it could be stopped.
            first.finish(RUN_BOUND);
            sb.assert_clean();
            assert!(attempt < 3, "never stopped during the walk");
            continue;
        };
        let held = sb.mounts();
        assert_eq!(held.len(), 1, "{held:?}");
        let second = Spawned::start(&sb, &["scan"], &image).finish(RUN_BOUND);
        assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
        assert!(
            stdout(&second).ends_with("(disk image, 5000 files)\n"),
            "{}",
            stdout(&second)
        );
        // The stopped scan still holds its mount, so the runs overlapped.
        assert_eq!(sb.mounts(), held);
        assert!(is_mount_point(&mount), "{}", mount.display());

        first.signal(libc::SIGCONT);
        let out = first.finish(RUN_BOUND);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(
            stdout(&out).ends_with("(disk image, 5000 files)\n"),
            "{}",
            stdout(&out)
        );
        sb.assert_clean();
        return;
    }
}

/// `navctl args image` run to completion within [`RUN_BOUND`].
fn bounded(sb: &Sandbox, args: &[&str], image: &Path) -> Output {
    Spawned::start(sb, args, image).finish(RUN_BOUND)
}

/// Replaces `target` with `with` (a rename, as `mv -f`) while navctl's
/// `hdiutil imageinfo` child is stopped, then resumes it. `None` if the
/// window was missed; the run's output is dropped then.
fn swap_during_info(sb: &Sandbox, target: &Path, with: &Path) -> Option<Output> {
    let mut run = Spawned::start(sb, &["scan", "--json"], target);
    let paused = run
        .find_child("imageinfo", Duration::from_secs(30))
        .filter(|pid| run.pause(*pid));
    let Some(info) = paused else {
        run.finish(RUN_BOUND);
        return None;
    };
    std::fs::rename(with, target).unwrap();
    assert!(run.resume(info), "the imageinfo child was gone");
    Some(run.finish(RUN_BOUND))
}

/// An image replaced after navctl cloned it, while its `imageinfo` runs, is
/// not the one scanned: the clone is (§6.2). A plain and an encrypted
/// replacement both leave the original's member in the report.
#[test]
fn replaced_image_not_scanned() {
    let sb = sandbox!("replace");
    std::fs::write(sb.src().join("a-only.txt"), "original\n").unwrap();
    let original = sb.image("original.dmg", "UDZO");
    std::fs::remove_file(sb.src().join("a-only.txt")).unwrap();
    std::fs::copy(DROPPER_SH, sb.src().join("swapped-in.sh")).unwrap();
    let plain = sb.image("plain.dmg", "UDZO");
    let encrypted = encrypted_image(&sb, "enc.dmg");

    let target = sb.root.join("target.dmg");
    for replacement in [&plain, &encrypted] {
        let next = sb.root.join("next.dmg");
        let start = Instant::now();
        let mut swapped = None;
        for _ in 0..3 {
            std::fs::copy(&original, &target).unwrap();
            std::fs::copy(replacement, &next).unwrap();
            swapped = swap_during_info(&sb, &target, &next);
            if swapped.is_some() {
                break;
            }
        }
        let out = swapped.expect("never replaced the image during imageinfo");
        let (now, wanted) = (std::fs::metadata(&target), std::fs::metadata(replacement));
        assert_eq!(now.unwrap().len(), wanted.unwrap().len(), "not replaced");
        assert!(
            start.elapsed() < Duration::from_secs(40),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let text = stdout(&out);
        assert!(text.contains("target.dmg!a-only.txt"), "{text}");
        assert!(!text.contains("swapped-in"), "{text}");
        assert!(!text.contains("not inspected"), "{text}");
        sb.assert_clean();
    }
}

/// An image with one file, for the scratch-tampering tests.
fn small_image(sb: &Sandbox) -> PathBuf {
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    sb.image("small.dmg", "UDZO")
}

/// A scratch root other users can read is refused, not repaired: the scan
/// is `Partial`, no run directory is made and the mode is left as found.
#[test]
fn open_scratch_refused() {
    let sb = sandbox!("scratch-open");
    let image = small_image(&sb);
    std::fs::create_dir(sb.scratch()).unwrap();
    std::fs::set_permissions(sb.scratch(), PermissionsExt::from_mode(0o755)).unwrap();
    let out = bounded(&sb, &["scan"], &image);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("scratch directory unusable"),
        "{}",
        stdout(&out)
    );
    let mode = std::fs::metadata(sb.scratch())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755);
    assert_eq!(std::fs::read_dir(sb.scratch()).unwrap().count(), 0);
    sb.assert_clean();
}

/// A scratch root that is a symlink is refused, and nothing is written
/// through it.
#[test]
fn symlinked_scratch_refused() {
    let sb = sandbox!("scratch-link");
    let image = small_image(&sb);
    let elsewhere = sb.root.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, PermissionsExt::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, sb.scratch()).unwrap();
    let out = bounded(&sb, &["scan"], &image);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("scratch directory unusable"),
        "{}",
        stdout(&out)
    );
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    assert!(std::fs::symlink_metadata(sb.scratch())
        .unwrap()
        .file_type()
        .is_symlink());
    sb.assert_clean();
}

/// Planted run directories of a dead pid are swept without following
/// symlinks: a symlinked one is left alone, symlinks inside a real one are
/// unlinked, one with a non-empty subdirectory is kept with a warning, and
/// the targets stay.
#[test]
fn planted_run_dirs() {
    let sb = sandbox!("scratch-planted");
    let image = small_image(&sb);
    std::fs::create_dir(sb.scratch()).unwrap();
    std::fs::set_permissions(sb.scratch(), PermissionsExt::from_mode(0o700)).unwrap();
    let dead = dead_pid();
    let (empty, full) = (sb.root.join("victim-empty"), sb.root.join("victim-full"));
    std::fs::create_dir(&empty).unwrap();
    std::fs::create_dir(&full).unwrap();
    std::fs::write(full.join("file"), "precious\n").unwrap();
    let run = |tag: &str| sb.scratch().join(format!("{dead}-{tag}"));
    let (files, link, links, mounts) = (run("aaaa"), run("bbbb"), run("cccc"), run("dddd"));
    std::fs::create_dir_all(files.join("keep")).unwrap();
    std::fs::write(files.join("keep/file"), "precious\n").unwrap();
    std::os::unix::fs::symlink(&empty, &link).unwrap();
    std::fs::create_dir(&links).unwrap();
    std::os::unix::fs::symlink(&empty, links.join("link-empty")).unwrap();
    std::os::unix::fs::symlink(&full, links.join("link-full")).unwrap();
    std::fs::create_dir_all(mounts.join("mnt/mp")).unwrap();

    let out = bounded(&sb, &["scan"], &image);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("keeping stale scratch directory"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        std::fs::read_to_string(files.join("keep/file")).unwrap(),
        "precious\n"
    );
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!(!links.exists() && !mounts.exists());
    assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
    assert_eq!(
        std::fs::read_to_string(full.join("file")).unwrap(),
        "precious\n"
    );
    assert_eq!(mounts_under(&sb.root), Vec::new());
}

/// Ctrl-C pressed repeatedly while a volume is mounted reaches navctl and its
/// `hdiutil` children as SIGINT to the process group: navctl exits 130 and
/// nothing stays attached once a follow-up scan has swept. Retries until two
/// were sent with the volume still mounted.
#[test]
fn repeated_sigint_exits_130() {
    let sb = sandbox!("sigint-group");
    let image = big_image(&sb);
    for _ in 0..5 {
        let mut run = Spawned::start(&sb, &["scan"], &image);
        let deadline = Instant::now() + Duration::from_secs(60);
        while scratch_volume(&sb.scratch()).is_none() && !run.exited() {
            assert!(Instant::now() < deadline, "no volume was mounted");
            std::thread::sleep(Duration::from_millis(2));
        }
        let mut while_mounted = 0;
        for _ in 0..200 {
            let mounted = scratch_volume(&sb.scratch()).is_some();
            if !run.signal_group(libc::SIGINT) {
                break;
            }
            while_mounted += u32::from(mounted);
            std::thread::sleep(Duration::from_millis(10));
        }
        let out = run.finish(RUN_BOUND);
        if out.status.code() != Some(0) {
            assert_eq!(out.status.code(), Some(130), "{}", stderr(&out));
            assert!(stderr(&out).contains("interrupted"), "{}", stderr(&out));
        }
        if !sb.mounts().is_empty() || run_dir_kept(&sb) {
            let next = bounded(&sb, &["scan"], &image);
            assert_eq!(next.status.code(), Some(0), "{}", stderr(&next));
        }
        sb.assert_clean();
        nav_core::safe_eprintln!("SIGINTs sent while mounted: {while_mounted}");
        if out.status.code() == Some(130) && while_mounted >= 2 {
            return;
        }
    }
    panic!("never interrupted twice while mounted");
}

/// An image another process has mounted stays mounted, and is scanned
/// through navctl's own clone.
#[test]
fn mounted_image_stays() {
    let sb = sandbox!("premounted");
    let image = small_image(&sb);
    let vol = sb.root.join("vol");
    std::fs::create_dir(&vol).unwrap();
    assert!(hdiutil(&[
        os("attach"),
        os("-readonly"),
        os("-nobrowse"),
        os("-mountpoint"),
        os(&vol),
        os(&image),
    ]));
    let held = sb.mounts();
    assert_eq!(held.len(), 1, "{held:?}");

    let out = bounded(&sb, &["scan"], &image);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).ends_with("(disk image, 1 file)\n"),
        "{}",
        stdout(&out)
    );
    assert_eq!(sb.mounts(), held);
    assert!(is_mount_point(&vol));
    sb.detach_all();
    sb.assert_clean();
}

/// Runs `/usr/sbin/diskutil args` and returns its stdout.
fn diskutil(args: &[&std::ffi::OsStr]) -> String {
    let out = tool("/usr/sbin/diskutil", args);
    assert!(out.status.success(), "diskutil {args:?}: {}", stderr(&out));
    stdout(&out)
}

/// `diskutil unmount dir`, retried while a scanner holds the volume (#243).
fn unmount(dir: &Path) {
    for attempt in 1..=10 {
        let out = tool("/usr/sbin/diskutil", &[os("unmount"), os(dir)]);
        if out.status.success() {
            return;
        }
        nav_core::safe_eprintln!(
            "diskutil unmount attempt {attempt}: {}",
            stderr(&out).trim()
        );
        std::thread::sleep(Duration::from_millis(200 * attempt));
    }
    panic!("{} stayed mounted", dir.display());
}

/// A sparse APFS image of two volumes: `install.sh` (the dropper) on the
/// first, `notes.txt` on the second. Both are mounted only at points under
/// the sandbox while the files are written, and detached before returning.
fn two_volume_image(sb: &Sandbox) -> PathBuf {
    let base = sb.root.join("two");
    assert!(hdiutil(&[
        os("create"),
        os("-size"),
        os("1g"),
        os("-fs"),
        os("APFS"),
        os("-volname"),
        os("NavOne"),
        os("-type"),
        os("SPARSE"),
        os(&base),
    ]));
    let image = sb.root.join("two.sparseimage");
    sb.wait_released();
    let (one, two) = (sb.root.join("v1"), sb.root.join("v2"));
    std::fs::create_dir(&one).unwrap();
    std::fs::create_dir(&two).unwrap();
    assert!(hdiutil(&[
        os("attach"),
        os("-nobrowse"),
        os("-mountpoint"),
        os(&one),
        os(&image),
    ]));
    let info = diskutil(&[os("info"), os("-plist"), os(&one)]);
    let info = nav_core::formats::plist::parse(info.as_bytes()).expect("diskutil info plist");
    let container = info
        .get("ParentWholeDisk")
        .and_then(PlistValue::as_str)
        .expect("APFS container of the first volume")
        .to_owned();
    // `-nomount`, then an explicit mount point: `addVolume` would mount
    // under /Volumes, and a mount point there needs root.
    let added = diskutil(&[
        os("apfs"),
        os("addVolume"),
        os(&container),
        os("APFS"),
        os("NavTwo"),
        os("-nomount"),
    ]);
    let second = added
        .lines()
        .find_map(|l| l.strip_prefix("Disk from APFS operation: "))
        .expect("the new volume's device")
        .trim()
        .to_owned();
    diskutil(&[os("mount"), os("-mountPoint"), os(&two), os(&second)]);
    assert_eq!(sb.mounts().len(), 1, "{:?}", sb.mounts());
    std::fs::copy(DROPPER_SH, one.join("install.sh")).unwrap();
    std::fs::write(two.join("notes.txt"), "plain\n").unwrap();
    unmount(&two);
    assert!(hdiutil(&[os("detach"), os(&one)]));
    sb.wait_released();
    image
}

/// An image of two volumes is scanned end to end: each member is labelled
/// with its own volume's number, the dropper on the first is found, and
/// both volumes are detached afterwards.
#[test]
fn both_volumes_scanned() {
    let sb = sandbox!("two-volumes");
    let image = two_volume_image(&sb);
    let name = image.file_name().unwrap().to_string_lossy().into_owned();

    let out = bounded(&sb, &["scan", "--json"], &image);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let objects: Vec<serde_json::Value> = stdout(&out)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let (summary, members) = objects.split_last().unwrap();
    assert_eq!(summary["kind"], "disk-image");
    assert_eq!(summary["volumes"], 2, "{summary}");
    assert_eq!(summary["files"], members.len(), "{summary}");
    assert_eq!(summary["coverage_complete"], true, "{summary}");
    let member = |suffix: String| {
        members
            .iter()
            .find(|m| m["path"].as_str().is_some_and(|p| p.ends_with(&suffix)))
            .unwrap_or_else(|| panic!("no member {suffix}: {members:?}"))
    };
    let dropper = member(format!("{name}!1/install.sh"));
    assert_ne!(dropper["recommendation"], "no-action", "{dropper}");
    let notes = member(format!("{name}!2/notes.txt"));
    assert_eq!(notes["recommendation"], "no-action", "{notes}");
    sb.assert_clean();
}

/// The summary line of `scan --json`.
fn json_summary(o: &Output) -> serde_json::Value {
    let text = stdout(o);
    let last = text.lines().last().expect("a summary line");
    serde_json::from_str(last).unwrap()
}

/// A folder walk mounts the image it finds and scans its members in place
/// of the image; an image inside that volume is not mounted (#347).
#[test]
fn walk_mounts_images() {
    let sb = sandbox!("walk");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let inner = sb.image("inner.dmg", "UDZO");
    std::fs::rename(&inner, sb.src().join("inner.dmg")).unwrap();
    std::fs::copy(DROPPER_SH, sb.src().join("install.sh")).unwrap();
    let dir = sb.root.join("walk");
    std::fs::create_dir(&dir).unwrap();
    sb.image("walk/outer.dmg", "UDZO");
    std::fs::write(dir.join("notes.txt"), "plain\n").unwrap();

    let out = sb.navctl(&["scan"], &dir);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("outer.dmg!install.sh"), "{text}");
    assert!(text.contains("outer.dmg!inner.dmg"), "{text}");
    assert!(
        text.contains("1 disk image mounted and scanned: outer.dmg"),
        "{text}"
    );
    assert!(
        !text.contains("navctl scan "),
        "nested image offered: {text}"
    );
    assert_no_scratch_path(&out);

    let json = sb.navctl(&["scan", "--json"], &dir);
    let summary = json_summary(&json);
    let outer = dir.join("outer.dmg");
    assert_eq!(summary["images_mounted"][0], outer.to_str().unwrap());
    assert_eq!(summary["images_not_mounted"], serde_json::json!([]));
    assert_eq!(summary["files"], 4, "{summary}");
    // The nested image is a Partial member, not a target-level gap.
    assert_eq!(summary["coverage_complete"], true, "{summary}");
    sb.assert_clean();
}

/// `--no-mount` keeps a walk's images unread, as before #347.
#[test]
fn walk_no_mount() {
    let sb = sandbox!("walk-no-mount");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let dir = sb.root.join("walk");
    std::fs::create_dir(&dir).unwrap();
    sb.image("walk/a.dmg", "UDZO");
    let out = sb.navctl(&["scan", "--no-mount"], &dir);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(stdout(&out).contains("not inspected"), "{}", stdout(&out));
    assert!(!stdout(&out).contains("a.dmg!"), "{}", stdout(&out));
    assert!(!sb.scratch().exists(), "--no-mount must not create scratch");
}

/// `--max-images` caps the images one walk mounts; the rest stay `Partial`
/// and are listed at the end.
#[test]
fn walk_image_cap() {
    let sb = sandbox!("walk-cap");
    std::fs::write(sb.src().join("readme.txt"), "hello\n").unwrap();
    let dir = sb.root.join("walk");
    std::fs::create_dir(&dir).unwrap();
    sb.image("walk/a.dmg", "UDZO");
    sb.image("walk/b.dmg", "UDZO");

    let out = sb.navctl(&["scan", "--max-images", "1"], &dir);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(
            "disk image not mounted: limit of 1 disk image per scan reached (--max-images)"
        ),
        "{text}"
    );
    assert!(
        text.contains("1 disk image mounted and scanned: a.dmg"),
        "{text}"
    );
    // The per-file block already names b.dmg; the footer doesn't repeat it (#436).
    assert!(!text.contains("1 disk image not mounted,"), "{text}");

    let json = sb.navctl(&["scan", "--json", "--max-images", "1"], &dir);
    let summary = json_summary(&json);
    let a = dir.join("a.dmg");
    assert_eq!(summary["images_mounted"], serde_json::json!([a]));
    assert_eq!(summary["files"], 2, "{summary}");
    assert_eq!(summary["coverage_complete"], false, "{summary}");

    let json = sb.navctl(&["scan", "--json", "--max-images", "0"], &dir);
    let summary = json_summary(&json);
    assert_eq!(summary["images_mounted"], serde_json::json!([]));
    let left = summary["images_not_mounted"].as_array().unwrap();
    assert_eq!(left.len(), 2, "{summary}");
    sb.assert_clean();
}

const ROOT_RULE: &str = "disk-image-root-executable";

/// A system binary copied to `dest`, Apple signature intact.
fn copy_signed(dest: &Path) {
    std::fs::copy("/usr/bin/true", dest).unwrap();
}

/// A system binary copied to `dest` and re-signed ad-hoc by hand.
fn copy_adhoc(dest: &Path) {
    std::fs::copy("/usr/bin/true", dest).unwrap();
    let mut perms = std::fs::metadata(dest).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(dest, perms).unwrap();
    let args = [os("--force"), os("--sign"), os("-"), os(dest)];
    let signed = tool("/usr/bin/codesign", &args);
    assert!(signed.status.success(), "{}", stderr(&signed));
}

/// Weight of the root rule's signal on the member of `image` whose path
/// ends with `member`, or `None` if that member has no such signal.
fn root_weight(sb: &Sandbox, image: &Path, member: &str) -> Option<i64> {
    let out = sb.navctl(&["scan", "--json"], image);
    let found = stdout(&out)
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|v| v["path"].as_str().is_some_and(|p| p.ends_with(member)))
        .find_map(|v| {
            v["signals"]
                .as_array()?
                .iter()
                .find(|s| s["id"] == ROOT_RULE)
                .map(|s| s["weight"].as_i64().unwrap())
        });
    sb.assert_clean();
    found
}

/// An ad-hoc signed Mach-O at the root scores 15 and reaches Notify.
#[test]
fn root_adhoc_binary() {
    let sb = sandbox!("root-adhoc");
    copy_adhoc(&sb.src().join("Installer"));
    let image = sb.image("adhoc.dmg", "UDZO");
    assert_eq!(root_weight(&sb, &image, "!Installer"), Some(15));
    let out = sb.navctl(&["scan"], &image);
    assert!(stdout(&out).contains("Installer"), "{}", stdout(&out));
    assert_ne!(out.status.code(), Some(0), "{}", stdout(&out));
    sb.assert_clean();
}

/// A root Mach-O with a real (Apple) signature scores the base 10.
#[test]
fn root_signed_binary() {
    let sb = sandbox!("root-signed");
    copy_signed(&sb.src().join("tool"));
    let image = sb.image("signed.dmg", "UDZO");
    assert_eq!(root_weight(&sb, &image, "!tool"), Some(10));
}

/// A binary inside an `.app` or `bin/`, and symlinks at the root, do not fire.
#[test]
fn root_app_and_subdir() {
    let sb = sandbox!("root-app");
    let macos = sb.src().join("Foo.app/Contents/MacOS");
    std::fs::create_dir_all(&macos).unwrap();
    copy_adhoc(&macos.join("Foo"));
    std::fs::create_dir(sb.src().join("bin")).unwrap();
    copy_adhoc(&sb.src().join("bin/tool"));
    std::os::unix::fs::symlink("/usr/bin/true", sb.src().join("link")).unwrap();
    std::os::unix::fs::symlink("/Applications", sb.src().join("Applications")).unwrap();
    let image = sb.image("app.dmg", "UDZO");
    assert_eq!(
        root_weight(&sb, &image, "!Foo.app/Contents/MacOS/Foo"),
        None
    );
    assert_eq!(root_weight(&sb, &image, "!bin/tool"), None);
    assert_eq!(root_weight(&sb, &image, "!link"), None);
}
