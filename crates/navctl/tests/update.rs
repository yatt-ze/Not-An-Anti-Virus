//! `navctl update` against a fake release on disk (`file://`), a throwaway
//! HOME and a shimmed `gh` (§8, §13, #250). No network. Needs the
//! debug-only `NAV_TEST_*` overrides.

#![cfg(all(unix, debug_assertions))]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
mod common;
use common::CommandOutputExt;

use sha2::{Digest, Sha256};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const NEW: &str = "9.9.9";
const ARM: &str = "aarch64-apple-darwin";
const SCRIPT: &str =
    "curl -fsSL https://raw.githubusercontent.com/yatt-ze/Not-An-Anti-Virus/main/install.sh | sh";
const FORCE_SCRIPT: &str = "curl -fsSL https://raw.githubusercontent.com/yatt-ze/Not-An-Anti-Virus/main/install.sh | NAV_FORCE=1 sh";
const REPORT: &str = "https://github.com/yatt-ze/Not-An-Anti-Virus/security/advisories/new";

/// One test's sandbox: `home` has a space on purpose, `bin` is `~/.local/bin`.
struct Fx {
    root: PathBuf,
    home: PathBuf,
    bin: PathBuf,
    rel: PathBuf,
    shims: PathBuf,
}

impl Drop for Fx {
    fn drop(&mut self) {
        fn open_up(p: &Path) {
            if let Ok(m) = fs::symlink_metadata(p) {
                if m.is_dir() {
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
                    if let Ok(rd) = fs::read_dir(p) {
                        for e in rd.flatten() {
                            open_up(&e.path());
                        }
                    }
                }
            }
        }
        open_up(&self.root);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn sha_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn script(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// True when permission tricks can't work (running as root).
fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments and never fails.
    unsafe { libc::geteuid() == 0 }
}

fn lock(p: &Path) {
    fs::set_permissions(p, fs::Permissions::from_mode(0o555)).unwrap();
}

/// What a managed install looked like before the run.
struct Snapshot {
    bin: Vec<u8>,
    receipt: Vec<u8>,
}

impl Fx {
    /// A managed install of this crate's real `navctl` in `~/.local/bin`,
    /// with a receipt whose `path_edit` names `~/.zshrc`.
    fn new(name: &str) -> Fx {
        let root = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("nav-update-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("h ome");
        let fx = Fx {
            bin: home.join(".local/bin"),
            rel: root.join("rel"),
            shims: root.join("shims"),
            home,
            root,
        };
        for d in [&fx.bin, &fx.rel, &fx.shims] {
            fs::create_dir_all(d).unwrap();
        }
        fs::copy(env!("CARGO_BIN_EXE_navctl"), fx.navctl()).unwrap();
        fx.write_receipt(&fx.navctl(), ARM, Some(&fx.home.join(".zshrc")));
        fx.gh("2.50.0", 0, 0);
        fx
    }

    fn navctl(&self) -> PathBuf {
        self.bin.join("navctl")
    }

    fn receipt(&self) -> PathBuf {
        self.home.join(".local/share/nav/install-receipt.json")
    }

    /// Writes the receipt in install.sh's exact layout for `bin`.
    fn write_receipt(&self, bin: &Path, target: &str, edit: Option<&Path>) {
        let edit = edit.map_or("null".to_string(), |p| format!("\"{}\"", p.display()));
        fs::create_dir_all(self.receipt().parent().unwrap()).unwrap();
        fs::write(
            self.receipt(),
            format!(
                "{{\n  \"schema\": 1,\n  \"version\": \"{VERSION}\",\n  \"target\": \"{target}\",\n  \"binary_path\": \"{}\",\n  \"binary_sha256\": \"{}\",\n  \"path_edit\": {edit}\n}}\n",
                bin.display(),
                sha_hex(&fs::read(bin).unwrap()),
            ),
        )
        .unwrap();
    }

    /// A fake `gh` at `version`; `auth` and `verify` are its exit codes.
    /// Its `attestation` calls are logged to `gh.log`.
    fn gh(&self, version: &str, auth: i32, verify: i32) {
        script(
            &self.shims.join("gh"),
            &format!(
                r#"case "$1" in
--version) echo "gh version {version} (2026-01-01)";;
auth) exit {auth};;
attestation) echo "$@" >> "{}"; exit {verify};;
esac"#,
                self.root.join("gh.log").display()
            ),
        );
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            bin: fs::read(self.navctl()).unwrap(),
            receipt: fs::read(self.receipt()).unwrap(),
        }
    }

    /// Builds the release for `version`: a `navctl` script printing
    /// `report`, packed with `members` extra files.
    fn release_with(&self, version: &str, report: &str, body: Option<&str>, extra: &[&str]) {
        let stage = self.root.join("stage");
        let _ = fs::remove_dir_all(&stage);
        fs::create_dir_all(&stage).unwrap();
        script(
            &stage.join("navctl"),
            body.unwrap_or(&format!("echo 'navctl {report}'")),
        );
        let mut members = vec!["navctl"];
        for e in extra {
            fs::write(stage.join(e), "x").unwrap();
            members.push(e);
        }
        let asset = format!("navctl-{version}-{ARM}.tar.gz");
        let st = Command::new("/usr/bin/tar")
            .arg("-czf")
            .arg(self.rel.join(&asset))
            .arg("-C")
            .arg(&stage)
            .args(&members)
            .status()
            .unwrap();
        assert!(st.success());
        self.write_sums(&asset);
    }

    fn write_sums(&self, asset: &str) {
        let sum = sha_hex(&fs::read(self.rel.join(asset)).unwrap());
        fs::write(self.rel.join("SHA256SUMS"), format!("{sum}  {asset}\n")).unwrap();
    }

    fn asset(&self) -> PathBuf {
        self.rel.join(format!("navctl-{NEW}-{ARM}.tar.gz"))
    }

    /// The release a good update downloads.
    fn release(&self) {
        self.release_with(NEW, NEW, None, &[]);
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(self.navctl());
        c.args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.shims.display()),
            )
            .env("NAV_TEST_LATEST", NEW)
            .env(
                "NAV_TEST_RELEASE_BASE",
                format!("file://{}", self.rel.display()),
            );
        c
    }

    fn update(&self) -> Output {
        self.cmd(&["update"]).output_retry().unwrap()
    }

    /// After a refusal: the binary and receipt are byte-identical, and no
    /// temp files remain next to either.
    fn assert_untouched(&self, before: &Snapshot) {
        assert_eq!(fs::read(self.navctl()).unwrap(), before.bin);
        assert_eq!(fs::read(self.receipt()).unwrap(), before.receipt);
        for (dir, only) in [
            (self.bin.clone(), "navctl"),
            (
                self.receipt().parent().unwrap().into(),
                "install-receipt.json",
            ),
        ] {
            let names: Vec<String> = fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names, [only], "leftovers in {}", dir.display());
        }
    }

    /// Runs `update`, expecting exit 4 with exactly `want` on stderr and
    /// nothing changed.
    fn refused(&self, want: &str) {
        let before = self.snapshot();
        let o = self.update();
        assert_eq!(o.status.code(), Some(4), "stdout: {}", out(&o));
        assert_eq!(err(&o), want);
        self.assert_untouched(&before);
    }
}

#[test]
fn update_ok() {
    let fx = Fx::new("ok");
    fx.release();
    let old_receipt = fs::read_to_string(fx.receipt()).unwrap();
    let o = fx.update();
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    let mb = fs::metadata(fx.asset()).unwrap().len() as f64 / 1e6;
    assert_eq!(
        out(&o),
        format!(
            "Updating navctl {VERSION} -> {NEW}\n\
             \x20 - Downloaded ({mb:.1} MB)\n\
             \x20 - Verified SHA-256 checksum\n\
             \x20 - Only the checksum was checked (gh 2.50.0 is older than 2.102.0; install a newer one to also verify the build attestation)\n\
             \x20 - Replaced ~/.local/bin/navctl\n\
             \n\
             Updated navctl {VERSION} -> {NEW}\n"
        )
    );
    assert_eq!(err(&o), "");

    let v = Command::new(fx.navctl())
        .arg("--version")
        .output_retry()
        .unwrap();
    assert_eq!(out(&v), format!("navctl {NEW}\n"));
    let m = fs::metadata(fx.navctl()).unwrap().permissions().mode() & 0o777;
    assert_eq!(m, 0o755);

    // Only version and hash change; path_edit is carried forward.
    let want = old_receipt
        .replace(
            &format!("\"version\": \"{VERSION}\""),
            &format!("\"version\": \"{NEW}\""),
        )
        .replace(
            &sha_hex(&fs::read(env!("CARGO_BIN_EXE_navctl")).unwrap()),
            &sha_hex(&fs::read(fx.navctl()).unwrap()),
        );
    let got = fs::read_to_string(fx.receipt()).unwrap();
    assert_eq!(got, want);
    assert!(got.contains(".zshrc\"\n}\n"));
    let m = fs::metadata(fx.receipt()).unwrap().permissions().mode() & 0o777;
    assert_eq!(m, 0o600);
    assert_eq!(fs::read_dir(&fx.bin).unwrap().count(), 1);
}

#[test]
fn path_edit_null() {
    let fx = Fx::new("null-edit");
    fx.write_receipt(&fx.navctl(), ARM, None);
    fx.release();
    assert_eq!(fx.update().status.code(), Some(0));
    let got = fs::read_to_string(fx.receipt()).unwrap();
    assert!(got.ends_with("\"path_edit\": null\n}\n"), "{got}");
}

#[test]
fn attested() {
    let fx = Fx::new("attested");
    fx.gh("2.102.0", 0, 0);
    fx.release();
    let o = fx.update();
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert!(
        out(&o).contains("  - Verified build attestation\n"),
        "{}",
        out(&o)
    );
    assert!(!out(&o).contains("Only the checksum"));
    let log = fs::read_to_string(fx.root.join("gh.log")).unwrap();
    assert!(
        log.ends_with("--repo yatt-ze/Not-An-Anti-Virus --cert-identity https://github.com/yatt-ze/Not-An-Anti-Virus/.github/workflows/release.yml@refs/heads/main\n"),
        "{log}"
    );
    assert!(log.starts_with("attestation verify "), "{log}");
}

#[test]
fn attestation_fails() {
    let fx = Fx::new("attest-fail");
    fx.gh("2.102.0", 0, 1);
    fx.release();
    fx.refused(&format!(
        "error: could not verify the build attestation for navctl-{NEW}-{ARM}.tar.gz\n\
         Nothing was changed. Check gh auth status and your network, then try again; if it keeps failing, report it at: {REPORT}\n"
    ));
}

#[test]
fn gh_not_usable() {
    // Each reason is one note and the update still goes ahead.
    for (name, version, auth, why) in [
        (
            "junk",
            "weird",
            0,
            "install a stable gh 2.102.0+ to also verify the build attestation",
        ),
        (
            "unauth",
            "2.102.0",
            1,
            "run gh auth login to also verify the build attestation",
        ),
    ] {
        let fx = Fx::new(name);
        fx.gh(version, auth, 1);
        fx.release();
        let o = fx.update();
        assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
        assert!(
            out(&o).contains(&format!("  - Only the checksum was checked ({why})\n")),
            "{}",
            out(&o)
        );
    }
}

#[test]
fn already_current() {
    let fx = Fx::new("current");
    let before = fx.snapshot();
    let o = fx
        .cmd(&["update"])
        .env("NAV_TEST_LATEST", VERSION)
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!("navctl {VERSION} is already up to date.\n")
    );
    fx.assert_untouched(&before);
}

#[test]
fn newer_than_latest() {
    let fx = Fx::new("newer");
    let before = fx.snapshot();
    let o = fx
        .cmd(&["update"])
        .env("NAV_TEST_LATEST", "0.0.1")
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!("navctl {VERSION} is newer than the latest release (0.0.1).\n")
    );
    fx.assert_untouched(&before);
}

#[test]
fn bad_latest() {
    let fx = Fx::new("badlatest");
    let before = fx.snapshot();
    let o = fx
        .cmd(&["update"])
        .env("NAV_TEST_LATEST", "1.2")
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert!(
        err(&o).starts_with("error: unexpected latest-release version\n"),
        "{}",
        err(&o)
    );
    fx.assert_untouched(&before);
}

#[test]
fn check_available() {
    let fx = Fx::new("check-new");
    let before = fx.snapshot();
    let o = fx.cmd(&["update", "--check"]).output_retry().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!("navctl {NEW} is available (you have {VERSION})\nUpdate with: navctl update\n")
    );
    fx.assert_untouched(&before);
}

#[test]
fn check_none() {
    let fx = Fx::new("check-none");
    let o = fx
        .cmd(&["update", "--check"])
        .env("NAV_TEST_LATEST", VERSION)
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!("navctl {VERSION} is already up to date.\n")
    );
}

#[test]
fn check_json() {
    let fx = Fx::new("check-json");
    let o = fx
        .cmd(&["update", "--check", "--json"])
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!("{{\"current\":\"{VERSION}\",\"latest\":\"{NEW}\",\"update_available\":true}}\n")
    );
    let o = fx
        .cmd(&["update", "--check", "--json"])
        .env("NAV_TEST_LATEST", "0.0.1")
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!("{{\"current\":\"{VERSION}\",\"latest\":\"0.0.1\",\"update_available\":false}}\n")
    );
}

#[test]
fn json_needs_check() {
    let fx = Fx::new("json-alone");
    let o = fx.cmd(&["update", "--json"]).output_retry().unwrap();
    assert!(!o.status.success());
    assert!(err(&o).contains("--check"), "{}", err(&o));
}

#[test]
fn check_error() {
    let fx = Fx::new("check-err");
    let o = fx
        .cmd(&["update", "--check", "--json"])
        .env("NAV_TEST_LATEST", "x")
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(out(&o), "");
}

#[test]
fn check_unmanaged() {
    let fx = Fx::new("check-unmanaged");
    fs::remove_file(fx.receipt()).unwrap();
    let o = fx.cmd(&["update", "--check"]).output_retry().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!(
            "navctl {NEW} is available (you have {VERSION})\nReplace it with the latest release: {FORCE_SCRIPT}\n"
        )
    );
}

#[test]
fn no_receipt() {
    let fx = Fx::new("noreceipt");
    fs::remove_file(fx.receipt()).unwrap();
    let before = fs::read(fx.navctl()).unwrap();
    let o = fx.update();
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(
        err(&o),
        format!(
            "error: navctl wasn't installed by the NAV installer, so update can't replace it\n\
             Replace it with the latest release: {FORCE_SCRIPT}\n"
        )
    );
    assert_eq!(out(&o), "");
    assert_eq!(fs::read(fx.navctl()).unwrap(), before);
}

#[test]
fn other_binary() {
    let fx = Fx::new("other");
    let other = fx.root.join("elsewhere");
    fs::create_dir_all(&other).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_navctl"), other.join("navctl")).unwrap();
    let o = Command::new(other.join("navctl"))
        .arg("update")
        .env_clear()
        .env("HOME", &fx.home)
        .env("NAV_TEST_LATEST", NEW)
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(
        err(&o),
        "error: this navctl isn't the one the NAV installer manages (~/.local/bin/navctl)\n\
             Update that one with: ~/.local/bin/navctl update\n"
    );
}

/// Runs a copy of navctl outside `~/.local/bin`, with no receipt.
fn elsewhere_no_receipt(name: &str, keep_managed_path: bool) -> String {
    let fx = Fx::new(name);
    fs::remove_file(fx.receipt()).unwrap();
    let other = fx.root.join("elsewhere");
    fs::create_dir_all(&other).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_navctl"), other.join("navctl")).unwrap();
    if !keep_managed_path {
        fs::remove_file(fx.navctl()).unwrap();
    }
    let o = Command::new(other.join("navctl"))
        .arg("update")
        .env_clear()
        .env("HOME", &fx.home)
        .env("NAV_TEST_LATEST", NEW)
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
    err(&o)
}

#[test]
fn elsewhere_plain() {
    assert_eq!(
        elsewhere_no_receipt("else-plain", false),
        format!(
            "error: navctl wasn't installed by the NAV installer, so update can't replace it\n\
             To install the latest release in ~/.local/bin instead, run: {SCRIPT}\n"
        )
    );
}

#[test]
fn elsewhere_force() {
    assert_eq!(
        elsewhere_no_receipt("else-force", true),
        format!(
            "error: navctl wasn't installed by the NAV installer, so update can't replace it\n\
             To install the latest release in ~/.local/bin instead, run: {FORCE_SCRIPT}\n"
        )
    );
}

#[test]
fn bad_receipt() {
    let fx = Fx::new("badreceipt");
    fs::write(fx.receipt(), "{ nope").unwrap();
    let o = fx.update();
    assert_eq!(o.status.code(), Some(4));
    assert!(
        err(&o).starts_with("error: ~/.local/share/nav/install-receipt.json couldn't be read ("),
        "{}",
        err(&o)
    );
    assert!(
        err(&o).ends_with(&format!("{FORCE_SCRIPT}\n")),
        "{}",
        err(&o)
    );
    assert_eq!(fs::read_to_string(fx.receipt()).unwrap(), "{ nope");
}

#[test]
fn brew_install() {
    let fx = Fx::new("brew");
    let cellar = fx.root.join("opt/Cellar/nav/1.0/bin");
    fs::create_dir_all(&cellar).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_navctl"), cellar.join("navctl")).unwrap();
    fs::remove_file(fx.receipt()).unwrap();
    let o = Command::new(cellar.join("navctl"))
        .arg("update")
        .env_clear()
        .env("HOME", &fx.home)
        .env("NAV_TEST_LATEST", NEW)
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(
        err(&o),
        "error: navctl wasn't installed by the NAV installer, so update can't replace it\n\
         Update it with: brew upgrade nav\n"
    );
}

#[test]
fn bad_target() {
    let fx = Fx::new("target");
    fx.release();
    fx.write_receipt(&fx.navctl(), "riscv64-apple-darwin", None);
    fx.refused(&format!(
        "error: the install receipt names an unsupported target (riscv64-apple-darwin)\n\
         Nothing was changed. Reinstall with: {SCRIPT}\n"
    ));
}

#[test]
fn hash_mismatch() {
    let fx = Fx::new("drift");
    fx.release();
    let mut data = fs::read(fx.navctl()).unwrap();
    data.push(0);
    fs::write(fx.navctl(), data).unwrap();
    fx.refused(&format!(
        "error: ~/.local/bin/navctl was modified since it was installed\n\
         Nothing was changed. Reinstall it with: {SCRIPT}\n"
    ));
}

#[test]
fn root_refused() {
    let fx = Fx::new("root");
    fx.release();
    let before = fx.snapshot();
    let o = fx
        .cmd(&["update"])
        .env("NAV_TEST_ROOT", "1")
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(
        err(&o),
        "error: update must not run as root\n\
         Nothing was changed. Run it as your normal user: navctl update\n"
    );
    fx.assert_untouched(&before);
}

#[test]
fn bad_checksum() {
    let fx = Fx::new("badsum");
    fx.release();
    fs::write(
        fx.rel.join("SHA256SUMS"),
        format!("{}  navctl-{NEW}-{ARM}.tar.gz\n", "0".repeat(64)),
    )
    .unwrap();
    fx.refused(&format!(
        "error: checksum mismatch for navctl-{NEW}-{ARM}.tar.gz\n\
         Nothing was changed. Try again, and if it keeps happening, report it at: {REPORT}\n"
    ));
}

#[test]
fn truncated_archive() {
    let fx = Fx::new("truncated");
    fx.release();
    let data = fs::read(fx.asset()).unwrap();
    fs::write(fx.asset(), &data[..data.len() / 2]).unwrap();
    fx.refused(&format!(
        "error: checksum mismatch for navctl-{NEW}-{ARM}.tar.gz\n\
         Nothing was changed. Try again, and if it keeps happening, report it at: {REPORT}\n"
    ));
}

#[test]
fn sums_wrong_lines() {
    let fx = Fx::new("sums");
    fx.release();
    let asset = format!("navctl-{NEW}-{ARM}.tar.gz");
    let line = format!("{}  {asset}\n", sha_hex(&fs::read(fx.asset()).unwrap()));
    for text in [
        String::new(),
        format!("{line}{line}"),
        format!(
            "{}  {asset} extra\n",
            sha_hex(&fs::read(fx.asset()).unwrap())
        ),
    ] {
        fs::write(fx.rel.join("SHA256SUMS"), &text).unwrap();
        fx.refused(&format!(
            "error: SHA256SUMS must list {asset} exactly once\n\
             Nothing was changed. Don't use this download; please report it at: {REPORT}\n"
        ));
    }
}

#[test]
fn missing_asset() {
    let fx = Fx::new("noasset");
    fx.release();
    fs::remove_file(fx.asset()).unwrap();
    fx.refused(&format!(
        "error: could not download navctl-{NEW}-{ARM}.tar.gz\n\
         Nothing was changed. Check your connection, then run: navctl update\n"
    ));
}

#[test]
fn missing_sums() {
    let fx = Fx::new("nosums");
    fx.release();
    fs::remove_file(fx.rel.join("SHA256SUMS")).unwrap();
    fx.refused(
        "error: could not download SHA256SUMS\n\
         Nothing was changed. Check your connection, then run: navctl update\n",
    );
}

#[test]
fn wrong_version() {
    let fx = Fx::new("wrongver");
    fx.release_with(NEW, "1.2.3", None, &[]);
    fx.refused(&format!(
        "error: downloaded navctl reports 'navctl 1.2.3', expected 'navctl {NEW}'\n\
         Nothing was changed. Don't use this download; please report it at: {REPORT}\n"
    ));
}

/// A new binary that closes stdout and keeps running is cut off at the limit.
#[test]
fn version_hangs() {
    let fx = Fx::new("hang");
    fx.release_with(NEW, NEW, Some("exec >&-\nsleep 30"), &[]);
    let before = fx.snapshot();
    let t = std::time::Instant::now();
    let o = fx
        .cmd(&["update"])
        .env("NAV_TEST_VERSION_MS", "500")
        .output_retry()
        .unwrap();
    assert!(t.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(
        err(&o),
        "error: the downloaded navctl does not run\nNothing was changed.\n"
    );
    fx.assert_untouched(&before);
}

#[test]
fn does_not_run() {
    let fx = Fx::new("norun");
    fx.release_with(NEW, NEW, Some("exit 1"), &[]);
    fx.refused("error: the downloaded navctl does not run\nNothing was changed.\n");
}

#[test]
fn extra_member() {
    let fx = Fx::new("extra");
    fx.release_with(NEW, NEW, None, &["other"]);
    fx.refused(&format!(
        "error: unexpected contents in navctl-{NEW}-{ARM}.tar.gz\n\
         Nothing was changed. Don't use this download; please report it at: {REPORT}\n"
    ));
}

#[test]
fn bin_dir_locked() {
    if is_root() {
        return;
    }
    let fx = Fx::new("binlock");
    fx.release();
    lock(&fx.bin);
    let before = fx.snapshot();
    let o = fx.update();
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(
        err(&o),
        "error: cannot write to ~/.local/bin: Permission denied\n\
             Nothing was changed. Fix the permissions on ~/.local/bin, then run: navctl update\n"
    );
    assert_eq!(out(&o), "");
    fs::set_permissions(&fx.bin, fs::Permissions::from_mode(0o755)).unwrap();
    fx.assert_untouched(&before);
}

#[test]
fn receipt_dir_locked() {
    if is_root() {
        return;
    }
    let fx = Fx::new("rcptlock");
    fx.release();
    let dir = fx.receipt().parent().unwrap().to_path_buf();
    lock(&dir);
    let before = fx.snapshot();
    let o = fx.update();
    assert_eq!(o.status.code(), Some(4));
    assert!(
        err(&o).starts_with("error: cannot write the install receipt: Permission denied\n"),
        "{}",
        err(&o)
    );
    assert!(err(&o).contains("Fix the permissions on ~/.local/share/nav, then run:"));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fx.assert_untouched(&before);
}

/// The receipt navctl writes is what install.sh's `write_receipt` writes
/// for the same values, with and without a PATH edit.
#[test]
fn receipt_matches_script() {
    let sh =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install.sh")).unwrap();
    let start = sh.find("write_receipt() {").unwrap();
    let func = &sh[start..start + sh[start..].find("\n}\n").unwrap() + 3];
    for edit in [None, Some("/Users/x/.zshrc")] {
        let fx = Fx::new("layout");
        fx.write_receipt(&fx.navctl(), ARM, edit.map(Path::new));
        fx.release();
        assert_eq!(fx.update().status.code(), Some(0));
        let got = fs::read_to_string(fx.receipt()).unwrap();

        let sha = sha_hex(&fs::read(fx.navctl()).unwrap());
        let want_file = fx.root.join("want/install-receipt.json");
        let prog = format!(
            "die() {{ exit 1; }}\n{func}\nRECEIPT='{}'\nwrite_receipt '{NEW}' '{ARM}' '{}' '{sha}' '{}'",
            want_file.display(),
            fx.navctl().display(),
            edit.unwrap_or("")
        );
        let st = Command::new("sh")
            .arg("-c")
            .arg(prog)
            .env("PATH", "/usr/bin:/bin")
            .status()
            .unwrap();
        assert!(st.success());
        assert_eq!(got, fs::read_to_string(&want_file).unwrap());
    }
}

#[test]
fn deleted_managed() {
    let fx = Fx::new("gone");
    let other = fx.root.join("elsewhere");
    fs::create_dir_all(&other).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_navctl"), other.join("navctl")).unwrap();
    fs::remove_file(fx.navctl()).unwrap();
    let o = Command::new(other.join("navctl"))
        .arg("update")
        .env_clear()
        .env("HOME", &fx.home)
        .env("NAV_TEST_LATEST", NEW)
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(
        err(&o),
        format!(
            "error: the install receipt is for ~/.local/bin/navctl, which is gone, so update can't replace it\n\
             To install the latest release in ~/.local/bin instead, run: {SCRIPT}\n"
        )
    );
}

#[test]
fn check_drifted() {
    let fx = Fx::new("check-drift");
    let mut data = fs::read(fx.navctl()).unwrap();
    data.push(0);
    fs::write(fx.navctl(), data).unwrap();
    let o = fx.cmd(&["update", "--check"]).output_retry().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!(
            "navctl {NEW} is available (you have {VERSION})\nNothing was changed. Reinstall it with: {SCRIPT}\n"
        )
    );
    let o = fx
        .cmd(&["update", "--check", "--json"])
        .output_retry()
        .unwrap();
    assert_eq!(
        out(&o),
        format!("{{\"current\":\"{VERSION}\",\"latest\":\"{NEW}\",\"update_available\":true}}\n")
    );
}


#[cfg(target_os = "linux")]
#[test]
fn retries_busy_executable() {
    let fx = Fx::new("retry-busy");
    let mut writer = Some(
        fs::OpenOptions::new()
            .write(true)
            .open(fx.navctl())
            .unwrap(),
    );
    let mut attempts = 0;

    let mut cmd = Command::new(fx.navctl());
    cmd.arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let child = common::retry_etxtbsy(|| {
        attempts += 1;
        let result = cmd.spawn();

        if attempts == 1 {
            if result.is_ok() {
                // Some Linux kernels allow execution while the file
                // is open for writing, so ETXTBSY cannot be reproduced.
                drop(writer.take());
                return result;
            }

            assert_eq!(
                result.as_ref().unwrap_err().raw_os_error(),
                Some(libc::ETXTBSY)
            );
            drop(writer.take());
        }

        result
    })
    .unwrap();

    let output = child.wait_with_output().unwrap();

    if attempts == 1 {
        // The first spawn succeeded, so the retry path was not exercised.
        assert!(output.status.success());
        return;
    }

    assert!(attempts >= 2);
    assert!(output.status.success());
    assert_eq!(out(&output), format!("navctl {VERSION}\n"));
}


#[test]
fn busy_retry_is_bounded() {
    let mut attempts = 0;

    let error = common::retry_etxtbsy(|| {
        attempts += 1;
        Err::<(), _>(std::io::Error::from_raw_os_error(libc::ETXTBSY))
    })
    .unwrap_err();

    assert_eq!(attempts, 101);
    assert_eq!(error.raw_os_error(), Some(libc::ETXTBSY));
}

#[test]
fn busy_retry_preserves_other_errors() {
    let mut attempts = 0;

    let error = common::retry_etxtbsy(|| {
        attempts += 1;
        Err::<(), _>(std::io::Error::from_raw_os_error(libc::ENOENT))
    })
    .unwrap_err();

    assert_eq!(attempts, 1);
    assert_eq!(error.raw_os_error(), Some(libc::ENOENT));
}

#[test]
fn check_bad_target() {
    let fx = Fx::new("check-target");
    fx.write_receipt(&fx.navctl(), "riscv64-apple-darwin", None);
    let o = fx.cmd(&["update", "--check"]).output_retry().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!(
            "navctl {NEW} is available (you have {VERSION})\nNothing was changed. Reinstall with: {SCRIPT}\n"
        )
    );
}
