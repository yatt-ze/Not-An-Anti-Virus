//! `navctl update` against a fake release on disk (`file://`), a throwaway
//! HOME and a shimmed `gh` (§8, §13, #250). No network. Needs the
//! debug-only `NAV_TEST_*` overrides.

#![cfg(all(unix, debug_assertions))]

use crate::common;
use common::{err, is_root, lock, out, script, sha_hex, CommandOutputExt};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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

/// A receipt in install.sh's layout; `channel` is a raw JSON value.
fn receipt_text(
    version: &str,
    bin: &Path,
    sha: &str,
    target: &str,
    edit: Option<&Path>,
    channel: Option<&str>,
) -> String {
    let edit = edit.map_or("null".to_string(), |p| format!("\"{}\"", p.display()));
    let channel = channel.map_or(String::new(), |c| format!("  \"channel\": {c},\n"));
    format!(
        "{{\n  \"schema\": 1,\n  \"version\": \"{version}\",\n  \"target\": \"{target}\",\n  \"binary_path\": \"{}\",\n  \"binary_sha256\": \"{sha}\",\n{channel}  \"path_edit\": {edit}\n}}\n",
        bin.display(),
    )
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
        self.write_receipt_as(bin, target, edit, VERSION, None);
    }

    /// `write_receipt` with a `version` and a raw JSON `channel` value.
    fn write_receipt_as(
        &self,
        bin: &Path,
        target: &str,
        edit: Option<&Path>,
        version: &str,
        channel: Option<&str>,
    ) {
        fs::create_dir_all(self.receipt().parent().unwrap()).unwrap();
        let sha = sha_hex(&fs::read(bin).unwrap());
        fs::write(
            self.receipt(),
            receipt_text(version, bin, &sha, target, edit, channel),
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
        self.cmd_at(&self.navctl(), args)
    }

    fn cmd_at(&self, bin: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(bin);
        c.args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.shims.display()),
            )
            .env("NAV_TEST_LATEST", NEW)
            .env("NAV_TEST_RELEASES", self.root.join("releases.json"))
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
        self.assert_no_leftovers();
    }

    fn assert_no_leftovers(&self) {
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
        format!("{{\"current\":\"{VERSION}\",\"latest\":\"{NEW}\",\"update_available\":true,\"channel\":\"stable\"}}\n")
    );
    let o = fx
        .cmd(&["update", "--check", "--json"])
        .env("NAV_TEST_LATEST", "0.0.1")
        .output_retry()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!("{{\"current\":\"{VERSION}\",\"latest\":\"0.0.1\",\"update_available\":false,\"channel\":\"stable\"}}\n")
    );
}

#[test]
fn json_needs_check() {
    let fx = Fx::new("json-alone");
    let o = fx.cmd(&["update", "--json"]).output_retry().unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(out(&o), "");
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
/// for the same values, with and without a PATH edit, on each channel.
#[test]
fn receipt_matches_script() {
    let sh =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install.sh")).unwrap();
    let start = sh.find("write_receipt() {").unwrap();
    let func = &sh[start..start + sh[start..].find("\n}\n").unwrap() + 3];
    for (edit, channel) in [
        (None, None),
        (Some("/Users/x/.zshrc"), None),
        (None, Some(NIGHTLY)),
        (Some("/Users/x/.zshrc"), Some(NIGHTLY)),
    ] {
        let fx = Fx::new("layout");
        fx.write_receipt_as(&fx.navctl(), ARM, edit.map(Path::new), CUR, channel);
        let version = if channel.is_some() { N1 } else { "0.26.2" };
        fx.release_with(version, version, None, &[]);
        fx.offer(&[N1]);
        let o = fx
            .cmd(&["update"])
            .env("NAV_TEST_CURRENT", CUR)
            .env("NAV_TEST_LATEST", version)
            .output_retry()
            .unwrap();
        assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
        let got = fs::read_to_string(fx.receipt()).unwrap();
        assert_eq!(got.contains("nightly\",\n  \"path_edit"), channel.is_some());

        let sha = sha_hex(&fs::read(fx.navctl()).unwrap());
        let want_file = fx.root.join("want/install-receipt.json");
        let prog = format!(
            "die() {{ exit 1; }}\n{func}\nRECEIPT='{}'\nwrite_receipt '{version}' '{ARM}' '{}' '{sha}' '{}' '{}'",
            want_file.display(),
            fx.navctl().display(),
            edit.unwrap_or(""),
            if channel.is_some() { "nightly" } else { "stable" },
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
        format!("{{\"current\":\"{VERSION}\",\"latest\":\"{NEW}\",\"update_available\":true,\"channel\":\"stable\"}}\n")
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

// ---- channels (§8, §13, #661) ----

const CUR: &str = "0.26.1";
const N1: &str = "0.26.2-nightly.20261230";
const N2: &str = "0.26.3-nightly.20270102";
const OLD_NIGHT: &str = "0.26.1-nightly.20261201";
const STABLE_ID: &str =
    "https://github.com/yatt-ze/Not-An-Anti-Virus/.github/workflows/release.yml@refs/heads/main";
const NIGHT_ID: &str =
    "https://github.com/yatt-ze/Not-An-Anti-Virus/.github/workflows/nightly.yml@refs/heads/staging";
const ATT_OK: &str = "Verified build attestation";
const ATT_OLD: &str = "Only the checksum was checked (gh 2.50.0 is older than 2.102.0; install a newer one to also verify the build attestation)";
const NIGHTLY: &str = "\"nightly\"";
/// `1e400` is valid JSON that no number type holds.
const UNKNOWN_CHANNELS: [&str; 5] = ["null", "5", "{}", "\"beta\"", "1e400"];

fn script_with(env: &str) -> String {
    format!("curl -fsSL https://raw.githubusercontent.com/yatt-ze/Not-An-Anti-Virus/main/install.sh | {env}sh")
}

impl Fx {
    /// A managed install running as `CUR`, with a raw JSON `channel`.
    fn nx(name: &str, channel: Option<&str>) -> Fx {
        let fx = Fx::new(name);
        fx.write_receipt_as(&fx.navctl(), ARM, Some(&fx.zshrc()), CUR, channel);
        fx
    }

    fn zshrc(&self) -> PathBuf {
        self.home.join(".zshrc")
    }

    /// The release list the nightly channel reads.
    fn offer(&self, tags: &[&str]) {
        let items: Vec<String> = tags
            .iter()
            .map(|t| format!("{{\"tag_name\":\"v{t}\",\"draft\":false}}"))
            .collect();
        self.offer_raw(format!("[{}]", items.join(",")).as_bytes());
    }

    fn offer_raw(&self, body: &[u8]) {
        fs::write(self.root.join("releases.json"), body).unwrap();
    }

    /// Runs navctl as version `cur`.
    fn go(&self, args: &[&str], cur: &str) -> Output {
        self.cmd(args)
            .env("NAV_TEST_CURRENT", cur)
            .output_retry()
            .unwrap()
    }

    /// A `gh` that verifies only archives signed by `id`; it logs its calls.
    fn gh_signer(&self, id: &str) {
        script(
            &self.shims.join("gh"),
            &format!(
                r#"case "$1" in
--version) echo "gh version 2.102.0 (2026-01-01)";;
auth) exit 0;;
attestation) echo "$@" >> "{}"
  case "$*" in *"--cert-identity {id}") exit 0;; *) exit 1;; esac;;
esac"#,
                self.root.join("gh.log").display()
            ),
        );
    }

    fn gh_log(&self) -> String {
        fs::read_to_string(self.root.join("gh.log")).unwrap_or_default()
    }

    /// The text a good update prints.
    fn installed(&self, from: &str, to: &str, attest: &str) -> String {
        let asset = self.rel.join(format!("navctl-{to}-{ARM}.tar.gz"));
        let mb = fs::metadata(asset).unwrap().len() as f64 / 1e6;
        format!(
            "Updating navctl {from} -> {to}\n\
             \x20 - Downloaded ({mb:.1} MB)\n\
             \x20 - Verified SHA-256 checksum\n\
             \x20 - {attest}\n\
             \x20 - Replaced ~/.local/bin/navctl\n\
             \n\
             Updated navctl {from} -> {to}\n"
        )
    }

    /// The receipt must be exactly what an install of `version` writes now.
    fn assert_receipt(&self, version: &str, channel: Option<&str>) {
        let sha = sha_hex(&fs::read(self.navctl()).unwrap());
        let want = receipt_text(
            version,
            &self.navctl(),
            &sha,
            ARM,
            Some(&self.zshrc()),
            channel,
        );
        assert_eq!(fs::read_to_string(self.receipt()).unwrap(), want);
    }

    /// Puts the real navctl back where the last update left a shell script,
    /// and fixes only the receipt's hash, so the next run can update again.
    fn again(&self) {
        let old = sha_hex(&fs::read(self.navctl()).unwrap());
        fs::copy(env!("CARGO_BIN_EXE_navctl"), self.navctl()).unwrap();
        let new = sha_hex(&fs::read(self.navctl()).unwrap());
        let text = fs::read_to_string(self.receipt()).unwrap();
        assert!(text.contains(&old));
        fs::write(self.receipt(), text.replace(&old, &new)).unwrap();
    }

    /// A copy of navctl outside `~/.local/bin`.
    fn elsewhere(&self) -> PathBuf {
        let dir = self.root.join("elsewhere");
        fs::create_dir_all(&dir).unwrap();
        fs::copy(env!("CARGO_BIN_EXE_navctl"), dir.join("navctl")).unwrap();
        dir.join("navctl")
    }
}

#[test]
fn join_newer() {
    let fx = Fx::nx("join-new", None);
    fx.gh_signer(NIGHT_ID);
    fx.release_with(N1, N1, None, &[]);
    fx.offer(&["0.26.0", N1]);
    let o = fx.go(&["update", "--nightly"], CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert_eq!(out(&o), fx.installed(CUR, N1, ATT_OK));
    assert_eq!(err(&o), "");
    fx.assert_receipt(N1, Some(NIGHTLY));
    fx.assert_no_leftovers();
    assert!(fx
        .gh_log()
        .ends_with(&format!("--cert-identity {NIGHT_ID}\n")));
}

#[test]
fn join_nothing() {
    for (name, edit) in [("join-none", Some("zsh")), ("join-none-null", None)] {
        let fx = Fx::nx(name, None);
        let edit = edit.map(|_| fx.zshrc());
        fx.write_receipt_as(&fx.navctl(), ARM, edit.as_deref(), CUR, None);
        fx.offer(&[OLD_NIGHT]);
        let bin = fs::read(fx.navctl()).unwrap();
        let o = fx.go(&["update", "--nightly"], CUR);
        assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
        assert_eq!(
            out(&o),
            format!(
                "Switched to the nightly channel\n\
                 navctl {CUR} stays installed; the newest on the nightly channel is {OLD_NIGHT}.\n\
                 Later updates follow the nightly channel.\n"
            )
        );
        assert_eq!(fs::read(fx.navctl()).unwrap(), bin);
        let sha = sha_hex(&bin);
        let want = receipt_text(CUR, &fx.navctl(), &sha, ARM, edit.as_deref(), Some(NIGHTLY));
        assert_eq!(fs::read_to_string(fx.receipt()).unwrap(), want);
        let mode = fs::metadata(fx.receipt()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fx.assert_no_leftovers();
    }
}

impl Fx {
    /// Runs as `cur` with `latest` as the stable channel's version.
    fn go_stable(&self, args: &[&str], cur: &str, latest: &str) -> Output {
        self.cmd(args)
            .env("NAV_TEST_CURRENT", cur)
            .env("NAV_TEST_LATEST", latest)
            .output_retry()
            .unwrap()
    }
}

#[test]
fn leave_nothing() {
    let fx = Fx::nx("leave-none", Some(NIGHTLY));
    let bin = fs::read(fx.navctl()).unwrap();
    let o = fx.go_stable(&["update", "--stable"], CUR, CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert_eq!(
        out(&o),
        format!(
            "Switched to stable releases\n\
             navctl {CUR} stays installed; the latest stable release is {CUR}.\n\
             Later updates follow stable releases.\n"
        )
    );
    assert_eq!(fs::read(fx.navctl()).unwrap(), bin);
    fx.assert_receipt(CUR, None);
    fx.assert_no_leftovers();
}

#[test]
fn leave_older() {
    let fx = Fx::nx("leave-old", Some(NIGHTLY));
    fx.write_receipt_as(&fx.navctl(), ARM, Some(&fx.zshrc()), N1, Some(NIGHTLY));
    let o = fx.go_stable(&["update", "--stable"], N1, CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert_eq!(
        out(&o),
        format!(
            "Switched to stable releases\n\
             navctl {N1} stays installed; the latest stable release is {CUR}.\n\
             Later updates follow stable releases.\n\
             To go back to the latest stable release now, run: {}\n",
            script_with("NAV_CHANNEL=stable ")
        )
    );
    fx.assert_receipt(N1, None);
    // Asked again, it still says how to go back.
    let before = fx.snapshot();
    let o = fx.go_stable(&["update", "--stable"], N1, CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert_eq!(
        out(&o),
        format!(
            "navctl {N1} is newer than the latest release ({CUR}).\n{}",
            go_back()
        )
    );
    fx.assert_untouched(&before);
}

fn go_back() -> String {
    format!(
        "To go back to the latest stable release now, run: {}\n",
        script_with("NAV_CHANNEL=stable ")
    )
}

/// `--check` for a switch names the real versions and writes nothing.
#[test]
fn check_switch() {
    let fx = Fx::nx("check-switch", Some(NIGHTLY));
    fx.write_receipt_as(&fx.navctl(), ARM, Some(&fx.zshrc()), N1, Some(NIGHTLY));
    let before = fx.snapshot();
    let o = fx.go_stable(&["update", "--check", "--stable"], N1, CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert_eq!(
        out(&o),
        format!(
            "navctl {N1} is newer than the latest release ({CUR}).\n\
             To switch to stable releases, run: navctl update --stable\n{}",
            go_back()
        )
    );
    fx.assert_untouched(&before);

    let fx = Fx::nx("check-switch-same", Some(NIGHTLY));
    let before = fx.snapshot();
    let o = fx.go_stable(&["update", "--check", "--stable"], CUR, CUR);
    assert_eq!(
        out(&o),
        format!(
            "navctl {CUR} is already up to date.\n\
             To switch to stable releases, run: navctl update --stable\n"
        )
    );
    fx.assert_untouched(&before);
}

#[test]
fn leave_newer() {
    let fx = Fx::nx("leave-new", Some(NIGHTLY));
    fx.write_receipt_as(&fx.navctl(), ARM, Some(&fx.zshrc()), N1, Some(NIGHTLY));
    fx.gh_signer(STABLE_ID);
    fx.release_with("0.26.2", "0.26.2", None, &[]);
    let o = fx.go_stable(&["update", "--stable"], N1, "0.26.2");
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert_eq!(out(&o), fx.installed(N1, "0.26.2", ATT_OK));
    fx.assert_receipt("0.26.2", None);
    assert!(fx
        .gh_log()
        .ends_with(&format!("--cert-identity {STABLE_ID}\n")));
}

#[test]
fn plain_recorded() {
    let fx = Fx::nx("plain-rec", Some(NIGHTLY));
    fx.release_with(N1, N1, None, &[]);
    // The stable lookup says 9.9.9; the recorded channel decides.
    fx.offer(&[N1]);
    let o = fx.go(&["update"], CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert_eq!(out(&o), fx.installed(CUR, N1, ATT_OLD));
    fx.assert_receipt(N1, Some(NIGHTLY));
}

#[test]
fn plain_nothing() {
    let fx = Fx::nx("plain-none", Some(NIGHTLY));
    let before = fx.snapshot();
    for (tag, want) in [
        (
            CUR,
            format!("navctl {CUR} is already up to date on the nightly channel.\n"),
        ),
        (
            "0.26.0",
            format!("navctl {CUR} is newer than the nightly channel's newest (0.26.0).\n"),
        ),
    ] {
        fx.offer(&[tag]);
        let o = fx.go(&["update"], CUR);
        assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
        assert_eq!(out(&o), want);
        fx.assert_untouched(&before);
    }
}

/// A nightly user is offered a newer stable release, then a newer nightly;
/// the channel and the signer follow the version each time.
#[test]
fn nightly_chain() {
    let fx = Fx::nx("chain", Some(NIGHTLY));
    fx.gh("2.102.0", 0, 0);
    fx.release_with("0.26.2", "0.26.2", None, &[]);
    fx.offer(&[N1, "0.26.2"]);
    let o = fx.go(&["update"], CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert_eq!(out(&o), fx.installed(CUR, "0.26.2", ATT_OK));
    fx.assert_receipt("0.26.2", Some(NIGHTLY));
    assert!(fx
        .gh_log()
        .ends_with(&format!("--cert-identity {STABLE_ID}\n")));

    fx.again();
    fx.release_with(N2, N2, None, &[]);
    fx.offer(&["0.26.2", N2]);
    let o = fx.go(&["update"], "0.26.2");
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert_eq!(out(&o), fx.installed("0.26.2", N2, ATT_OK));
    fx.assert_receipt(N2, Some(NIGHTLY));
    assert!(fx
        .gh_log()
        .ends_with(&format!("--cert-identity {NIGHT_ID}\n")));
}

/// `--stable` over a newer nightly changes only the receipt.
#[test]
fn leave_chain() {
    let fx = Fx::nx("leave-chain", None);
    fx.release_with(N1, N1, None, &[]);
    fx.offer(&[N1]);
    assert_eq!(fx.go(&["update", "--nightly"], CUR).status.code(), Some(0));
    fx.again();
    let real = fs::read(env!("CARGO_BIN_EXE_navctl")).unwrap();
    let o = fx.go_stable(&["update", "--stable"], N1, CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert!(
        out(&o).starts_with("Switched to stable releases\n"),
        "{}",
        out(&o)
    );
    assert_eq!(fs::read(fx.navctl()).unwrap(), real);
    fx.assert_receipt(N1, None);
}

#[test]
fn check_writes_nothing() {
    let fx = Fx::nx("check-flags", None);
    fx.offer(&[N1]);
    let before = fx.snapshot();
    let o = fx.go(&["update", "--check", "--nightly"], CUR);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!(
            "navctl {N1} is available (you have {CUR})\nUpdate with: navctl update --nightly\n"
        )
    );
    fx.assert_untouched(&before);
    let o = fx.go_stable(&["update", "--check", "--stable"], CUR, "0.26.2");
    assert_eq!(
        out(&o),
        format!(
            "navctl 0.26.2 is available (you have {CUR})\nUpdate with: navctl update --stable\n"
        )
    );
    fx.assert_untouched(&before);
    let o = fx.go(&["update", "--check", "--nightly"], N1);
    assert_eq!(
        out(&o),
        format!(
            "navctl {N1} is already up to date on the nightly channel.\n\
             To switch to the nightly channel, run: navctl update --nightly\n"
        )
    );
    fx.assert_untouched(&before);
}

/// A copy `update` would refuse is told how to replace it, not to switch.
#[test]
fn check_switch_unmanaged() {
    let fx = Fx::nx("check-switch-un", None);
    fx.offer(&[N1]);
    fs::remove_file(fx.receipt()).unwrap();
    let o = fx.go(&["update", "--check", "--nightly"], N1);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        out(&o),
        format!(
            "navctl {N1} is already up to date on the nightly channel.\n\
             Replace it with the latest release: {}\n",
            script_with("NAV_FORCE=1 NAV_CHANNEL=nightly ")
        )
    );
    // The installer would refuse the plain go-back command too.
    let o = fx.go_stable(&["update", "--check", "--stable"], N1, CUR);
    assert_eq!(
        out(&o),
        format!("navctl {N1} is newer than the latest release ({CUR}).\n")
    );
}

#[test]
fn check_json_channel() {
    let fx = Fx::nx("json-chan", None);
    fx.offer(&[N1]);
    let o = fx.go(&["update", "--check", "--json", "--nightly"], CUR);
    assert_eq!(
        out(&o),
        format!("{{\"current\":\"{CUR}\",\"latest\":\"{N1}\",\"update_available\":true,\"channel\":\"nightly\"}}\n")
    );
    fx.write_receipt_as(&fx.navctl(), ARM, None, CUR, Some(NIGHTLY));
    let o = fx.go(&["update", "--check", "--json"], CUR);
    assert_eq!(
        out(&o),
        format!("{{\"current\":\"{CUR}\",\"latest\":\"{N1}\",\"update_available\":true,\"channel\":\"nightly\"}}\n")
    );
    // A receipt for another binary doesn't decide the channel.
    let other = fx.elsewhere();
    let o = fx
        .cmd_at(&other, &["update", "--check", "--json"])
        .env("NAV_TEST_CURRENT", CUR)
        .output_retry()
        .unwrap();
    assert_eq!(
        out(&o),
        format!("{{\"current\":\"{CUR}\",\"latest\":\"{NEW}\",\"update_available\":true,\"channel\":\"stable\"}}\n")
    );
}

#[test]
fn both_flags() {
    let fx = Fx::nx("both", None);
    let o = fx.go(&["update", "--nightly", "--stable"], CUR);
    assert_eq!(o.status.code(), Some(4));
    assert_eq!(out(&o), "");
    assert!(err(&o).contains("cannot be used with"), "{}", err(&o));
}

#[test]
fn switch_refused() {
    for what in ["hash", "target"] {
        let fx = Fx::nx(&format!("refused-{what}"), None);
        fx.offer(&[OLD_NIGHT]);
        let want = if what == "hash" {
            let mut data = fs::read(fx.navctl()).unwrap();
            data.push(0);
            fs::write(fx.navctl(), data).unwrap();
            format!(
                "error: ~/.local/bin/navctl was modified since it was installed\n\
                 Nothing was changed. Reinstall it with: {}\n",
                script_with("NAV_CHANNEL=nightly ")
            )
        } else {
            fx.write_receipt_as(&fx.navctl(), "riscv64-apple-darwin", None, CUR, None);
            format!(
                "error: the install receipt names an unsupported target (riscv64-apple-darwin)\n\
                 Nothing was changed. Reinstall with: {}\n",
                script_with("NAV_CHANNEL=nightly ")
            )
        };
        let before = fx.snapshot();
        let o = fx.go(&["update", "--nightly"], CUR);
        assert_eq!(o.status.code(), Some(4), "{what}: {}", out(&o));
        assert_eq!(err(&o), want);
        fx.assert_untouched(&before);
    }
}

#[test]
fn switch_failures() {
    let fx = Fx::nx("switch-fail", None);
    fx.offer(&[N1]);
    // No archive for the offered nightly.
    fx.refused_with(
        &["update", "--nightly"],
        &format!(
            "error: could not download navctl-{N1}-{ARM}.tar.gz\n\
             Nothing was changed. Check your connection, then run: navctl update --nightly\n"
        ),
    );
    // An archive whose attestation is not the nightly workflow's.
    fx.gh_signer(STABLE_ID);
    fx.release_with(N1, N1, None, &[]);
    fx.refused_with(
        &["update", "--nightly"],
        &format!(
            "error: could not verify the build attestation for navctl-{N1}-{ARM}.tar.gz\n\
             Nothing was changed. Check gh auth status and your network, then try again; if it keeps failing, report it at: {REPORT}\n"
        ),
    );
    assert!(fx
        .gh_log()
        .ends_with(&format!("--cert-identity {NIGHT_ID}\n")));
}

impl Fx {
    /// Runs as `CUR`, expecting exit 4 with exactly `want` on stderr and
    /// nothing changed.
    fn refused_with(&self, args: &[&str], want: &str) {
        let before = self.snapshot();
        let o = self.go(args, CUR);
        assert_eq!(o.status.code(), Some(4), "stdout: {}", out(&o));
        assert_eq!(err(&o), want);
        self.assert_untouched(&before);
    }
}

#[test]
fn signer_other_way() {
    let fx = Fx::nx("signer-other", Some(NIGHTLY));
    fx.gh_signer(NIGHT_ID);
    fx.release_with("0.26.2", "0.26.2", None, &[]);
    fx.offer(&["0.26.2"]);
    fx.refused_with(
        &["update"],
        &format!(
            "error: could not verify the build attestation for navctl-0.26.2-{ARM}.tar.gz\n\
             Nothing was changed. Check gh auth status and your network, then try again; if it keeps failing, report it at: {REPORT}\n"
        ),
    );
    assert!(fx
        .gh_log()
        .ends_with(&format!("--cert-identity {STABLE_ID}\n")));
}

#[test]
fn gh_nightly_skipped() {
    let fx = Fx::new("gh-night");
    fx.gh("2.103.0-nightly.20261222", 0, 1);
    fx.release();
    let o = fx.update();
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert!(
        out(&o).contains("  - Only the checksum was checked (install a stable gh 2.102.0+ to also verify the build attestation)\n"),
        "{}",
        out(&o)
    );
}

const UNKNOWN_MSG: &str = "error: the install receipt names a channel this navctl doesn't know\n  To keep this copy, run navctl update --stable or navctl update --nightly instead.\n";

#[test]
fn unknown_channel() {
    for (i, raw) in UNKNOWN_CHANNELS.iter().enumerate() {
        let fx = Fx::nx(&format!("unknown-{i}"), Some(raw));
        fx.offer(&[N1]);
        let want = format!(
            "{UNKNOWN_MSG}Nothing was changed. Reinstall on the stable channel with: {}\n",
            script_with("NAV_CHANNEL=stable ")
        );
        for args in [
            &["update"][..],
            &["update", "--check"],
            &["update", "--check", "--json"],
        ] {
            let before = fx.snapshot();
            let o = fx.go(args, CUR);
            assert_eq!(o.status.code(), Some(4), "{raw} {args:?}");
            assert_eq!(out(&o), "");
            assert_eq!(err(&o), want, "{raw} {args:?}");
            fx.assert_untouched(&before);
        }
        // An option overrides it.
        let o = fx.go(&["update", "--check", "--nightly"], CUR);
        assert_eq!(o.status.code(), Some(0), "{raw}");
        assert_eq!(
            out(&o),
            format!(
                "navctl {N1} is available (you have {CUR})\nUpdate with: navctl update --nightly\n"
            )
        );
    }
}

/// NAV never writes `"stable"`, but it is a channel it knows.
#[test]
fn explicit_stable() {
    let fx = Fx::nx("explicit-stable", Some("\"stable\""));
    let o = fx.go_stable(&["update", "--check", "--json"], CUR, CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert!(out(&o).contains("\"channel\":\"stable\""), "{}", out(&o));
}

/// `uninstall` ignores the channel field, whatever it holds.
#[test]
fn unknown_uninstall() {
    for (i, raw) in UNKNOWN_CHANNELS.iter().enumerate() {
        let fx = Fx::nx(&format!("unknown-un-{i}"), Some(raw));
        let o = Command::new(fx.navctl())
            .arg("uninstall")
            .env_clear()
            .env("HOME", &fx.home)
            .env("NAV_TEST_SERVICE_ROOT", fx.root.join("svc"))
            .output_retry()
            .unwrap();
        assert_eq!(o.status.code(), Some(0), "{raw}: {}", err(&o));
        assert!(!fx.navctl().exists() && !fx.receipt().exists(), "{raw}");
    }
}

#[test]
fn unknown_to_stable() {
    let fx = Fx::nx("unknown-stable", Some("null"));
    let o = fx.go_stable(&["update", "--stable"], CUR, CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert!(
        out(&o).starts_with("Switched to stable releases\n"),
        "{}",
        out(&o)
    );
    fx.assert_receipt(CUR, None);
    let o = fx.go_stable(&["update", "--check"], CUR, CUR);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", err(&o));
    assert_eq!(out(&o), format!("navctl {CUR} is already up to date.\n"));
}

#[test]
fn api_replies() {
    let big = format!("[{}]", " ".repeat(5 * 1024 * 1024));
    let lookup = "error: could not look up releases on GitHub (it limits lookups to 60 an hour)\n\
        Nothing was changed. Check your connection, wait a while if it keeps failing, then run: navctl update --nightly\n";
    let none = "error: GitHub lists no release this navctl can use\nNothing was changed. Try again later.\n";
    let cases: [(&str, &str, &str); 7] = [
        ("draft", r#"[{"tag_name":"v0.26.2-nightly.20261230","draft":true}]"#, none),
        ("tags", r#"[{"tag_name":"0.26.2"},{"tag_name":"v0.26.2-beta.1"},{"tag_name":"v1.2"},{}]"#, none),
        ("empty", "[]", none),
        ("json", "{", "error: GitHub's release list could not be read\nNothing was changed. Try again later.\n"),
        ("object", r#"{"tag_name":"v0.26.2"}"#, "error: GitHub's release list could not be read\nNothing was changed. Try again later.\n"),
        ("big", &big, "error: GitHub's release list is too large\nNothing was changed. Try again later.\n"),
        ("gone", "", lookup),
    ];
    for (name, body, want) in cases {
        let fx = Fx::nx(&format!("api-{name}"), None);
        if name == "gone" {
            let _ = fs::remove_file(fx.root.join("releases.json"));
        } else {
            fx.offer_raw(body.as_bytes());
        }
        fx.refused_with(&["update", "--nightly"], want);
    }
}

#[test]
fn drafts_skipped() {
    let fx = Fx::nx("drafts", None);
    fx.offer_raw(
        format!("[{{\"tag_name\":\"v{N2}\",\"draft\":true}},{{\"tag_name\":\"v{N1}\",\"draft\":false}}]")
            .as_bytes(),
    );
    let o = fx.go(&["update", "--check", "--nightly"], CUR);
    assert!(
        out(&o).starts_with(&format!("navctl {N1} is available")),
        "{}",
        out(&o)
    );
}

#[test]
fn hint_root() {
    let fx = Fx::nx("hint-root", None);
    fx.offer(&[N1]);
    for (args, tail) in [
        (&["update", "--nightly"][..], "navctl update --nightly"),
        (&["update", "--stable"], "navctl update --stable"),
        (
            &["update", "--check", "--nightly"],
            "navctl update --check --nightly",
        ),
        (
            &["update", "--check", "--stable"],
            "navctl update --check --stable",
        ),
        (&["update", "--check"], "navctl update --check"),
        (&["update"], "navctl update"),
    ] {
        let o = fx
            .cmd(args)
            .env("NAV_TEST_ROOT", "1")
            .output_retry()
            .unwrap();
        assert_eq!(o.status.code(), Some(4));
        assert_eq!(
            err(&o),
            format!(
                "error: update must not run as root\n\
                 Nothing was changed. Run it as your normal user: {tail}\n"
            ),
            "{args:?}"
        );
    }
}

#[test]
fn hint_other_copy() {
    let fx = Fx::nx("hint-other", None);
    fx.offer(&[N1]);
    let other = fx.elsewhere();
    for (flag, tail) in [("--nightly", " --nightly"), ("--stable", " --stable")] {
        let o = fx
            .cmd_at(&other, &["update", flag])
            .env("NAV_TEST_CURRENT", CUR)
            .output_retry()
            .unwrap();
        assert_eq!(o.status.code(), Some(4));
        assert_eq!(
            err(&o),
            format!(
                "error: this navctl isn't the one the NAV installer manages (~/.local/bin/navctl)\n\
                 Update that one with: ~/.local/bin/navctl update{tail}\n"
            )
        );
    }
}

#[test]
fn hint_receipt() {
    for (flag, env) in [
        ("--nightly", "NAV_CHANNEL=nightly "),
        ("--stable", "NAV_CHANNEL=stable "),
    ] {
        let fx = Fx::nx("hint-rcpt", None);
        fx.offer(&[N1]);
        let force = script_with(&format!("NAV_FORCE=1 {env}"));
        fs::remove_file(fx.receipt()).unwrap();
        let o = fx.go_stable(&["update", flag], CUR, "0.26.2");
        assert_eq!(
            err(&o),
            format!(
                "error: navctl wasn't installed by the NAV installer, so update can't replace it\n\
                 Replace it with the latest release: {force}\n"
            )
        );
        let o = fx.go_stable(&["update", "--check", flag], CUR, "0.26.2");
        let latest = if flag == "--nightly" { N1 } else { "0.26.2" };
        assert_eq!(
            out(&o),
            format!("navctl {latest} is available (you have {CUR})\nReplace it with the latest release: {force}\n")
        );
        fs::create_dir_all(fx.receipt().parent().unwrap()).unwrap();
        fs::write(fx.receipt(), "{ nope").unwrap();
        let o = fx.go_stable(&["update", flag], CUR, "0.26.2");
        assert!(
            err(&o)
                .starts_with("error: ~/.local/share/nav/install-receipt.json couldn't be read ("),
            "{}",
            err(&o)
        );
        assert!(err(&o).ends_with(&format!("{force}\n")), "{}", err(&o));
    }
}

#[test]
fn hint_download() {
    for flag in ["--nightly", "--stable"] {
        let fx = Fx::nx("hint-down", None);
        fx.offer(&[N1]);
        let version = if flag == "--nightly" { N1 } else { "0.26.2" };
        let o = fx.go_stable(&["update", flag], CUR, "0.26.2");
        assert_eq!(
            err(&o),
            format!(
                "error: could not download navctl-{version}-{ARM}.tar.gz\n\
                 Nothing was changed. Check your connection, then run: navctl update {flag}\n"
            )
        );
    }
}

/// Runs `cmd` on a pseudo-terminal and returns its output with CRLF folded.
fn run_tty(cmd: &mut Command) -> (bool, String) {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    let (mut m, mut sl) = (0, 0);
    // SAFETY: valid out-pointers; the name, termios and winsize may be null.
    let rc = unsafe {
        libc::openpty(
            &mut m,
            &mut sl,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0);
    // SAFETY: openpty returned two fresh descriptors that nothing else owns.
    let (mut master, slave) = unsafe { (fs::File::from_raw_fd(m), fs::File::from_raw_fd(sl)) };
    cmd.stdin(slave.try_clone().unwrap())
        .stdout(slave.try_clone().unwrap())
        .stderr(slave);
    let mut child = cmd.spawn().unwrap();
    // Drop the parent's slave copies so the master sees EOF at exit.
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let (mut text, mut buf) = (String::new(), [0u8; 4096]);
    while let Ok(n) = master.read(&mut buf) {
        if n == 0 {
            break;
        }
        text.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    (child.wait().unwrap().success(), text.replace("\r\n", "\n"))
}

#[test]
fn hint_tty() {
    let fx = Fx::nx("hint-tty", None);
    fx.offer(&[N1]);
    let (ok, text) = run_tty(
        fx.cmd(&["update", "--check", "--nightly"])
            .env("NAV_TEST_CURRENT", CUR),
    );
    assert!(ok, "{text}");
    assert!(
        text.contains(&format!(
            "\x1b[1mnavctl {N1} is available (you have {CUR})\x1b[0m\n"
        )),
        "{text:?}"
    );
    assert!(
        text.contains("Update with: \x1b[36mnavctl update --nightly\x1b[0m\n"),
        "{text:?}"
    );
    fs::remove_file(fx.receipt()).unwrap();
    let (ok, text) = run_tty(fx.cmd(&["update", "--stable"]).env("NAV_TEST_CURRENT", CUR));
    assert!(!ok);
    let force = script_with("NAV_FORCE=1 NAV_CHANNEL=stable ");
    assert!(
        text.contains(&format!(
            "Replace it with the latest release: \x1b[36m{force}\x1b[0m\n"
        )),
        "{text:?}"
    );
}
