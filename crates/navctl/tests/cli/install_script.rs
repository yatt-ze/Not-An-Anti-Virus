//! `install.sh` against a fake release on disk (`file://`), with shimmed
//! `uname`, `id`, `sysctl` and `gh` (§13, #250). No network, no real `gh`.

#![cfg(unix)]
#![cfg_attr(not(target_os = "macos"), allow(dead_code, unused_imports))]

use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::common;
use common::{err, out, script};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const ARM: &str = "aarch64-apple-darwin";
const X86: &str = "x86_64-apple-darwin";
const MARKER: &str = "# Added by the NAV installer; navctl uninstall removes it";

/// One test's sandbox. `home`, `bin` and `tmp` contain spaces on purpose.
struct Fx {
    root: PathBuf,
    home: PathBuf,
    bin: PathBuf,
    tmp: PathBuf,
    rel: PathBuf,
    shims: PathBuf,
}

/// Runs `cmd` on a pseudo-terminal (stdout is a TTY, `/dev/tty` opens), sends
/// `answer` once the `[Y/n] ` prompt appears, and returns the exit status
/// and the terminal output with CRLF folded to LF.
fn run_pty(cmd: &mut Command, answer: &str) -> (bool, String) {
    run_pty_with(cmd, answer, || ())
}

/// `run_pty`, calling `before_answer` while the prompt is open; never called
/// if no prompt appears.
fn run_pty_with(cmd: &mut Command, answer: &str, before_answer: impl FnOnce()) -> (bool, String) {
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;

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
    // SAFETY: setsid and ioctl are async-signal-safe; this makes the pty the
    // child's controlling terminal so `/dev/tty` opens.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY as _, 0);
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    // Drop the parent's slave copies so the master sees EOF at exit.
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let (mut buf, mut text) = ([0u8; 4096], String::new());
    let mut before_answer = Some(before_answer);
    while let Ok(n) = master.read(&mut buf) {
        if n == 0 {
            break;
        }
        text.push_str(&String::from_utf8_lossy(&buf[..n]));
        if text.contains("[Y/n] ") {
            if let Some(f) = before_answer.take() {
                f();
                master.write_all(answer.as_bytes()).unwrap();
            }
        }
    }
    let ok = child.wait().unwrap().success();
    (ok, text.replace("\r\n", "\n"))
}

fn run(cmd: &mut Command) -> Output {
    cmd.output().unwrap()
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// SHA-256 via `shasum`, the tool install.sh uses: an oracle independent of
/// navctl's Rust hashing.
fn sha256(p: &Path) -> String {
    let o = run(Command::new("shasum").args(["-a", "256"]).arg(p));
    out(&o).split_whitespace().next().unwrap().to_string()
}

impl Fx {
    fn new(name: &str) -> Fx {
        let root = std::env::temp_dir().join(format!("nav-install-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fx = Fx {
            home: root.join("h ome"),
            bin: root.join("in stall"),
            tmp: root.join("t mp"),
            rel: root.join("rel"),
            shims: root.join("shims"),
            root,
        };
        for d in [&fx.home, &fx.tmp, &fx.rel, &fx.shims] {
            fs::create_dir_all(d).unwrap();
        }
        script(
            &fx.shims.join("uname"),
            r#"case "$1" in -s) echo "${FAKE_S:-Darwin}";; -m) echo "${FAKE_M:-arm64}";; *) exec /usr/bin/uname "$@";; esac"#,
        );
        script(
            &fx.shims.join("id"),
            r#"if [ "$1" = -u ]; then echo "${FAKE_UID:-501}"; else exec /usr/bin/id "$@"; fi"#,
        );
        script(&fx.shims.join("sysctl"), r#"echo "${FAKE_TRANSLATED:-0}""#);
        fx
    }

    fn receipt(&self) -> PathBuf {
        self.home.join(".local/share/nav/install-receipt.json")
    }

    fn installed(&self) -> PathBuf {
        self.bin.join("navctl")
    }

    /// A fake `gh` that logs `attestation` calls to `gh.log`.
    fn fake_gh(&self) {
        script(
            &self.shims.join("gh"),
            r#"case "$1" in
--version) echo "gh version $FAKE_GH_VERSION (2026-01-01)";;
auth) exit "${FAKE_GH_AUTH:-0}";;
attestation) echo "$@" >> "$FAKE_GH_LOG"; exit "${FAKE_GH_VERIFY:-0}";;
esac"#,
        );
    }

    /// Builds the release for `target`: `stage` populates the archive's
    /// source dir, `members` is what goes into the tarball.
    fn release_with(&self, target: &str, stage: impl FnOnce(&Path), members: &[&str]) {
        self.release_of(VERSION, target, stage, members);
    }

    /// As `release_with`, for release `version`.
    fn release_of(&self, version: &str, target: &str, stage: impl FnOnce(&Path), members: &[&str]) {
        let dir = self.root.join("stage");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        stage(&dir);
        let asset = format!("navctl-{version}-{target}.tar.gz");
        let st = Command::new("/usr/bin/tar")
            .arg("-czf")
            .arg(self.rel.join(&asset))
            .arg("-C")
            .arg(&dir)
            .args(members)
            .status()
            .unwrap();
        assert!(st.success());
        self.write_sums(&asset);
    }

    fn write_sums(&self, asset: &str) {
        let o = run(Command::new("shasum")
            .args(["-a", "256", asset])
            .current_dir(&self.rel));
        fs::write(self.rel.join("SHA256SUMS"), o.stdout).unwrap();
    }

    fn release(&self, target: &str) {
        self.release_with(
            target,
            |d| {
                fs::copy(env!("CARGO_BIN_EXE_navctl"), d.join("navctl")).unwrap();
            },
            &["navctl"],
        );
    }

    /// An arm64 release whose navctl only reports `version`.
    fn fake_release(&self, version: &str) {
        let print = format!("echo 'navctl {version}'");
        self.release_of(
            version,
            ARM,
            |d| script(&d.join("navctl"), &print),
            &["navctl"],
        );
    }

    fn cmd(&self) -> Command {
        let sh = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install.sh");
        let mut c = Command::new("sh");
        c.arg(sh)
            .env_clear()
            .env("HOME", &self.home)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.shims.display()),
            )
            .env("TMPDIR", &self.tmp)
            .env("NAV_VERSION", VERSION)
            .env("NAV_INSTALL_DIR", &self.bin)
            .env(
                "NAV_DOWNLOAD_BASE",
                format!("file://{}", self.rel.display()),
            )
            .env("FAKE_GH_LOG", self.root.join("gh.log"));
        c
    }

    fn install(&self) -> Output {
        run(&mut self.cmd())
    }

    /// No temp files in the install or receipt dirs, and no work dir left.
    fn assert_clean(&self) {
        for d in [self.bin.clone(), self.receipt().parent().unwrap().into()] {
            let Ok(rd) = fs::read_dir(&d) else { continue };
            for e in rd {
                let n = e.unwrap().file_name().to_string_lossy().into_owned();
                assert!(!n.starts_with('.'), "leftover {n} in {}", d.display());
            }
        }
        assert_eq!(fs::read_dir(&self.tmp).unwrap().count(), 0, "work dir left");
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn expect_ok(o: &Output) {
    assert!(o.status.success(), "stdout: {}\nstderr: {}", out(o), err(o));
}

fn expect_fail(o: &Output, needle: &str) {
    assert!(!o.status.success(), "unexpected success: {}", out(o));
    assert!(err(o).contains(needle), "stderr: {}", err(o));
}

/// Installs once, applies `break_it`, reruns, and checks the refusal left
/// the first install untouched.
fn refuses(name: &str, needle: &str, break_it: impl FnOnce(&Fx)) {
    let fx = Fx::new(name);
    fx.release(ARM);
    expect_ok(&fx.install());
    let bin = fs::read(fx.installed()).unwrap();
    let receipt = fs::read(fx.receipt()).unwrap();

    break_it(&fx);
    expect_fail(&fx.install(), needle);

    assert_eq!(fs::read(fx.installed()).unwrap(), bin);
    assert_eq!(fs::read(fx.receipt()).unwrap(), receipt);
    fx.assert_clean();
}

/// Without a prior install, nothing may appear.
fn refuses_fresh(name: &str, needle: &str, break_it: impl FnOnce(&Fx)) {
    let fx = Fx::new(name);
    fx.release(ARM);
    break_it(&fx);
    expect_fail(&fx.install(), needle);
    assert!(!fx.installed().exists());
    assert!(!fx.receipt().exists());
    fx.assert_clean();
}

#[test]
fn non_darwin_refused() {
    let fx = Fx::new("linux");
    fx.release(ARM);
    let o = run(fx.cmd().env("FAKE_S", "Linux"));
    expect_fail(&o, "macOS-only");
    expect_fail(
        &o,
        "https://github.com/yatt-ze/Not-An-Anti-Virus/blob/main/docs/usage.md#build-from-source",
    );
    assert!(!fx.installed().exists());
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;

    /// The receipt is byte-exact serde_json pretty output with the canonical
    /// path, modes are 0600/0700, and the installed binary runs.
    #[test]
    fn clean_install() {
        let fx = Fx::new("clean");
        fx.release(ARM);
        let o = fx.install();
        expect_ok(&o);
        assert!(out(&o).contains("export PATH="), "{}", out(&o));

        let v = run(Command::new(fx.installed()).arg("--version"));
        assert_eq!(out(&v), format!("navctl {VERSION}\n"));
        assert_eq!(mode(&fx.installed()), 0o755);

        let canon = fs::canonicalize(&fx.bin).unwrap().join("navctl");
        let want = format!(
            "{{\n  \"schema\": 1,\n  \"version\": \"{VERSION}\",\n  \"target\": \"{ARM}\",\n  \"binary_path\": \"{}\",\n  \"binary_sha256\": \"{}\",\n  \"path_edit\": null\n}}\n",
            canon.display(),
            sha256(&fx.installed())
        );
        assert_eq!(fs::read_to_string(fx.receipt()).unwrap(), want);
        assert_eq!(mode(&fx.receipt()), 0o600);
        assert_eq!(mode(fx.receipt().parent().unwrap()), 0o700);
        fx.assert_clean();
    }

    /// The exact plain-text output of a fresh install off PATH, checksum only.
    #[test]
    fn fresh_output() {
        let fx = Fx::new("fresh-out");
        fx.release(ARM);
        let o = run(fx.cmd().env("SHELL", "/bin/zsh"));
        expect_ok(&o);
        let canon = fs::canonicalize(&fx.bin).unwrap();
        let archive = fx.rel.join(format!("navctl-{VERSION}-{ARM}.tar.gz"));
        let mb = fs::metadata(archive).unwrap().len() as f64 / 1e6;
        let want = format!(
            "Installing navctl {VERSION} for Apple silicon ({ARM})
  - Downloaded ({mb:.1} MB)
  - Verified SHA-256 checksum
  - Skipped build attestation check (install gh 2.102.0+ to enable it)
Installed navctl {VERSION} in {canon}

{dir} isn't on your PATH yet. Add this line to ~/.zshrc:
  export PATH=\"{dir}:$PATH\"
Then open a new terminal.

Get started: navctl scan <file or .app>  (navctl --help for more)
",
            canon = canon.display(),
            dir = fx.bin.display()
        );
        assert_eq!(out(&o), want);
        assert_eq!(err(&o), "");
    }

    /// Reinstall and version-change wording, from the receipt's version.
    #[test]
    fn reinstall_wording() {
        let fx = Fx::new("wording");
        fx.release(ARM);
        expect_ok(&fx.install());
        let o = fx.install();
        let canon = fs::canonicalize(&fx.bin).unwrap();
        assert!(
            out(&o).contains(&format!(
                "Reinstalled navctl {VERSION} in {}\n",
                canon.display()
            )),
            "{}",
            out(&o)
        );

        let r = fs::read_to_string(fx.receipt()).unwrap();
        let old = r.replace(
            &format!("\"version\": \"{VERSION}\""),
            "\"version\": \"0.0.1\"",
        );
        fs::write(fx.receipt(), old).unwrap();
        let o = fx.install();
        assert!(
            out(&o).contains(&format!(
                "Updated navctl 0.0.1 -> {VERSION} in {}\n",
                canon.display()
            )),
            "{}",
            out(&o)
        );
    }

    /// The exact refusal for an unmanaged navctl: nothing on stdout.
    #[test]
    fn refusal_output() {
        let fx = Fx::new("refuse-out");
        fx.release(ARM);
        fs::create_dir_all(&fx.bin).unwrap();
        fs::write(fx.installed(), "old").unwrap();
        let o = fx.install();
        let canon = fs::canonicalize(&fx.bin).unwrap().join("navctl");
        assert!(!o.status.success());
        assert_eq!(out(&o), "");
        assert_eq!(
            err(&o),
            format!(
                "error: {} already exists and wasn't installed by this script\nRemove it, or replace it with:\n  curl -fsSL https://raw.githubusercontent.com/yatt-ze/Not-An-Anti-Virus/main/install.sh | NAV_INSTALL_DIR='{}' NAV_FORCE=1 sh\n",
                canon.display(),
                fx.bin.display()
            )
        );
    }

    /// A different navctl earlier on PATH is pointed out; ours first is not.
    #[test]
    fn shadowed_navctl() {
        let fx = Fx::new("shadow");
        fx.release(ARM);
        let other = fx.root.join("other");
        fs::create_dir_all(&other).unwrap();
        script(&other.join("navctl"), "exit 0");
        let path = |first: &Path, second: &Path| {
            format!(
                "{}:{}:{}:/usr/bin:/bin",
                first.display(),
                second.display(),
                fx.shims.display()
            )
        };
        let o = run(fx.cmd().env("PATH", path(&other, &fx.bin)));
        expect_ok(&o);
        assert!(out(&o).contains("comes first on your PATH"), "{}", out(&o));
        assert!(!out(&o).contains("isn't on your PATH"), "{}", out(&o));
        assert!(!out(&o).contains("cargo uninstall"), "{}", out(&o));
        let o = run(fx.cmd().env("PATH", path(&fx.bin, &other)));
        expect_ok(&o);
        assert!(!out(&o).contains("comes first"), "{}", out(&o));

        let cargo = fx.root.join(".cargo/bin");
        fs::create_dir_all(&cargo).unwrap();
        script(&cargo.join("navctl"), "exit 0");
        let o = run(fx.cmd().env("PATH", path(&cargo, &fx.bin)));
        expect_ok(&o);
        assert!(out(&o).contains("cargo uninstall navctl"), "{}", out(&o));
    }

    /// A symlinked install dir is recorded by its canonical path.
    #[test]
    fn symlinked_dir() {
        let fx = Fx::new("symdir");
        fx.release(ARM);
        let real = fx.root.join("re al");
        fs::create_dir_all(&real).unwrap();
        let link = fx.root.join("li nk");
        symlink(&real, &link).unwrap();
        expect_ok(&run(fx.cmd().env("NAV_INSTALL_DIR", &link)));
        let r = fs::read_to_string(fx.receipt()).unwrap();
        let canon = fs::canonicalize(&real).unwrap().join("navctl");
        assert!(r.contains(&format!("\"binary_path\": \"{}\",", canon.display())));
        assert!(real.join("navctl").is_file());
    }

    /// A managed binary is replaced silently, or with a note after drift.
    #[test]
    fn managed_reinstall() {
        let fx = Fx::new("reinstall");
        fx.release(ARM);
        expect_ok(&fx.install());
        let o = fx.install();
        expect_ok(&o);
        assert!(!out(&o).contains("was modified since"), "{}", out(&o));

        let mut b = fs::read(fx.installed()).unwrap();
        b.extend_from_slice(b"drift");
        fs::write(fx.installed(), b).unwrap();
        let o = fx.install();
        expect_ok(&o);
        assert!(out(&o).contains("was modified since"), "{}", out(&o));
        assert!(fs::read_to_string(fx.receipt())
            .unwrap()
            .contains(&sha256(&fx.installed())));
        fx.assert_clean();
    }

    /// An unmanaged navctl is refused untouched; NAV_FORCE=1 replaces it.
    #[test]
    fn unmanaged_file() {
        let fx = Fx::new("unmanaged");
        fx.release(ARM);
        fs::create_dir_all(&fx.bin).unwrap();
        fs::write(fx.installed(), "old").unwrap();
        expect_fail(&fx.install(), "NAV_FORCE");
        assert_eq!(fs::read_to_string(fx.installed()).unwrap(), "old");
        assert!(!fx.receipt().exists());
        fx.assert_clean();

        expect_ok(&run(fx.cmd().env("NAV_FORCE", "1")));
        assert_ne!(
            fs::read_to_string(fx.installed()).unwrap_or_default(),
            "old"
        );
        assert!(fx.receipt().exists());
    }

    /// An unmanaged symlink is refused, and forced replacement swaps the
    /// link without touching its target.
    #[test]
    fn unmanaged_symlink() {
        let fx = Fx::new("unmlink");
        fx.release(ARM);
        fs::create_dir_all(&fx.bin).unwrap();
        let target = fx.root.join("target");
        fs::write(&target, "precious").unwrap();
        symlink(&target, fx.installed()).unwrap();
        expect_fail(&fx.install(), "NAV_FORCE");
        assert!(fs::symlink_metadata(fx.installed())
            .unwrap()
            .file_type()
            .is_symlink());

        expect_ok(&run(fx.cmd().env("NAV_FORCE", "1")));
        let md = fs::symlink_metadata(fx.installed()).unwrap();
        assert!(md.file_type().is_file());
        assert_eq!(fs::read_to_string(&target).unwrap(), "precious");
    }

    #[test]
    fn bad_checksum() {
        refuses("badsum", "checksum mismatch", |fx| {
            let asset = format!("navctl-{VERSION}-{ARM}.tar.gz");
            fs::write(
                fx.rel.join("SHA256SUMS"),
                format!("{}  {asset}\n", "0".repeat(64)),
            )
            .unwrap();
        });
    }

    #[test]
    fn missing_sums_line() {
        refuses("nosum", "exactly once", |fx| {
            fs::write(
                fx.rel.join("SHA256SUMS"),
                format!("{}  other.tar.gz\n", "0".repeat(64)),
            )
            .unwrap();
        });
    }

    #[test]
    fn duplicate_sums_line() {
        refuses("dupsum", "exactly once", |fx| {
            let s = fs::read_to_string(fx.rel.join("SHA256SUMS")).unwrap();
            fs::write(fx.rel.join("SHA256SUMS"), format!("{s}{s}")).unwrap();
        });
    }

    /// A truncated archive (interrupted download) fails the checksum.
    #[test]
    fn truncated_archive() {
        refuses("trunc", "checksum mismatch", |fx| {
            let p = fx.rel.join(format!("navctl-{VERSION}-{ARM}.tar.gz"));
            let b = fs::read(&p).unwrap();
            fs::write(&p, &b[..b.len() / 2]).unwrap();
        });
    }

    #[test]
    fn missing_archive() {
        refuses("noarch", "could not download", |fx| {
            fs::remove_file(fx.rel.join(format!("navctl-{VERSION}-{ARM}.tar.gz"))).unwrap();
        });
    }

    #[test]
    fn extra_member() {
        refuses_fresh("extra", "unexpected contents", |fx| {
            fx.release_with(
                ARM,
                |d| {
                    fs::copy(env!("CARGO_BIN_EXE_navctl"), d.join("navctl")).unwrap();
                    fs::write(d.join("extra"), "x").unwrap();
                },
                &["navctl", "extra"],
            );
        });
    }

    #[test]
    fn symlinked_member() {
        refuses_fresh("symmem", "not a regular file", |fx| {
            fx.release_with(
                ARM,
                |d| symlink(env!("CARGO_BIN_EXE_navctl"), d.join("navctl")).unwrap(),
                &["navctl"],
            );
        });
    }

    #[test]
    fn wrong_version() {
        refuses("wrongver", "reports", |fx| {
            fx.release_with(
                ARM,
                |d| script(&d.join("navctl"), "echo navctl 9.9.9"),
                &["navctl"],
            );
        });
    }

    #[test]
    fn unsupported_arch() {
        let fx = Fx::new("arch");
        fx.release(ARM);
        expect_fail(
            &run(fx.cmd().env("FAKE_M", "riscv64")),
            "unsupported architecture",
        );
        assert!(!fx.installed().exists());
    }

    #[test]
    fn intel_target() {
        let fx = Fx::new("intel");
        fx.release(X86);
        expect_ok(&run(fx.cmd().env("FAKE_M", "x86_64")));
        assert!(fs::read_to_string(fx.receipt()).unwrap().contains(X86));
    }

    /// An x86_64 shell under Rosetta installs the arm64 build.
    #[test]
    fn rosetta_arm() {
        let fx = Fx::new("rosetta");
        fx.release(ARM);
        expect_ok(&run(fx
            .cmd()
            .env("FAKE_M", "x86_64")
            .env("FAKE_TRANSLATED", "1")));
        assert!(fs::read_to_string(fx.receipt()).unwrap().contains(ARM));
    }

    #[test]
    fn root_refused() {
        let fx = Fx::new("root");
        fx.release(ARM);
        expect_fail(&run(fx.cmd().env("FAKE_UID", "0")), "root");
        assert!(!fx.installed().exists());
    }

    #[test]
    fn invalid_version() {
        let fx = Fx::new("badver");
        for v in [
            "v1.2.3",
            "1.2",
            "1.2.3.4",
            "1.2.3-rc1",
            "1..3",
            "a.b.c",
            "1.2.3\n",
        ] {
            expect_fail(&run(fx.cmd().env("NAV_VERSION", v)), "NAV_VERSION");
        }
    }

    #[test]
    fn base_needs_version() {
        let fx = Fx::new("nobase");
        expect_fail(
            &run(fx.cmd().env_remove("NAV_VERSION")),
            "requires NAV_VERSION",
        );
    }

    #[test]
    fn quote_in_dir() {
        let fx = Fx::new("quote");
        fx.release(ARM);
        let bad = fx.root.join("a\"b");
        expect_fail(&run(fx.cmd().env("NAV_INSTALL_DIR", bad)), "quote");
        assert!(!fx.receipt().exists());
    }

    fn with_gh(name: &str, version: &str, f: impl FnOnce(&Fx, &mut Command)) -> (Fx, Output) {
        let fx = Fx::new(name);
        fx.release(ARM);
        fx.fake_gh();
        let mut c = fx.cmd();
        c.env("FAKE_GH_VERSION", version);
        f(&fx, &mut c);
        let o = run(&mut c);
        (fx, o)
    }

    #[test]
    fn gh_too_old() {
        let (fx, o) = with_gh("gh101", "2.101.0", |_, _| {});
        expect_ok(&o);
        assert!(
            out(&o).contains("Skipped build attestation") && out(&o).contains("older than 2.102.0"),
            "{}",
            out(&o)
        );
        assert!(!fx.root.join("gh.log").exists());
    }

    #[test]
    fn gh_prerelease() {
        let (_fx, o) = with_gh("ghrc", "2.102.0-rc.1", |_, _| {});
        expect_ok(&o);
        assert!(out(&o).contains("needs a stable gh"), "{}", out(&o));
    }

    #[test]
    fn gh_logged_out() {
        let (fx, o) = with_gh("ghout", "2.102.0", |_, c| {
            c.env("FAKE_GH_AUTH", "1");
        });
        expect_ok(&o);
        assert!(out(&o).contains("gh auth login"), "{}", out(&o));
        assert!(!fx.root.join("gh.log").exists());
    }

    #[test]
    fn attestation_fails() {
        let (fx, o) = with_gh("ghbad", "2.102.0", |_, c| {
            c.env("FAKE_GH_VERIFY", "1");
        });
        expect_fail(&o, "could not verify the build attestation for");
        assert!(err(&o).contains("Check gh auth status and your network"));
        assert!(!fx.installed().exists());
        assert!(!fx.receipt().exists());
        fx.assert_clean();
    }

    /// Verification runs with the exact repo and signer identity.
    #[test]
    fn attestation_passes() {
        let (fx, o) = with_gh("ghok", "2.102.0", |_, _| {});
        expect_ok(&o);
        assert!(
            out(&o).contains("Verified build attestation"),
            "{}",
            out(&o)
        );
        let log = fs::read_to_string(fx.root.join("gh.log")).unwrap();
        assert!(log.contains("--repo yatt-ze/Not-An-Anti-Virus"), "{log}");
        assert!(
            log.contains("--cert-identity https://github.com/yatt-ze/Not-An-Anti-Virus/.github/workflows/release.yml@refs/heads/main"),
            "{log}"
        );
        assert!(fx.installed().exists());
    }

    fn zsh(fx: &Fx) -> Command {
        let mut c = fx.cmd();
        c.env("SHELL", "/bin/zsh");
        c
    }

    fn block(fx: &Fx) -> String {
        format!("{MARKER}\nexport PATH=\"{}:$PATH\"\n", fx.bin.display())
    }

    fn rc(fx: &Fx) -> PathBuf {
        fx.home.join(".zshrc")
    }

    fn path_edit(fx: &Fx) -> String {
        let r = fs::read_to_string(fx.receipt()).unwrap();
        r.lines()
            .find(|l| l.starts_with("  \"path_edit\": "))
            .unwrap()
            .trim_start_matches("  \"path_edit\": ")
            .to_string()
    }

    fn rc_quoted(p: &Path) -> String {
        format!("\"{}\"", p.display())
    }

    fn bash(fx: &Fx) -> Command {
        let mut c = fx.cmd();
        c.env("SHELL", "/bin/bash").env("NAV_MODIFY_PATH", "1");
        c
    }

    fn bash_rc(fx: &Fx) -> PathBuf {
        fx.home.join(".bash_profile")
    }

    /// Runs the installed `navctl uninstall` and expects success.
    fn uninstall(fx: &Fx) -> String {
        let o = run(Command::new(fx.installed())
            .arg("uninstall")
            .env_clear()
            .env("HOME", &fx.home)
            .env("NAV_TEST_SERVICE_ROOT", fx.root.join("no-service")));
        assert!(o.status.success(), "{}{}", out(&o), err(&o));
        out(&o)
    }

    /// `NAV_MODIFY_PATH=1` appends the exact block and records the file; a
    /// rerun neither duplicates it nor loses the receipt field.
    #[test]
    fn path_added() {
        let fx = Fx::new("pathadd");
        fx.release(ARM);
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1"));
        expect_ok(&o);
        assert!(out(&o).contains("  - Added "), "{}", out(&o));
        assert!(out(&o).contains("Open a new terminal to start using navctl.\n"));
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), block(&fx));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));

        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1"));
        expect_ok(&o);
        assert!(
            out(&o).contains("is already added to PATH in "),
            "{}",
            out(&o)
        );
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), block(&fx));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));

        // Dir now on PATH, or edits switched off: the field is carried over.
        let on_path = format!("{}:/usr/bin:/bin", fx.bin.display());
        expect_ok(&run(zsh(&fx).env("PATH", on_path)));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
        expect_ok(&run(zsh(&fx).env("NAV_MODIFY_PATH", "0")));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), block(&fx));
    }

    /// A deleted navctl doesn't lose `path_edit`: that line keeps the dir on PATH.
    #[test]
    fn path_edit_kept() {
        let fx = Fx::new("pathkeep");
        fx.release(ARM);
        expect_ok(&run(zsh(&fx).env("NAV_MODIFY_PATH", "1")));
        fs::remove_file(fx.installed()).unwrap();
        let on_path = format!("{}:/usr/bin:/bin", fx.bin.display());
        expect_ok(&run(zsh(&fx).env("PATH", on_path)));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
    }

    /// A relative install dir is refused before anything is written.
    #[test]
    fn relative_dir() {
        let fx = Fx::new("reldir");
        fx.release(ARM);
        expect_fail(&run(fx.cmd().env("NAV_INSTALL_DIR", "bin")), "absolute");
        assert!(!fx.receipt().exists());
    }

    /// Output for an install dir with a colon: full-path commands only.
    fn colon_only(o: &Output, dir: &Path) {
        expect_ok(o);
        let text = out(o);
        let dir = fs::canonicalize(dir).unwrap();
        let q = format!("'{}/navctl'", dir.display()).replace("it's", r"it'\''s");
        assert!(text.contains("contains a colon"), "{text}");
        assert!(text.contains(&format!("Get started: {q} scan ")), "{text}");
        assert!(text.contains(&format!("({q} --help")), "{text}");
        for bad in ["export PATH", "fish_add_path", " navctl scan", "[Y/n]"] {
            assert!(!text.contains(bad), "{bad}: {text}");
        }
    }

    /// A dir with a colon can't be a PATH entry: no edit, even when PATH
    /// holds it as two adjacent entries, and under fish.
    #[test]
    fn colon_dir() {
        let fx = Fx::new("colon");
        fx.release(ARM);
        let dir = fx.root.join("it's bin:tools");
        let adjacent = format!("{}:{}:/usr/bin:/bin", fx.shims.display(), dir.display());
        for (shell, path) in [
            ("/bin/zsh", None),
            ("/bin/zsh", Some(&adjacent)),
            ("/usr/bin/fish", None),
        ] {
            let mut c = fx.cmd();
            c.env("SHELL", shell)
                .env("NAV_MODIFY_PATH", "1")
                .env("NAV_INSTALL_DIR", &dir);
            if let Some(p) = path {
                c.env("PATH", p);
            }
            colon_only(&run(&mut c), &dir);
            assert!(dir.join("navctl").exists() && !rc(&fx).exists());
            assert_eq!(path_edit(&fx), "null");
        }
    }

    /// A HOME with a colon spoils the default `$HOME/.local/bin` the same way.
    #[test]
    fn colon_home() {
        let fx = Fx::new("colonhome");
        fx.release(ARM);
        let home = fx.root.join("h:ome");
        fs::create_dir_all(&home).unwrap();
        let o = run(zsh(&fx)
            .env("HOME", &home)
            .env_remove("NAV_INSTALL_DIR")
            .env("NAV_MODIFY_PATH", "1"));
        colon_only(&o, &home.join(".local/bin"));
        assert!(!home.join(".zshrc").exists());
    }

    /// What install.sh wrote (receipt, PATH block) is what `uninstall` removes.
    #[cfg(debug_assertions)]
    #[test]
    fn install_then_uninstall() {
        let fx = Fx::new("roundtrip");
        fx.release(ARM);
        expect_ok(&run(zsh(&fx).env("NAV_MODIFY_PATH", "1")));
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), block(&fx));

        let text = uninstall(&fx);
        assert!(
            text.contains("Removed the PATH line from ~/.zshrc"),
            "{text}"
        );
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), "");
        assert!(!fx.installed().exists() && !fx.receipt().exists());
        assert!(fx.bin.is_dir());
    }

    /// The same round trip for an install dir without spaces.
    #[cfg(debug_assertions)]
    #[test]
    fn plain_roundtrip() {
        let fx = Fx::new("plainrt");
        fx.release(ARM);
        let dir = fx.root.join("plain");
        expect_ok(&run(zsh(&fx)
            .env("NAV_MODIFY_PATH", "1")
            .env("NAV_INSTALL_DIR", &dir)));
        let line = format!("{MARKER}\nexport PATH=\"{}:$PATH\"\n", dir.display());
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), line);
        let o = run(Command::new(dir.join("navctl"))
            .arg("uninstall")
            .env_clear()
            .env("HOME", &fx.home)
            .env("NAV_TEST_SERVICE_ROOT", fx.root.join("no-service")));
        assert!(o.status.success(), "{}{}", out(&o), err(&o));
        assert!(out(&o).contains("Removed the PATH line"), "{}", out(&o));
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), "");
    }

    const EARLIER: &str = "An earlier install added ";
    const UNCHECKED: &str = "Couldn't check the PATH line";

    /// Runs `c` in its own process group; on timeout kills the whole group
    /// (so descendants holding the pipes die too), then reaps. Returns the
    /// output and whether it timed out.
    fn bounded(c: &mut Command) -> (Output, bool) {
        use std::os::unix::process::CommandExt;
        let mut child = c
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut timed_out = true;
        for _ in 0..300 {
            if child.try_wait().unwrap().is_some() {
                timed_out = false;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if timed_out {
            // SAFETY: signals the group this test created; no memory is touched.
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        }
        (child.wait_with_output().unwrap(), timed_out)
    }

    /// A bash reinstall `o` added no second block and kept `prev` in the receipt.
    fn kept(fx: &Fx, o: &Output, prev: &Path, note: &str) {
        expect_ok(o);
        assert!(out(o).contains(note), "{}", out(o));
        assert!(!bash_rc(fx).exists());
        assert_eq!(path_edit(fx), rc_quoted(prev));
    }

    /// Uninstall (debug builds only) empties `file`, the one block left.
    fn undo_empties(fx: &Fx, file: &Path) {
        if cfg!(debug_assertions) {
            uninstall(fx);
            assert_eq!(fs::read_to_string(file).unwrap(), "");
        }
    }

    /// One automatic edit per install: a reinstall from another shell prints
    /// the line, so uninstall can still undo the first edit (#597).
    #[test]
    fn second_shell() {
        let fx = Fx::new("2shell");
        fx.release(ARM);
        expect_ok(&run(zsh(&fx).env("NAV_MODIFY_PATH", "1")));
        let o = run(&mut bash(&fx));
        let hint = format!(
            "Add this line to ~/.bash_profile:\n  export PATH=\"{}:$PATH\"\n",
            fx.bin.display()
        );
        kept(&fx, &o, &rc(&fx), &hint);
        assert!(out(&o).contains("to PATH in ~/.zshrc"), "{}", out(&o));
        undo_empties(&fx, &rc(&fx));
    }

    /// The hint names the startup file zsh reads, under ZDOTDIR too.
    #[test]
    fn second_shell_zdotdir() {
        let fx = Fx::new("2zdot");
        fx.release(ARM);
        let z = fx.home.join("z dot");
        fs::create_dir_all(&z).unwrap();
        expect_ok(&run(&mut bash(&fx)));
        for modify in ["1", "0"] {
            let o = run(zsh(&fx).env("NAV_MODIFY_PATH", modify).env("ZDOTDIR", &z));
            expect_ok(&o);
            assert!(
                out(&o).contains("Add this line to ~/z dot/.zshrc:"),
                "{}",
                out(&o)
            );
            assert!(!z.join(".zshrc").exists());
            assert_eq!(path_edit(&fx), rc_quoted(&bash_rc(&fx)));
        }
        if cfg!(debug_assertions) {
            uninstall(&fx);
            assert_eq!(fs::read_to_string(bash_rc(&fx)).unwrap(), "");
        }
    }

    /// A zsh reinstall under another ZDOTDIR keeps the first zsh edit.
    #[test]
    fn zdotdir_moved() {
        let fx = Fx::new("2move");
        fx.release(ARM);
        let z = fx.home.join("z dot");
        fs::create_dir_all(&z).unwrap();
        expect_ok(&run(zsh(&fx).env("NAV_MODIFY_PATH", "1")));
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1").env("ZDOTDIR", &z));
        expect_ok(&o);
        assert!(
            out(&o).contains("Add this line to ~/z dot/.zshrc:"),
            "{}",
            out(&o)
        );
        assert!(!z.join(".zshrc").exists());
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), block(&fx));
    }

    /// An earlier block spelled through a symlinked dir still counts.
    #[test]
    fn second_shell_symlink() {
        let fx = Fx::new("2link");
        fx.release(ARM);
        let link = fx.root.join("link");
        fs::create_dir_all(&fx.bin).unwrap();
        symlink(&fx.bin, &link).unwrap();
        expect_ok(&run(zsh(&fx)
            .env("NAV_MODIFY_PATH", "1")
            .env("NAV_INSTALL_DIR", &link)));
        kept(&fx, &run(&mut bash(&fx)), &rc(&fx), EARLIER);
        undo_empties(&fx, &rc(&fx));
    }

    /// The recorded file decides: a marker keeps it, even with both files
    /// holding a block; no marker at all frees the new shell's file.
    #[test]
    fn recorded_edit_wins() {
        let fx = Fx::new("2rec");
        fx.release(ARM);
        expect_ok(&run(zsh(&fx).env("NAV_MODIFY_PATH", "1")));
        fs::write(bash_rc(&fx), block(&fx)).unwrap();
        let o = run(&mut bash(&fx));
        expect_ok(&o);
        assert!(out(&o).contains("is already added to PATH in ~/.bash_profile"));
        assert!(!out(&o).contains("Add this line"), "{}", out(&o));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), block(&fx));
        assert_eq!(fs::read_to_string(bash_rc(&fx)).unwrap(), block(&fx));

        fs::remove_file(bash_rc(&fx)).unwrap();
        fs::write(rc(&fx), format!("{MARKER}\n")).unwrap();
        kept(&fx, &run(&mut bash(&fx)), &rc(&fx), EARLIER);

        fs::write(rc(&fx), "").unwrap();
        expect_ok(&run(&mut bash(&fx)));
        assert_eq!(fs::read_to_string(bash_rc(&fx)).unwrap(), block(&fx));
        assert_eq!(path_edit(&fx), rc_quoted(&bash_rc(&fx)));
    }

    /// Installs under zsh (`zdotdir` if given), then runs a bash reinstall
    /// with `locked` at mode 0: the receipt must keep `file`, nothing is appended.
    fn locked_case(
        name: &str,
        zdotdir: Option<&str>,
        file: impl Fn(&Fx) -> PathBuf,
        locked: impl Fn(&Fx) -> PathBuf,
    ) {
        if common::is_root() {
            return;
        }
        let fx = Fx::new(name);
        fx.release(ARM);
        let mut z = zsh(&fx);
        z.env("NAV_MODIFY_PATH", "1");
        if let Some(d) = zdotdir {
            let d = fx.home.join(d);
            fs::create_dir_all(&d).unwrap();
            z.env("ZDOTDIR", d);
        }
        expect_ok(&run(&mut z));
        let (file, locked) = (file(&fx), locked(&fx));
        assert_eq!(path_edit(&fx), rc_quoted(&file));
        let mode = fs::metadata(&locked).unwrap().permissions();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let o = run(&mut bash(&fx));
        fs::set_permissions(&locked, mode).unwrap();
        kept(&fx, &o, &file, UNCHECKED);
        assert!(!out(&o).contains("already added"), "{}", out(&o));
        assert_eq!(fs::read_to_string(&file).unwrap(), block(&fx));
        undo_empties(&fx, &file);
    }

    /// An unreadable recorded file keeps the receipt.
    #[test]
    fn unreadable_rc_kept() {
        locked_case("2perm", None, rc, rc);
    }

    /// A ZDOTDIR that can't be searched keeps the receipt.
    #[test]
    fn locked_zdotdir_kept() {
        locked_case(
            "2zperm",
            Some("z dot"),
            |fx| fx.home.join("z dot/.zshrc"),
            |fx| fx.home.join("z dot"),
        );
    }

    /// Replaces the recorded `.zshrc` with a FIFO after a zsh install.
    fn fifo_fx(name: &str) -> Fx {
        let fx = Fx::new(name);
        fx.release(ARM);
        expect_ok(&run(zsh(&fx).env("NAV_MODIFY_PATH", "1")));
        fs::remove_file(rc(&fx)).unwrap();
        expect_ok(&run(Command::new("/usr/bin/mkfifo").arg(rc(&fx))));
        fx
    }

    /// A FIFO in place of the recorded file is never opened.
    #[test]
    fn fifo_not_read() {
        let fx = fifo_fx("2fifo");
        let (o, timed_out) = bounded(&mut bash(&fx));
        assert!(!timed_out, "installer hung on the FIFO");
        kept(&fx, &o, &rc(&fx), UNCHECKED);
    }

    /// `~/.bash_profile` linked to the recorded FIFO is not read either.
    #[test]
    fn fifo_alias() {
        let fx = fifo_fx("2alias");
        symlink(rc(&fx), bash_rc(&fx)).unwrap();
        let (o, timed_out) = bounded(&mut bash(&fx));
        assert!(!timed_out, "installer hung on the FIFO");
        expect_ok(&o);
        assert!(out(&o).contains(UNCHECKED), "{}", out(&o));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
        assert_eq!(fs::read_link(bash_rc(&fx)).unwrap(), rc(&fx));
        use std::os::unix::fs::FileTypeExt;
        assert!(fs::symlink_metadata(rc(&fx)).unwrap().file_type().is_fifo());
    }

    /// `NAV_MODIFY_PATH=0` touches no file and prints the hint.
    #[test]
    fn path_declined() {
        let fx = Fx::new("pathoff");
        fx.release(ARM);
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "0"));
        expect_ok(&o);
        assert!(
            out(&o).contains("Add this line to ~/.zshrc:"),
            "{}",
            out(&o)
        );
        assert!(!rc(&fx).exists());
        assert_eq!(path_edit(&fx), "null");
    }

    #[test]
    fn zdotdir_used() {
        let fx = Fx::new("zdot");
        fx.release(ARM);
        let z = fx.home.join("z dot");
        fs::create_dir_all(&z).unwrap();
        expect_ok(&run(zsh(&fx)
            .env("NAV_MODIFY_PATH", "1")
            .env("ZDOTDIR", &z)));
        assert_eq!(fs::read_to_string(z.join(".zshrc")).unwrap(), block(&fx));
        assert!(!rc(&fx).exists());
        assert_eq!(path_edit(&fx), rc_quoted(&z.join(".zshrc")));
        undo_empties(&fx, &z.join(".zshrc"));
    }

    /// An install that declined startup file `file` for `why`: hint only.
    fn not_edited(fx: &Fx, o: &Output, file: &str, why: &str) {
        expect_ok(o);
        let note = format!("Not changing {file} automatically: {why}");
        assert!(out(o).contains(&note), "{}", out(o));
        assert!(out(o).contains(&format!("Add this line to {file}:")));
        assert!(!out(o).contains("[Y/n]"), "{}", out(o));
        assert_eq!(path_edit(fx), "null");
    }

    /// Uninstall skips a file outside the home, so the installer doesn't edit it.
    #[test]
    fn zdotdir_outside() {
        let fx = Fx::new("zout");
        fx.release(ARM);
        let z = fx.root.join("z dot");
        fs::create_dir_all(&z).unwrap();
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1").env("ZDOTDIR", &z));
        not_edited(
            &fx,
            &o,
            &z.join(".zshrc").display().to_string(),
            "it is outside your home folder",
        );
        assert!(!z.join(".zshrc").exists());
    }

    /// `$HOME/link/..` is judged where it lands, not by its spelling.
    #[test]
    fn zdotdir_dotdot() {
        let fx = Fx::new("zdotdot");
        fx.release(ARM);
        let outside = fx.root.join("outside");
        fs::create_dir_all(outside.join("child")).unwrap();
        symlink(outside.join("child"), fx.home.join("link")).unwrap();
        let z = fx.home.join("link/..");
        let shown = "~/link/../.zshrc";
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1").env("ZDOTDIR", &z));
        not_edited(&fx, &o, shown, "it is outside your home folder");
        let (ok, text) = run_pty(zsh(&fx).env("NO_COLOR", "1").env("ZDOTDIR", &z), "\n");
        assert!(
            ok && text.contains(shown) && !text.contains("[Y/n]"),
            "{text}"
        );
        assert!(!outside.join(".zshrc").exists() && !rc(&fx).exists());
        assert_eq!(path_edit(&fx), "null");
    }

    /// Uninstall won't edit through a symlink, so neither does the installer.
    #[test]
    fn symlinked_rc() {
        let fx = Fx::new("rclink");
        fx.release(ARM);
        let target = fx.root.join("real zshrc");
        fs::write(&target, "").unwrap();
        symlink(&target, rc(&fx)).unwrap();
        not_edited(
            &fx,
            &run(zsh(&fx).env("NAV_MODIFY_PATH", "1")),
            "~/.zshrc",
            "it is a symlink",
        );
        let (ok, text) = run_pty(zsh(&fx).env("NO_COLOR", "1"), "\n");
        assert!(
            ok && text.contains("it is a symlink") && !text.contains("[Y/n]"),
            "{text}"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "");
        assert!(fs::symlink_metadata(rc(&fx))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    const NO_UNDO: &str = "navctl uninstall won't remove that line: it is a symlink";

    /// A symlinked startup file that already holds the block is not recorded:
    /// uninstall would refuse it.
    #[test]
    fn symlinked_rc_block() {
        let fx = Fx::new("rclinkblk");
        fx.release(ARM);
        let target = fx.root.join("real zshrc");
        fs::write(&target, block(&fx)).unwrap();
        symlink(&target, rc(&fx)).unwrap();
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1"));
        expect_ok(&o);
        let text = out(&o);
        assert!(
            text.contains("is already added to PATH in ~/.zshrc"),
            "{text}"
        );
        assert!(text.contains(NO_UNDO), "{text}");
        assert!(text.contains("Open a new terminal to start using navctl."));
        assert!(
            !text.contains("Add this line") && !text.contains("[Y/n]"),
            "{text}"
        );
        assert_eq!(path_edit(&fx), "null");
        let (ok, text) = run_pty(zsh(&fx).env("NO_COLOR", "1"), "\n");
        assert!(
            ok && text.contains(NO_UNDO) && !text.contains("[Y/n]"),
            "{text}"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), block(&fx));
        assert!(fs::symlink_metadata(rc(&fx))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    /// With edits off, an existing block is reported, not suggested again,
    /// and nothing is recorded.
    #[test]
    fn block_held_edits_off() {
        let fx = Fx::new("rcblkoff");
        fx.release(ARM);
        let target = fx.root.join("real zshrc");
        fs::write(&target, block(&fx)).unwrap();
        symlink(&target, rc(&fx)).unwrap();
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "0"));
        expect_ok(&o);
        assert!(out(&o).contains(NO_UNDO), "{}", out(&o));
        assert!(!out(&o).contains("Add this line"), "{}", out(&o));
        assert_eq!(path_edit(&fx), "null");
        assert_eq!(fs::read_to_string(&target).unwrap(), block(&fx));
        fs::remove_file(rc(&fx)).unwrap();
        fs::write(rc(&fx), block(&fx)).unwrap();
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "0"));
        expect_ok(&o);
        assert!(out(&o).contains("is already added to PATH in ~/.zshrc"));
        assert!(!out(&o).contains("won't remove") && !out(&o).contains("Add this line"));
        assert_eq!(path_edit(&fx), "null");
    }

    /// An owned startup file that already holds the block is recorded.
    #[test]
    fn existing_block_recorded() {
        let fx = Fx::new("rcblk");
        fx.release(ARM);
        fs::write(rc(&fx), block(&fx)).unwrap();
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1"));
        expect_ok(&o);
        assert!(out(&o).contains("is already added to PATH in ~/.zshrc"));
        assert!(!out(&o).contains("won't remove"), "{}", out(&o));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), block(&fx));
    }

    /// A recorded file later swapped for a symlink keeps its receipt entry,
    /// with no claim about what uninstall will do. Other uneditable files (a
    /// foreign-owned one needs root to set up) take the same branch.
    #[test]
    fn carried_edit_symlinked() {
        let fx = Fx::new("rccarry");
        fx.release(ARM);
        expect_ok(&run(zsh(&fx).env("NAV_MODIFY_PATH", "1")));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
        let target = fx.root.join("real zshrc");
        fs::write(&target, block(&fx)).unwrap();
        fs::remove_file(rc(&fx)).unwrap();
        symlink(&target, rc(&fx)).unwrap();
        for mode in ["1", "0"] {
            let o = run(zsh(&fx).env("NAV_MODIFY_PATH", mode));
            expect_ok(&o);
            let text = out(&o);
            assert!(
                text.contains("is already added to PATH in ~/.zshrc"),
                "{text}"
            );
            assert!(
                !text.contains("won't remove") && !text.contains("Add this line"),
                "{text}"
            );
            assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
        }
        assert_eq!(fs::read_to_string(&target).unwrap(), block(&fx));
    }

    /// An earlier edit of another file stays in the receipt when the current
    /// file can't be recorded, even once its block is gone (§13).
    #[test]
    fn gone_edit_carried() {
        let fx = Fx::new("rcgone");
        fx.release(ARM);
        expect_ok(&run(&mut bash(&fx)));
        assert_eq!(path_edit(&fx), rc_quoted(&bash_rc(&fx)));
        fs::remove_file(bash_rc(&fx)).unwrap();
        let target = fx.root.join("real zshrc");
        fs::write(&target, block(&fx)).unwrap();
        symlink(&target, rc(&fx)).unwrap();
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1"));
        expect_ok(&o);
        assert!(out(&o).contains(NO_UNDO), "{}", out(&o));
        assert_eq!(path_edit(&fx), rc_quoted(&bash_rc(&fx)));
        assert_eq!(fs::read_to_string(&target).unwrap(), block(&fx));
    }

    /// A FIFO or a directory as the startup file is refused, never appended to.
    #[test]
    fn fifo_rc() {
        let fx = Fx::new("rcfifo");
        fx.release(ARM);
        expect_ok(&run(Command::new("/usr/bin/mkfifo").arg(rc(&fx))));
        let (o, timed_out) = bounded(zsh(&fx).env("NAV_MODIFY_PATH", "1"));
        assert!(!timed_out, "installer hung on the FIFO");
        not_edited(&fx, &o, "~/.zshrc", "it isn't a regular file");
        fs::remove_file(rc(&fx)).unwrap();
        fs::create_dir(rc(&fx)).unwrap();
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1"));
        not_edited(&fx, &o, "~/.zshrc", "it isn't a regular file");
    }

    /// A folder whose name is the home's plus a trailing newline isn't the home.
    #[test]
    fn zdotdir_newline() {
        let fx = Fx::new("znl");
        fx.release(ARM);
        let twin = fx.root.join("h ome\n");
        fs::create_dir_all(&twin).unwrap();
        symlink(&twin, fx.home.join("link")).unwrap();
        let o = run(zsh(&fx)
            .env("NAV_MODIFY_PATH", "1")
            .env("ZDOTDIR", fx.home.join("link")));
        not_edited(&fx, &o, "~/link/.zshrc", "it is outside your home folder");
        assert!(!twin.join(".zshrc").exists());
    }

    /// A startup file owned by someone else is refused: a hard link to a
    /// root-owned file. Skipped unless the link is foreign-owned and can't be
    /// opened for writing, so the host's file can never be changed.
    #[test]
    fn foreign_rc() {
        use std::os::unix::fs::MetadataExt;
        let fx = Fx::new("rcowner");
        fx.release(ARM);
        if fs::hard_link("/private/etc/hosts", rc(&fx)).is_err() {
            return;
        }
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        let foreign = fs::metadata(rc(&fx)).unwrap().uid() != me;
        if !foreign || fs::OpenOptions::new().append(true).open(rc(&fx)).is_ok() {
            return;
        }
        let before = fs::read(rc(&fx)).unwrap();
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1"));
        not_edited(&fx, &o, "~/.zshrc", "it belongs to another user");
        assert_eq!(fs::read(rc(&fx)).unwrap(), before);
    }

    #[test]
    fn bash_profile() {
        let fx = Fx::new("bashrc");
        fx.release(ARM);
        expect_ok(&run(fx
            .cmd()
            .env("SHELL", "/bin/bash")
            .env("NAV_MODIFY_PATH", "1")));
        assert_eq!(
            fs::read_to_string(fx.home.join(".bash_profile")).unwrap(),
            block(&fx)
        );
    }

    /// Fish keeps the printed hint even with `NAV_MODIFY_PATH=1`.
    #[test]
    fn fish_hint() {
        let fx = Fx::new("fish");
        fx.release(ARM);
        let o = run(fx
            .cmd()
            .env("SHELL", "/usr/bin/fish")
            .env("NAV_MODIFY_PATH", "1"));
        expect_ok(&o);
        assert!(out(&o).contains("fish_add_path"), "{}", out(&o));
        assert_eq!(path_edit(&fx), "null");
        assert_eq!(fs::read_dir(&fx.home).unwrap().count(), 1, "only .local");
    }

    /// A read-only rc file falls back to the hint, exit 0.
    #[test]
    fn rc_unwritable() {
        let fx = Fx::new("rcfail");
        fx.release(ARM);
        fs::write(rc(&fx), "keep\n").unwrap();
        fs::set_permissions(rc(&fx), fs::Permissions::from_mode(0o444)).unwrap();
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "1"));
        expect_ok(&o);
        assert!(out(&o).contains("Couldn't change"), "{}", out(&o));
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), "keep\n");
    }

    #[test]
    fn newline_added() {
        let fx = Fx::new("nonl");
        fx.release(ARM);
        fs::write(rc(&fx), "export A=1").unwrap();
        expect_ok(&run(zsh(&fx).env("NAV_MODIFY_PATH", "1")));
        assert_eq!(
            fs::read_to_string(rc(&fx)).unwrap(),
            format!("export A=1\n{}", block(&fx))
        );
    }

    #[test]
    fn invalid_modify() {
        let fx = Fx::new("badmod");
        // No release on disk: the refusal must come before any download.
        let o = run(zsh(&fx).env("NAV_MODIFY_PATH", "yes"));
        expect_fail(&o, "NAV_MODIFY_PATH");
        assert_eq!(out(&o), "");
    }

    /// Answering the prompt on a terminal: n leaves the file alone, Enter edits.
    #[test]
    fn prompt_answers() {
        let fx = Fx::new("prompt");
        fx.release(ARM);
        let (ok, text) = run_pty(zsh(&fx).env("NO_COLOR", "1"), "n\n");
        assert!(ok, "{text}");
        assert!(text.contains("Add it to ~/.zshrc? [Y/n] n\n"), "{text}");
        assert!(text.contains("Add this line to ~/.zshrc:"), "{text}");
        assert!(!rc(&fx).exists());
        assert_eq!(path_edit(&fx), "null");

        let (ok, text) = run_pty(zsh(&fx).env("NO_COLOR", "1"), "\n");
        assert!(ok, "{text}");
        assert!(text.contains("Added "), "{text}");
        assert_eq!(fs::read_to_string(rc(&fx)).unwrap(), block(&fx));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
    }

    /// A startup file swapped for a symlink while the prompt is open is
    /// checked again after the answer, not appended to.
    #[test]
    fn rc_swapped_at_prompt() {
        let fx = Fx::new("rcswap");
        fx.release(ARM);
        fs::write(rc(&fx), "# mine\n").unwrap();
        let target = fx.root.join("real zshrc");
        fs::write(&target, "# target\n").unwrap();
        let (ok, text) = run_pty_with(zsh(&fx).env("NO_COLOR", "1"), "y\n", || {
            let link = fx.home.join("link");
            symlink(&target, &link).unwrap();
            fs::rename(&link, rc(&fx)).unwrap();
        });
        assert!(ok && text.contains("Installed navctl"), "{text}");
        assert!(text.contains("[Y/n] y\n"), "{text}");
        assert!(
            text.contains("Not changing ~/.zshrc automatically: it is a symlink"),
            "{text}"
        );
        assert!(!text.contains("Added "), "{text}");
        assert_eq!(fs::read_to_string(&target).unwrap(), "# target\n");
        assert_eq!(fs::read_link(rc(&fx)).unwrap(), target);
        assert_eq!(path_edit(&fx), "null");
    }

    const N1: &str = "0.99.0-nightly.20261230";
    const N2: &str = "0.99.0-nightly.20261230.2";
    const STABLE: &str = "0.98.0";

    /// Logs each call, then serves `list.json` for the release list
    /// (`drafts.json` if `.curlrc` applies), `$FAKE_LATEST` for the latest
    /// release and `rel` for downloads.
    const CURL: &str = r#"echo "$@" >> "$FAKE_CURL_LOG"
args=$*
list=drafts.json; [ "$1" != -q ] || list=list.json
o='' url=''
while [ $# -gt 0 ]; do
    case "$1" in -o) o=$2; shift ;; https://*) url=$1 ;; esac
    shift
done
case $url in
https://api.github.com/*)
    [ -z "${FAKE_API_EXIT:-}" ] || exit "$FAKE_API_EXIT"
    case $args in *" --connect-timeout 20 --max-time 60 "*) ;; *) exit 28 ;; esac
    cp "$FAKE_REL/$list" "$o" 2>/dev/null || exit 22 ;;
*/releases/latest) printf '%s' "$FAKE_LATEST" ;;
*) cp "$FAKE_REL/${url##*/}" "$o" 2>/dev/null || exit 22 ;;
esac"#;

    /// A fixture whose release list is `tags`, each with release notes that
    /// quote a higher tag.
    fn channel_fx(name: &str, tags: &[&str]) -> Fx {
        let fx = Fx::new(name);
        script(&fx.shims.join("curl"), CURL);
        fx.fake_release(tags.last().unwrap());
        list(&fx, &release_list(tags));
        fx
    }

    fn release_list(tags: &[&str]) -> String {
        let one = |t: &&str| {
            format!(
                r#"{{"tag_name":"v{t}","assets":[{{"name":"a"}}],"body":"x, \"tag_name\": \"v9.0.0\", ]}} y"}}"#
            )
        };
        format!("[{}]", tags.iter().map(one).collect::<Vec<_>>().join(","))
    }

    fn list(fx: &Fx, json: &str) {
        fs::write(fx.rel.join("list.json"), json).unwrap();
    }

    /// The installer looking releases up through the curl shim.
    fn online(fx: &Fx) -> Command {
        let mut c = fx.cmd();
        c.env_remove("NAV_VERSION")
            .env_remove("NAV_DOWNLOAD_BASE")
            .env("FAKE_REL", &fx.rel)
            .env("FAKE_CURL_LOG", fx.root.join("curl.log"))
            .env(
                "FAKE_LATEST",
                format!("https://github.com/x/y/releases/tag/v{STABLE}"),
            );
        c
    }

    fn curl_log(fx: &Fx) -> String {
        fs::read_to_string(fx.root.join("curl.log")).unwrap_or_default()
    }

    fn receipt_text(fx: &Fx) -> String {
        fs::read_to_string(fx.receipt()).unwrap()
    }

    fn assert_installed(fx: &Fx, version: &str, nightly: bool) {
        let v = run(Command::new(fx.installed()).arg("--version"));
        assert_eq!(out(&v), format!("navctl {version}\n"));
        let r = receipt_text(fx);
        assert!(r.contains(&format!("\"version\": \"{version}\"")), "{r}");
        let recorded = r.contains("\",\n  \"channel\": \"nightly\",\n  \"path_edit\": ");
        assert_eq!(recorded, nightly, "{r}");
        assert_eq!(r.contains("channel"), nightly, "{r}");
        fx.assert_clean();
    }

    fn join_nightly(fx: &Fx) {
        let o = run(online(fx).env("NAV_CHANNEL", "nightly"));
        expect_ok(&o);
    }

    /// `NAV_CHANNEL=nightly` installs the highest listed release and records
    /// the channel; a tag quoted in release notes doesn't count.
    #[test]
    fn nightly_joined() {
        let fx = channel_fx("ch-join", &[STABLE, N1, N2]);
        list(&fx, &release_list(&[N1, N2, STABLE, "0.99.0-beta.1"]));
        let o = run(online(&fx).env("NAV_CHANNEL", "nightly"));
        expect_ok(&o);
        assert!(
            out(&o).starts_with(&format!(
                "Installing navctl {N2} (nightly channel) for Apple silicon ({ARM})\n"
            )),
            "{}",
            out(&o)
        );
        assert_installed(&fx, N2, true);
    }

    /// A stable release above every nightly is what the channel offers, from
    /// a pretty-printed list too.
    #[test]
    fn nightly_takes_stable() {
        let fx = channel_fx("ch-stable", &[N1, "0.99.0"]);
        let pretty: serde_json::Value =
            serde_json::from_str(&release_list(&["0.99.0", N2])).unwrap();
        list(&fx, &serde_json::to_string_pretty(&pretty).unwrap());
        join_nightly(&fx);
        assert_installed(&fx, "0.99.0", true);
    }

    /// A rerun without `NAV_CHANNEL` stays on nightly and keeps `path_edit`,
    /// even if navctl itself was deleted.
    #[test]
    fn nightly_carried() {
        let fx = channel_fx("ch-carry", &[N1]);
        let mut c = online(&fx);
        c.env("NAV_CHANNEL", "nightly")
            .env("SHELL", "/bin/zsh")
            .env("NAV_MODIFY_PATH", "1");
        expect_ok(&run(&mut c));
        assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));

        fx.fake_release(N2);
        list(&fx, &release_list(&[N1, N2]));
        // An empty NAV_CHANNEL counts as unset, as the other variables do.
        expect_ok(&run(online(&fx).env("NAV_CHANNEL", "")));
        assert_installed(&fx, N2, true);

        for gone in [fx.installed(), fx.bin.clone()] {
            if gone.is_dir() {
                fs::remove_dir_all(gone).unwrap();
            } else {
                fs::remove_file(gone).unwrap();
            }
            fs::remove_file(fx.root.join("curl.log")).unwrap();
            expect_ok(&run(&mut online(&fx)));
            assert!(curl_log(&fx).contains("api.github.com"));
            assert_installed(&fx, N2, true);
            assert_eq!(path_edit(&fx), rc_quoted(&rc(&fx)));
        }
        // Other spellings of the missing directory name the same install.
        let link = fx.root.join("link");
        symlink(&fx.bin, &link).unwrap();
        for tail in [
            ".",
            "x/..",
            "x/.././y/z/../..",
            "sub/x/../..",
            "",
            "sub/x/../../../link",
            "../gone/../link",
            "deep/..",
        ] {
            fs::remove_dir_all(&fx.bin).unwrap();
            if tail.starts_with("deep") {
                // The shell takes `deep/..` as the link's parent, not its target's.
                fs::create_dir_all(fx.root.join("else/where")).unwrap();
                fs::create_dir_all(&fx.bin).unwrap();
                symlink(fx.root.join("else/where"), fx.bin.join("deep")).unwrap();
            } else if tail.starts_with("sub") || tail.ends_with("link") {
                fs::create_dir_all(fx.bin.join("sub")).unwrap();
            }
            let dir = format!("{}/{tail}", fx.bin.display());
            expect_ok(&run(online(&fx).env("NAV_INSTALL_DIR", &dir)));
            assert_installed(&fx, N2, true);
        }
    }

    /// `NAV_CHANNEL=stable` goes back to the latest release at once.
    #[test]
    fn nightly_left() {
        let fx = channel_fx("ch-leave", &[N1]);
        join_nightly(&fx);
        fx.fake_release(STABLE);
        let o = run(online(&fx).env("NAV_CHANNEL", "stable"));
        expect_ok(&o);
        assert!(
            out(&o).contains(&format!("Downgraded navctl {N1} -> {STABLE} in ")),
            "{}",
            out(&o)
        );
        assert_installed(&fx, STABLE, false);
        // It stays stable without the variable.
        expect_ok(&run(&mut online(&fx)));
        assert_installed(&fx, STABLE, false);
    }

    /// The channel recorded for one install path doesn't apply to another.
    #[test]
    fn other_path_stable() {
        let fx = channel_fx("ch-other", &[N1]);
        join_nightly(&fx);
        fx.fake_release(STABLE);
        let o = run(online(&fx).env("NAV_INSTALL_DIR", fx.root.join("other")));
        expect_ok(&o);
        assert!(!receipt_text(&fx).contains("channel"));
    }

    /// An unknown recorded channel is refused before any lookup unless
    /// `NAV_CHANNEL` decides; an explicit `"stable"` is known.
    #[test]
    fn unknown_channel() {
        let fx = channel_fx("ch-unknown", &[N1]);
        join_nightly(&fx);
        fs::remove_file(fx.root.join("curl.log")).unwrap();
        for bad in ["\"beta\"", "null", "5"] {
            let r = receipt_text(&fx).replace("\"nightly\",", &format!("{bad},"));
            fs::write(fx.receipt(), &r).unwrap();
            fs::create_dir_all(fx.bin.join("sub")).unwrap();
            let link = fx.root.join("link");
            let _ = symlink(&fx.bin, &link);
            let _ = fs::create_dir_all(fx.root.join("else/where"));
            symlink(fx.root.join("else/where"), fx.bin.join("deep")).unwrap();
            for long in ["in stall/sub/x/../..", "gone/../link", "in stall/deep/.."] {
                let dir = fx.root.join(long);
                let o = run(online(&fx).env("NAV_INSTALL_DIR", dir));
                expect_fail(&o, "names a channel this script doesn't know");
                assert_eq!(curl_log(&fx), "");
            }
            let o = run(&mut online(&fx));
            expect_fail(&o, "names a channel this script doesn't know");
            let again = format!(
                "NAV_INSTALL_DIR='{}' NAV_CHANNEL=stable sh",
                fx.bin.display()
            );
            assert!(err(&o).contains(&again), "{}", err(&o));
            assert_eq!(receipt_text(&fx), r);
            assert_eq!(curl_log(&fx), "");
            // With the directory deleted too, it isn't left behind.
            fs::remove_dir_all(&fx.bin).unwrap();
            let o = run(&mut online(&fx));
            expect_fail(&o, "names a channel this script doesn't know");
            assert_eq!(curl_log(&fx), "");
            assert!(!fx.bin.exists());
            join_nightly(&fx);
            assert_installed(&fx, N1, true);
            fs::remove_file(fx.root.join("curl.log")).unwrap();
        }
        let r = receipt_text(&fx).replace("\"nightly\",", "\"stable\",");
        fs::write(fx.receipt(), r).unwrap();
        fx.fake_release(STABLE);
        expect_ok(&run(&mut online(&fx)));
        assert_installed(&fx, STABLE, false);
    }

    /// A refused run removes every directory it made for a missing install
    /// dir, but nothing that was there before or holds a file.
    #[test]
    fn made_dirs_removed() {
        let fx = channel_fx("ch-made-dirs", &[N1]);
        join_nightly(&fx);
        fs::remove_file(fx.root.join("curl.log")).unwrap();
        let r = receipt_text(&fx);
        let (old, mkdir) = (fx.root.join("old"), fx.shims.join("mkdir"));
        let top = old.join("a");
        fs::create_dir(&old).unwrap();
        let refused = |tail: &str, why: &str| {
            let o = run(online(&fx)
                .env("NAV_INSTALL_DIR", format!("{}/{tail}", fx.root.display()))
                .env("NAV_VERSION", "bad"));
            expect_fail(&o, why);
            assert_eq!(receipt_text(&fx), r);
            assert_eq!(curl_log(&fx), "");
        };
        for tail in [
            "old/a",
            "old/a/b/bin",
            "old/a/b/bin/",
            "old//a//b/bin",
            "old/a/./b/bin",
        ] {
            refused(tail, "NAV_VERSION");
            assert!(!top.exists(), "{tail}");
            assert!(old.is_dir(), "{tail}");
        }
        // mkdir fails after making only the parents.
        script(&mkdir, r#"/bin/mkdir -p "$(dirname "$2")"; exit 1"#);
        refused("old/a/b/bin", "cannot create");
        assert!(!top.exists());
        assert!(old.is_dir());
        // Something else puts a file in a parent meanwhile.
        script(&mkdir, r#"/bin/mkdir "$@" && : >"$(dirname "$2")/theirs""#);
        refused("old/a/b/bin", "NAV_VERSION");
        assert!(!top.join("b/bin").exists());
        assert!(top.join("b/theirs").exists());
        fs::remove_dir_all(&top).unwrap();
        // A symlink in the path moves to a tree with the same empty directories.
        let (link, twin) = (fx.root.join("link"), fx.root.join("twin"));
        symlink(&old, &link).unwrap();
        fs::create_dir_all(twin.join("a/b/bin")).unwrap();
        script(
            &mkdir,
            &format!(
                r#"/bin/mkdir "$@" && ln -sfn '{}' '{}'"#,
                twin.display(),
                link.display()
            ),
        );
        refused("link/a/b/bin", "NAV_VERSION");
        assert!(!top.exists());
        assert!(twin.join("a/b/bin").is_dir());
        fs::remove_file(&mkdir).unwrap();
        // A parent whose real name ends in a newline isn't taken for its twin.
        let (odd, plain) = (fx.root.join("odd\n"), fx.root.join("odd"));
        fs::create_dir(&odd).unwrap();
        fs::create_dir_all(plain.join("a/b/bin")).unwrap();
        symlink(&odd, fx.root.join("odd-link")).unwrap();
        refused("odd-link/a/b/bin", "install path contains a control");
        assert!(!odd.join("a").exists());
        assert!(plain.join("a/b/bin").is_dir());

        // The symlink moves to an empty tree during the download.
        fx.fake_release(STABLE);
        let (empty, shasum) = (fx.root.join("empty"), fx.shims.join("shasum"));
        fs::create_dir(&empty).unwrap();
        fs::remove_file(&link).unwrap();
        symlink(&old, &link).unwrap();
        script(
            &shasum,
            &format!(
                r#"ln -sfn '{}' '{}'; exec /usr/bin/shasum "$@""#,
                empty.display(),
                link.display()
            ),
        );
        let o = run(online(&fx).env("NAV_INSTALL_DIR", link.join("a/b/bin")));
        expect_fail(&o, "changed while installing");
        assert!(out(&o).contains("Downloaded"), "{}", out(&o));
        assert!(!top.exists());
        assert!(!empty.join("a").exists());
        fs::remove_file(&shasum).unwrap();

        let dir = top.join("b/bin");
        expect_ok(&run(online(&fx).env("NAV_INSTALL_DIR", &dir)));
        assert!(dir.join("navctl").is_file());
    }

    /// A first install that fails at the copy removes the directories it made.
    #[test]
    fn first_dirs_removed() {
        let fx = Fx::new("first-dirs");
        fx.release(ARM);
        let old = fx.root.join("old");
        fs::create_dir(&old).unwrap();
        let cp = fx.shims.join("cp");
        script(&cp, "echo no space >&2; exit 1");
        let dir = old.join("a/b/bin");
        let install = || run(fx.cmd().env("NAV_INSTALL_DIR", &dir));
        let o = install();
        expect_fail(&o, "no space");
        assert!(out(&o).contains("Downloaded"), "{}", out(&o));
        assert!(!old.join("a").exists());
        assert!(old.is_dir());
        assert!(!fx.receipt().exists());
        fx.assert_clean();

        fs::remove_file(&cp).unwrap();
        expect_ok(&install());
        assert!(dir.join("navctl").is_file());
    }

    /// A refused run keeps an empty install dir that was already there, also
    /// when a missing part before `..` hides it from the first lookup.
    #[test]
    fn empty_dir_kept() {
        let fx = channel_fx("ch-empty-dir", &[N1]);
        join_nightly(&fx);
        fs::remove_file(fx.root.join("curl.log")).unwrap();
        fs::remove_file(fx.installed()).unwrap();
        fs::set_permissions(&fx.bin, fs::Permissions::from_mode(0o710)).unwrap();
        let id = || {
            let m = fs::metadata(&fx.bin).unwrap();
            (m.ino(), m.mode())
        };
        let (before, r) = (id(), receipt_text(&fx));
        for long in ["gone/../in stall", "in stall/gone/.."] {
            let dir = fx.root.join(long);
            assert!(!dir.exists());
            let o = run(online(&fx)
                .env("NAV_INSTALL_DIR", dir)
                .env("NAV_VERSION", "bad"));
            expect_fail(&o, "NAV_VERSION");
            assert_eq!(id(), before);
            assert_eq!(receipt_text(&fx), r);
            assert_eq!(curl_log(&fx), "");
        }
    }

    #[test]
    fn bad_channel() {
        let fx = channel_fx("ch-bad", &[N1]);
        for bad in ["beta", "Nightly", "nightly "] {
            let o = run(online(&fx).env("NAV_CHANNEL", bad));
            expect_fail(&o, "NAV_CHANNEL must be nightly or stable");
        }
        assert_eq!(curl_log(&fx), "");
        assert!(!fx.installed().exists());
    }

    /// A nightly pin needs the nightly channel; a stable pin keeps it.
    #[test]
    fn channel_pins() {
        let fx = channel_fx("ch-pin", &[N1]);
        let pin = |v: &str| {
            let mut c = online(&fx);
            c.env("NAV_VERSION", v);
            c
        };
        let o = run(&mut pin(N1));
        expect_fail(&o, "is a nightly build");
        assert!(err(&o).contains("NAV_CHANNEL=nightly"), "{}", err(&o));
        let big = "0.99.0-nightly.20261230.4294967296";
        expect_fail(
            &run(pin(big).env("NAV_CHANNEL", "nightly")),
            "NAV_VERSION must look like 1.2.3",
        );
        assert_eq!(curl_log(&fx), "");

        expect_ok(&run(pin(N1).env("NAV_CHANNEL", "nightly")));
        assert_installed(&fx, N1, true);
        fx.fake_release(STABLE);
        expect_ok(&run(&mut pin(STABLE)));
        assert_installed(&fx, STABLE, true);
        assert!(!curl_log(&fx).contains("api.github.com"));
    }

    /// Builds are compared up to navctl's limit; one above it is skipped.
    #[test]
    fn build_limit() {
        let max = "0.99.0-nightly.20261230.4294967295";
        let fx = channel_fx("ch-max", &[max]);
        let over = "0.99.0-nightly.20261230.4294967296";
        list(&fx, &release_list(&[over, N2, max]));
        join_nightly(&fx);
        assert_installed(&fx, max, true);
    }

    /// The list is asked for without `.curlrc`, whose login could show drafts.
    #[test]
    fn drafts_unseen() {
        let fx = channel_fx("ch-draft", &[N1]);
        fs::write(fx.rel.join("drafts.json"), release_list(&[N2, N1])).unwrap();
        join_nightly(&fx);
        assert_installed(&fx, N1, true);
    }

    /// Only a release's own `tag_name` counts, and a draft listed anyway is
    /// skipped; `draft` must be absent or false, as in navctl.
    #[test]
    fn list_fields() {
        let fx = channel_fx("ch-fields", &[N1]);
        let good = format!(r#"{{"tag_name":"v{N1}","draft":false}}"#);
        for other in [
            format!(r#"{{"tag_name":"v0.1.0","assets":[{{"tag_name":"v{N2}"}}]}}"#),
            format!(r#"{{"draft":true,"tag_name":"v{N2}"}}"#),
            format!(r#"{{"tag_name":"v{N2}","draft":null}}"#),
            format!(r#"{{"tag_name":"v{N2}","draft":0}}"#),
            format!(r#"{{"tag_name":"v{N2}","draft":"false"}}"#),
            r#"{"tag_name":null,"body":null}"#.to_string(),
            r#"{"tag_name":9}"#.to_string(),
            format!(r#"{{"tag_name":"v{N2}\n"}}"#),
            "7".to_string(),
        ] {
            for json in [format!("[{other},{good}]"), format!(" [{good},{other}] ")] {
                list(&fx, &json);
                join_nightly(&fx);
                assert_installed(&fx, N1, true);
            }
        }
    }

    /// On a terminal: joining, a rerun that stays, and a refusal.
    #[test]
    fn channel_on_tty() {
        let fx = channel_fx("ch-tty", &[N1]);
        let mut c = online(&fx);
        c.env("NAV_CHANNEL", "nightly").env("SHELL", "/bin/zsh");
        let (ok, text) = run_pty(&mut c, "n\n");
        assert!(ok, "{text}");
        assert!(
            text.contains(&format!("Installing navctl {N1} (nightly channel) for ")),
            "{text}"
        );
        let mut c = online(&fx);
        c.env("NAV_MODIFY_PATH", "0");
        let (ok, text) = run_pty(&mut c, "");
        assert!(ok, "{text}");
        assert!(text.contains(&format!("Reinstalled navctl {N1}")), "{text}");
        assert_installed(&fx, N1, true);

        fs::write(fx.installed(), "mine").unwrap();
        fs::remove_file(fx.receipt()).unwrap();
        let (ok, text) = run_pty(online(&fx).env("NAV_CHANNEL", "nightly"), "");
        assert!(!ok);
        assert!(
            text.contains("' NAV_FORCE=1 NAV_CHANNEL=nightly sh"),
            "{text}"
        );
    }

    /// A bad release list changes nothing and downloads nothing.
    #[test]
    fn bad_lists() {
        let fx = channel_fx("ch-lists", &[N1]);
        join_nightly(&fx);
        let (bin, receipt) = (fs::read(fx.installed()).unwrap(), receipt_text(&fx));
        let unread = "GitHub's release list could not be read";
        let none = "GitHub lists no release this script can install";
        let big = format!("[{}]", " ".repeat(5 * 1024 * 1024));
        let cut = format!(r#"[{{"tag_name":"v{N2}","assets":[]"#);
        let cut_text = format!(r#"[{{"tag_name":"v{N2}","body":"x ]}}]"#);
        let object = format!(r#"{{"tag_name":"v{N2}"}}"#);
        let draft = format!(r#"[{{"tag_name":"v{N2}","draft":true}}]"#);
        let twice = format!("[{object}][{object}]");
        let (comma, comment) = (format!("[{object},]"), format!("[{object}] // x"));
        fx.fake_release(N2);
        for (json, why) in [
            ("[]", none),
            (
                r#"[{"tag_name":"0.99.0"},{"tag_name":"v0.99.0-beta.1"},{}]"#,
                none,
            ),
            (&comma, unread),
            (&comment, unread),
            (&draft, none),
            (&twice, unread),
            (r#"<plist version="1.0"><array/></plist>"#, unread),
            ("", unread),
            (&object, unread),
            (&cut, unread),
            (&cut_text, unread),
            (&big, "GitHub's release list is too large"),
        ] {
            list(&fx, json);
            let _ = fs::remove_file(fx.root.join("curl.log"));
            let o = run(&mut online(&fx));
            expect_fail(&o, why);
            assert!(err(&o).contains("Nothing was changed."), "{}", err(&o));
            assert_eq!(curl_log(&fx).lines().count(), 1, "{}", curl_log(&fx));
        }
        let o = run(online(&fx).env("FAKE_API_EXIT", "63"));
        expect_fail(&o, "GitHub's release list is too large");
        // A deleted install directory isn't left behind by a failed lookup.
        let aside = fx.root.join("aside");
        fs::rename(&fx.bin, &aside).unwrap();
        expect_fail(
            &run(online(&fx).env("FAKE_API_EXIT", "6")),
            "could not look up",
        );
        assert!(!fx.bin.exists());
        fs::rename(&aside, &fx.bin).unwrap();
        fs::remove_file(fx.rel.join("list.json")).unwrap();
        expect_fail(
            &run(&mut online(&fx)),
            "could not look up releases on GitHub",
        );
        assert_eq!(fs::read(fx.installed()).unwrap(), bin);
        assert_eq!(receipt_text(&fx), receipt);
        fx.assert_clean();
    }

    /// The stable channel refuses a nightly from the latest-release redirect.
    #[test]
    fn redirect_nightly_refused() {
        let fx = channel_fx("ch-redirect", &[N1]);
        let url = format!("https://github.com/x/y/releases/tag/v{N1}");
        let o = run(online(&fx).env("FAKE_LATEST", url));
        expect_fail(&o, "unexpected latest-release URL");
        assert!(!fx.installed().exists());
    }

    /// The version decides the signer, on either channel, and the other
    /// signer's attestation doesn't pass.
    #[test]
    fn signer_by_version() {
        let fx = channel_fx("ch-signer", &[N1]);
        // Accepts only an attestation signed by $FAKE_SIGNED_BY.
        script(
            &fx.shims.join("gh"),
            r#"case "$1" in
--version) echo "gh version 2.102.0 (2026-01-01)";;
attestation) for a; do last=$a; done; case $last in */"$FAKE_SIGNED_BY") ;; *) exit 1;; esac;;
esac"#,
        );
        let nightly = "nightly.yml@refs/heads/staging";
        let stable = "release.yml@refs/heads/main";
        let go = |version: &str, signed_by: &str| {
            fx.fake_release(version);
            run(online(&fx)
                .env("NAV_CHANNEL", "nightly")
                .env("NAV_VERSION", version)
                .env("FAKE_SIGNED_BY", signed_by))
        };
        expect_ok(&go(N1, nightly));
        assert_installed(&fx, N1, true);
        expect_fail(&go(N2, stable), "could not verify the build attestation");
        expect_fail(
            &go(STABLE, nightly),
            "could not verify the build attestation",
        );
        assert_installed(&fx, N1, true);
        expect_ok(&go(STABLE, stable));
        assert_installed(&fx, STABLE, true);
    }

    /// A printed rerun command keeps an explicit channel and directory.
    #[test]
    fn hint_keeps_channel() {
        let fx = channel_fx("ch-hint", &[N1]);
        fs::create_dir_all(&fx.bin).unwrap();
        fs::write(fx.installed(), "mine").unwrap();
        let o = run(online(&fx).env("NAV_CHANNEL", "nightly"));
        expect_fail(&o, "' NAV_FORCE=1 NAV_CHANNEL=nightly sh");
        let o = run(&mut online(&fx));
        expect_fail(&o, "' NAV_FORCE=1 sh");
        // The default directory isn't spelled out.
        let default = fx.home.join(".local/bin");
        fs::create_dir_all(&default).unwrap();
        fs::write(default.join("navctl"), "mine").unwrap();
        let o = run(online(&fx).env_remove("NAV_INSTALL_DIR"));
        expect_fail(&o, "| NAV_FORCE=1 sh");
    }

    /// The version table navctl's parser is tested against, in each shell
    /// macOS can use as `/bin/sh`.
    #[test]
    fn versions_match_navctl() {
        let sh = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install.sh"));
        let sh = sh.unwrap();
        let lib = sh.strip_suffix("main \"$@\"\n").unwrap();
        let prog = format!(
            r#"{lib}
prev=
while read -r kind v; do
    case $kind in
    ok)
        valid_release "$v" || echo "refused $v"
        if [ -n "$prev" ]; then
            newer_release "$v" "$prev" || echo "$v not above $prev"
            if newer_release "$prev" "$v"; then echo "$prev above $v"; fi
        fi
        if newer_release "$v" "$v"; then echo "$v above itself"; fi
        prev=$v
        ;;
    bad | navctl) if valid_release "$v"; then echo "took $v"; fi ;;
    esac
done
echo "last $prev"
"#
        );
        let table = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/release_versions.txt");
        for shell in [
            &["/bin/sh"][..],
            &["/bin/dash"],
            &["/bin/bash", "--posix"],
            &["/bin/zsh", "--emulate", "sh"],
        ] {
            let o = run(Command::new(shell[0])
                .args(&shell[1..])
                .args(["-c", &prog])
                .stdin(fs::File::open(&table).unwrap()));
            assert_eq!(
                out(&o),
                "last 999999999999999999.0.0\n",
                "{shell:?}: {}",
                err(&o)
            );
        }
    }

    /// The whole nightly install works in every shell macOS can use as
    /// `/bin/sh`.
    #[test]
    fn nightly_in_shells() {
        let sh = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../install.sh");
        for (i, shell) in [
            &["/bin/dash"][..],
            &["/bin/bash", "--posix"],
            &["/bin/zsh", "--emulate", "sh"],
        ]
        .iter()
        .enumerate()
        {
            let fx = channel_fx(&format!("ch-sh{i}"), &[N1, N2]);
            let base = online(&fx);
            let mut c = Command::new(shell[0]);
            c.args(&shell[1..]).arg(&sh).env_clear();
            for (k, v) in base.get_envs() {
                if let Some(v) = v {
                    c.env(k, v);
                }
            }
            c.env("NAV_CHANNEL", "nightly");
            expect_ok(&run(&mut c));
            assert_installed(&fx, N2, true);
        }
    }
}
