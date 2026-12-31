# Using NAV

How to install, run and interpret `navctl`, the NAV command-line tool. For
what the findings mean, see [detection.md](detection.md). For working on NAV
itself, see [development.md](development.md).

`navctl scan` and `navctl rules test` run entirely as your own user. They need
no background service, no root and no special macOS permissions. NAV does not
run the software it inspects; it may call macOS verification utilities such as
`codesign` to assess signatures.

## Install

NAV supports macOS 26 and later. Older versions may work, but they are
untested and unsupported.

The install script downloads a released `navctl`, verifies it and
puts it in `~/.local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/yatt-ze/Not-An-Anti-Virus/main/install.sh | sh
```

### Install environment variables

Set these on the `sh` side of the pipe, where the script runs:

| Variable | Effect |
| --- | --- |
| `NAV_VERSION=X.Y.Z` | Install that version (no leading `v`) instead of the latest release. On the nightly channel it can also name a nightly build |
| `NAV_CHANNEL=nightly` | Follow the nightly channel, now and in later updates |
| `NAV_CHANNEL=stable` | Go back to the latest stable release, even if it is older |
| `NAV_INSTALL_DIR` | Install directory (default `$HOME/.local/bin`) |
| `NAV_FORCE=1` | Replace a `navctl` the script did not install |
| `NAV_MODIFY_PATH=1` | Add the install directory to `PATH` without asking |
| `NAV_MODIFY_PATH=0` | Never edit shell startup files |
| `NO_COLOR` | Disable colour in the script's output |

```sh
curl -fsSL https://raw.githubusercontent.com/yatt-ze/Not-An-Anti-Virus/main/install.sh | NAV_VERSION=0.23.0 sh
```

Without `NAV_CHANNEL`, a rerun keeps the channel of the `navctl` it replaces.

The script never needs root. If the install directory is not on your `PATH`,
it asks before adding it to `~/.zshrc` (or `~/.bash_profile` for bash), and
only when run in a terminal; otherwise it prints the line to add yourself.
The unset default of `NAV_MODIFY_PATH` is that ask-when-interactive behaviour.
It makes one such edit per install: if an earlier install already edited a
different startup file, it prints the line for the new one instead, so
`navctl uninstall` can still remove the first. An install directory whose
path contains a colon can't go on `PATH`, so the script prints the full
path to run `navctl` by instead. It also leaves a startup file alone if
`navctl uninstall` couldn't undo the edit (a symlink, a non-regular file, or
a `ZDOTDIR` outside your home folder) and prints the line instead.

### Build from source

You need Rust 1.88 or newer. macOS is the target platform. NAV also builds and
runs on Linux, but the macOS-only checks (code signing, notarization, the
quarantine attribute) are skipped there, so results are marked incomplete.

```sh
git clone https://github.com/yatt-ze/Not-An-Anti-Virus.git
cd Not-An-Anti-Virus
cargo install --locked --path crates/navctl
```

This puts `navctl` in `~/.cargo/bin`. A Homebrew tap is planned, not available.

### Update and uninstall

- `navctl update` installs the latest release with the same checks. It runs
  only when you run it; NAV never checks for updates on its own. It only works
  for a `navctl` the install script installed.
- `navctl update --check` reports whether a newer release exists; with
  `--json` it prints `current`, `latest`, `update_available` and `channel`.
- `navctl update --nightly` follows the nightly channel: the newest build of
  `staging` (published daily), or a newer release or candidate if there is
  one. NAV remembers the choice, so a plain `navctl update` stays on it. If
  nothing on the channel is newer, only the choice changes and the installed
  version stays. `navctl update --stable` goes back to stable releases; it
  never downgrades, and when you are on a newer nightly it prints the install
  command that goes back at once (`NAV_CHANNEL=stable`). The two options
  can't be combined. With `--check` they report on that channel. Nightly builds get less testing than
  releases and may break.
- `navctl uninstall` removes `navctl`, its install record, and the `PATH` line
  the script added (when nothing else is in that directory). If the `navd`
  service is installed, it removes that first, which needs
  `sudo navctl uninstall`.

## Commands

| Command | What it does |
| --- | --- |
| `navctl scan <PATH>` | One verdict for a file, folder, `.app` bundle or disk image |
| `navctl rules test <PATH>` | The signal-by-signal evidence behind that verdict |
| `navctl rules list` | The active ruleset: each rule id and its category |
| `navctl update [--check] [--nightly \| --stable]` | Update `navctl`, on the stable or nightly channel |
| `navctl uninstall` | Remove `navctl` (and `navd`, if installed) |
| `navctl service install \| uninstall \| status` | Manage the `navd` LaunchDaemon (see below) |

`navctl --help` also accepts other subcommands (such as `status`,
`quarantine` and `allowlist`) that belong to the planned daemon-backed
surface. They are not implemented: each says so and does nothing else.

### The `navd` service is a stub

`navctl service install` installs `navd` as a root LaunchDaemon. Today `navd`
only stays alive so its install and permission behaviour can be tested. It
does not scan, monitor, notify or quarantine anything. Automatic scanning of
new downloads, persistence watching, network monitoring, Notification Center
alerts and opt-in quarantine are planned, not built (§12 in
[design/roadmap.md](design/roadmap.md)). You do not need `navd` to use `scan`.

## Scanning

```sh
# One file
navctl scan ./some-binary

# A folder (top level only), then with subfolders
navctl scan ./some-dir
navctl scan ./some-dir --recursive

# A .app bundle: one verdict for the whole bundle
navctl scan ~/Downloads/Example.app

# A disk image
navctl scan ~/Downloads/Example.dmg

# The full breakdown of what fired and why
navctl rules test ~/Downloads/Example.app
```

`navctl scan` and `navctl rules test` take the same target options.

| Option | Effect |
| --- | --- |
| `--recursive` | Also scan subfolders of a folder. A `.app` is always scanned whole |
| `--json` | Machine-readable output (see below) |
| `--verbose` | `scan` only. Also list files with minor signals or no findings (folders), or every member (bundles and images) |
| `--no-mount` | Treat disk images as plain files instead of mounting them |
| `--max-images <N>` | Most disk images one folder or bundle scan mounts, one at a time (default 16) |
| `--max-files <N>` | Most files one folder or bundle scan looks at |
| `--max-total-bytes <BYTES>` | Most bytes one folder or bundle scan reads, counting unpacked archive contents. The first file is always scanned |

A folder without `--recursive` covers its top-level files only. A `.app`
bundle is scanned as one unit: NAV finds the main executable, scores every
file inside, and gives the bundle the verdict of the worst one.

ZIP files (documents such as `.docx` included) are read in memory and their
members scanned. Installer packages (`.pkg`) are inspected without running
their scripts or payloads.

### Disk images

`navctl` copies the image to a private scratch directory, mounts the copy
read-only and `nobrowse`, scans its volumes and detaches it. It does not run anything on the
image. A folder scan mounts up to 16 images, one at a time (`--max-images`).
With `--no-mount`, or when an image cannot be mounted, the image is reported
as not fully checked and never as clean.

### Scan budgets

`--max-files` and `--max-total-bytes` cap how much one folder or bundle scan
covers (§11.12). When a budget is reached, the scan says so and the result
counts as incomplete.

## Reading the result

The first line is the verdict: **High risk**, **Suspicious**, **Not fully
checked**, **No action, minor signals** or **No findings**. A folder scan
groups files by verdict.

```console
$ navctl rules test crates/nav-core/fixtures/suspicious/packed/packed_payload.sh
Suspicious  crates/nav-core/fixtures/suspicious/packed/packed_payload.sh
  Score 34 - completeness Complete

   +19  suspicious-strings
        decoded payload piped to a shell
        references osascript (AppleScript/JXA interpreter)
        pipes output into sh
   +15  high-entropy-content
        binary data embedded in a script/text file (entropy: 7.9 bits/byte over 4369 bytes)
```

See [detection.md](detection.md) for what the score, recommendation and
completeness mean.

### Exit codes

Exit codes report whether the scan finished as well as what it found, so a
script can tell "checked, clean" from "could not check" (§8, §11.8):

| Code | Meaning |
| --- | --- |
| `0` | Nothing flagged, scan complete |
| `1` | Suspicious (`notify`) |
| `2` | High risk (`notify + suggest quarantine`) |
| `3` | Nothing flagged, but the scan was incomplete |
| `4` | Operational error (bad arguments, missing path, and so on) |

A finding outranks incompleteness: a flagged file exits `1` or `2` even when
part of the scan came up short. Only an unflagged scan that is incomplete
exits `3`, never `0`. Incomplete means a check could not run, a file could not
be read, a budget was reached, a folder was unreadable, or an image was not
mounted. For a folder scan, exit status follows the worst file.

### JSON output

`--json` carries the same facts as the text output plus `"schema_version"`
(currently `2`); check it before parsing further. `scan --json` prints one
object per file (keys include `path`, `score`, `recommendation`,
`completeness`, `confidence`, `coverage_gaps`, `signals`), then a summary
object, the only one with a top-level `"kind"` key. The summary carries
`files`, `coverage_complete`, `budget_limits`, `unreadable` and
`images_mounted`. `rules test --json` prints one pretty-printed document, with a `results` list
for a folder, bundle or image.

Rule ids such as `suspicious-strings` identify the signals. Consumers should
tolerate ids they do not recognise, as the ruleset evolves.
