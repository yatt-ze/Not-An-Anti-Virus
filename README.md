# NAV — Not an Anti-Virus

[![CI](https://github.com/yatt-ze/Not-An-Anti-Virus/actions/workflows/ci.yml/badge.svg)](https://github.com/yatt-ze/Not-An-Anti-Virus/actions/workflows/ci.yml) ![Status: early development](https://img.shields.io/badge/status-early%20development-orange) ![Platform: macOS](https://img.shields.io/badge/platform-macOS-lightgrey) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

NAV is a static security scanner for macOS, built for people who want to understand what software is doing before they run it.

It takes a closer look at applications, binaries, scripts and installers, identifying characteristics commonly associated with malicious software. Rather than treating unfamiliar software as inherently suspicious, NAV explains what it finds and why it matters.

It is a second set of eyes, not a decision-maker.

## Example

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

Every result has a threat score, the signals behind it, and a completeness
status. A file NAV could not fully check is reported as **Not fully
checked**, never as clean.

## What it looks at

Code signing and notarization, Mach-O load paths and entitlements,
high-entropy and obfuscated content, shell and AppleScript droppers,
LaunchAgent and LaunchDaemon plists, `.pkg` installers, ZIP archives, `.app`
bundles and disk images. Disk images are mounted read-only for inspection.
See [what NAV detects](docs/detection.md).

## What it does not do

- It does not block, delete or quarantine anything. "Notify" and "suggest
  quarantine" are recommendations in the output.
- It does not run the software it inspects, though it calls macOS tools such
  as `codesign` to check signatures.
- It is not protection. Keep Gatekeeper and XProtect on.
- It uses no signatures and does not watch running software, so it can miss
  malware. Legitimate software can also reach "Notify": unusual does not mean
  malicious.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/yatt-ze/Not-An-Anti-Virus/main/install.sh | sh
```

This installs `navctl` into `~/.local/bin` without root. To build from
source, update or uninstall, see [usage](docs/usage.md).

```sh
navctl scan ~/Downloads/Example.app        # one verdict for a bundle
navctl scan ./some-dir --recursive         # a folder
navctl rules test ./some-binary --json     # full evidence, for scripts
```

Exit codes: `0` clean, `1` suspicious, `2` high risk, `3` not fully checked,
`4` error.

## Status

NAV is in **early development** (v0.26.0). `navctl scan` and `navctl rules
test` work and run as your own user. `navd`, the background service, is only a
stub: automatic scanning of downloads, persistence and network monitoring, and
notifications are planned, not built.

## Reporting problems

If NAV flags something legitimate or misses something, please
[open an issue](https://github.com/yatt-ze/Not-An-Anti-Virus/issues/new) with
the output of `navctl rules test <file> --json` and where the file came from.
Never attach live malware; share its SHA-256 hash. Report vulnerabilities in
NAV itself privately: see [SECURITY.md](SECURITY.md).

## Documentation

[Docs index](docs/README.md) · [Usage](docs/usage.md) ·
[Detection](docs/detection.md) · [Development](docs/development.md) ·
[Design](docs/design.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
