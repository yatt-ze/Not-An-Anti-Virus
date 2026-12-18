# Developing NAV

For contributors. Using NAV is covered in [usage.md](usage.md). Agents working
in the repository should also follow [`AGENTS.md`](../AGENTS.md), which holds the
commit, comment and file-layout rules.

## Repository layout

A Cargo workspace (Rust 1.88 or newer):

| Crate | What it is |
| --- | --- |
| `crates/nav-core` | The scoring engine. A plain library: no privilege, no I/O beyond reading the file it is handed. Every parser and heuristic lives here. |
| `crates/navctl` | The command-line tool. `scan` and `rules test` run in-process against `nav-core`. |
| `crates/navd` | The privileged background service. Currently a stub (see [usage.md](usage.md)). |
| `crates/nav-service` | Install layout for `navd` (LaunchDaemon plist, file manifest), shared by `navctl service` and `xtask`. |
| `crates/navnotify` | The per-user notifier. Not implemented. |
| `crates/xtask` | Dev tooling: architecture check, corpus comparison, malware and benign benchmarks, install/uninstall checks. |

Inside `nav-core`, `formats/` holds file-format parsers, `engine/` the scan
pipeline, and `rules/` one directory per rule family. `cargo xtask arch` checks
the dependency rules in §2.1.

## Checks

These must pass before a commit. CI runs the same ones on Linux and macOS:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask arch
```

To run them on every commit:

```sh
git config core.hooksPath .githooks
```

The `navctl` disk-image tests skip locally unless `NAV_DISK_IMAGE_TESTS=1` is
set; CI always runs them. Set it when you touch disk-image mounting.

Rule changes have extra requirements (rule ids are public, a generic signal
must not reach high severity alone, every rule needs a fixture): see
[`AGENTS.md`](../AGENTS.md).

## Test samples and the FP harness

`crates/nav-core/tests/fp_harness.rs` scans every fixture under
`crates/nav-core/fixtures/` on each test run. It fails if a change pushes a
benign sample over the alert threshold or makes scoring nondeterministic.
Fixtures live in kind groups, under `fixtures/benign/` and
`fixtures/suspicious/` (for example `suspicious/dropper/`; a group is an
extensionless directory, and a bundle such as `Foo.app` is one fixture). Drop
a file or `.app` directory into a group; no code change is needed. Parser test
vectors live apart, in `fixtures/formats/<module>/`. See §11.1.

## Checking against real software

Before merging a change that can move scores, compare it against real
software on your machine:

```sh
cargo xtask corpus compare            # or pass your own roots
```

This builds `origin/main` and your working tree, scans a set of system and
application folders with both (after one discarded warm-up pass), and exits
`2` if any file's recommendation or completeness got worse, a file went
missing, or `navctl` failed on a chunk (named in `diff.txt`). Exit `1` means
the tool itself failed. `cargo xtask corpus scan` and `cargo xtask corpus
diff` run the two halves separately. A failed chunk's output is left out of
the scan file, so check both scans' exit codes when diffing by hand.

## Malware and benign benchmarks

Maintainers can run a benchmark against real macOS malware samples
(`cargo xtask malware vm`) and a benign survey set (`cargo xtask benign vm survey`).
Samples are only ever fetched and scanned inside a throwaway macOS VM, never
on the host, and contributing never needs either. Details are in §11.1a and
§11.1b of
[`design/gaps-and-requirements.md`](design/gaps-and-requirements.md).

## Fuzzing and parser testing

The `nav-core` parsers (Mach-O, xar and `.pkg`, cpio, ZIP, PNG, property
lists, DER entitlements, DEFLATE, bzip2) have libFuzzer targets under
`crates/nav-core/fuzz/fuzz_targets/`. It is a separate workspace that needs a
nightly toolchain and `cargo install cargo-fuzz`:

```sh
cd crates/nav-core
cargo +nightly fuzz run parse_macho
```

If you change the fuzz workspace, also run `cargo fmt` and
`cargo +nightly clippy --all-targets -- -D warnings` inside it. Fixed parser
cases belong in `fixtures/formats/<module>/` as regression vectors.

## Design documentation

[`design.md`](design.md) is the index to the design, split by section number
(§1–§14), with the revision history in
[`design-changelog.md`](design-changelog.md). The design is authoritative over
architecture, naming, scope and phasing; real design decisions update it in
the same commit. Implementation plans are in [`plans/`](plans/) and review
records in [`reviews/`](reviews/).
