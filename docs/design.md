# NAV ("Not an Anti-Virus") — System Design Document

**Status:** Living document, v1.142
**Purpose:** Reference for all future design/planning conversations on this project. Update this doc as decisions change rather than re-deriving them from scratch.
**Naming:** Project is called **NAV** — "Not an Anti-Virus." Deliberately undersells itself: positioned as a heuristic behavioral monitor, not a signature-based antivirus product, consistent with the honest-coverage-gaps stance in §10. Binaries: `navctl` (CLI), `navtop` (TUI, phase 2). Daemon: `navd`. Per-user notification agent: `navnotify` (background-only, no window — see §9.2). Socket: `/var/run/navd.sock`. Config: `~/.config/navctl/config.toml` (user), `/etc/navd/config.toml` (daemon).
**"No GUI app" clarified:** the constraint is no *openable* application (nothing with a Dock icon/window the user launches, like a Safari-style app). A background-only per-user LaunchAgent with no UI beyond posting to Notification Center is acceptable — this is how `navnotify` is designed (§9.2).

## Document map

This design doc is split across several files. Section numbers are **global and
stable** — `§5.2`, `§11.9`, etc. mean the same thing regardless of which file
they now live in, and remain the form to cite in code comments and commit
messages.

| File | Sections | Contents |
|---|---|---|
| `docs/design.md` (this file) | §1–§3 | Philosophy, architecture, tech-stack decision |
| [`docs/design/heuristics.md`](design/heuristics.md) | §5 | Heuristics engine |
| [`docs/design/scanner.md`](design/scanner.md) | §6–§8 | Container handling, verdict tiers, CLI surface |
| [`docs/design/platform.md`](design/platform.md) | §4, §9 | Event sources, daemon communication & notification delivery |
| [`docs/design/gaps-and-requirements.md`](design/gaps-and-requirements.md) | §10–§11 | Out-of-scope / known gaps, cross-cutting requirements (§11.13: privilege separation) |
| [`docs/design/roadmap.md`](design/roadmap.md) | §12–§14 | Phased roadmap, locked decisions, open decisions |
| [`docs/design/config-candidates.md`](design/config-candidates.md) | — | Inventory of values that could become config options (Phase 3), by risk class |
| [`docs/design-changelog.md`](design-changelog.md) | — | Revision history (recent; older entries in [`docs/design-changelog/`](design-changelog/)) |

---

## 1. Project Philosophy

- **Heuristics-first, not signature-first.** No reliance on a virus definition feed. Detection is based on static file analysis and behavioral monitoring, not known-hash/signature matching.
- **Alert-only, non-blocking by default.** The product does not silently quarantine or block execution. It treats the user as an adult: it observes, scores, and alerts — action is opt-in.
- **Non-invasive.** No proactive mounting, extracting, or opening of containers (DMG, ZIP, PKG) the user hasn't already opened or explicitly asked the tool to inspect.
- **Low false-positive rate is the primary success metric** — more important than raw detection rate. Every threshold/weight decision should be biased toward this.
- **CLI/TUI-first**, weighted toward technical users. Scriptable, transparent, no black-box verdicts. No *openable* GUI app (no Dock icon/window) — confirmed viable now that Network Extension, which would have forced a host `.app` bundle, is no longer part of the design. A background-only per-user notification agent with no window (`navnotify`, §9.2) is in scope under this definition; a launchable application is not.
- **Primary threat focus:** commodity macOS malware (adware, trojanized installers) and infostealers (Atomic Stealer–class: Keychain/browser/crypto-wallet theft, AppleScript-based). APT-grade/fileless detection is explicitly out of scope for v1.
- **Behavioral coverage is honestly best-effort.** Without ESF or BSM, process exec/fork attribution relies on NSWorkspace (GUI-only) and polling (lossy for short-lived processes). This is a deliberate tradeoff for a smaller privilege footprint and no Apple entitlement dependency — not an oversight. See §10.

---

## 2. High-Level Architecture

```
┌─────────────────────────────────────────────────────────┐
│                  Unprivileged Clients                   │
│         navctl (CLI) / navtop (TUI, phase 2)            │
│         links `nav-core` directly for on-demand scans   │
└───────────────────────┬─────────────────────────────────┘
                        │ Unix domain socket (JSON-RPC-ish) — status, events tail,
                        │ quarantine actions, config, and daemon-mediated scan history
┌───────────────────────┴──────────────────────────────────────┐
│               Privileged Broker `navd` (root)                │
│         parses no file content; links no file parser         │
│                                                              │
│  Event Sources → Correlator → Queue → Opener (owner's uid)   │
│  → Verdict Cache → Notification/Alert Layer → Quarantine     │
│  Manager (opt-in action only)                                │
└───────────────┬──────────────────────────────▲───────────────┘
    read-only fd + job id            fixed-schema verdict
┌───────────────▼──────────────────────────────┴───────────────┐
│     Scan Worker (unprivileged, sandboxed)                    │
│     links `nav-core`: static analysis of one descriptor      │
└──────────────────────────────────────────────────────────────┘
```

**The scoring/heuristics engine is a shared library (`nav-core`), not logic exclusive to `navd`.** Both `navd` and `navctl` link against it. This matters architecturally, not just for code reuse: it's what lets `navctl scan`/`navctl rules test` run a full static analysis of a file the invoking user already has read access to **without `navd` installed or running at all** — no root, no socket, no daemon dependency. `navd` does not run the engine itself. For automatic write-time scanning, anything under FDA-gated paths reached by an event, and anything else that needs privilege, `navd` is a broker: it parses no file content, opens each object with the credentials of the user who owns the watched location, and passes a read-only descriptor to an unprivileged, sandboxed scan worker (its uid is open, §14; §11.13, threat model §7). The worker links `nav-core` and returns a fixed-schema verdict, which the broker validates. The worker's interface is the same whoever feeds it, so a per-user agent can feed it instead of a root broker (§14). If `navd` happens to be running when an on-demand `navctl` scan completes, the verdict may be pushed to the daemon's log for unified history in `navctl events tail`; the push is non-blocking, never required for the scan to succeed, and recorded as client-submitted, never used for a cache hit, notification or action (§9.1). Three tiers: the broker hosts the monitoring pipeline (event sources, correlation, notification, quarantine); the worker scans one descriptor at a time; the CLI/TUI client can invoke the engine standalone for anything on-demand, and otherwise talks to the broker over a local socket for state only it owns (live event stream, quarantine state, config). **Invariant: `navd` never scans, mounts, reads or reports on a path a client names.** On-demand scans of a named path are `navctl`'s job, as the invoking user. No GUI app, no host App Extension bundle — pure CLI/daemon distribution.


### 2.1 `nav-core` module layering

Dependencies inside `nav-core` point one way. Each layer may use the layers listed above it, and nothing below:

| Layer | Holds | May also use |
|---|---|---|
| `model` | result and signal types, score thresholds | — |
| `formats/` | parsers, decoders, format probes, `ByteSource`, the per-parse `ShareBudget` | — |
| Rule API (`engine::context`, `engine::evaluate`, `engine::process`) | `ScanContext`, symlink-safe opening and listing beneath a held root (`ScanRoot`, used by the rest of the engine too), the `Rule` trait and `RuleOutcome`, running a given ruleset over one context, `classify()`, bounded system-tool runs | `rules::helpers` types, only as `ScanContext` caches |
| `rules::helpers` | code shared by more than one family, including shared matchers and the evidence types they produce | — |
| Rule families | rule-specific detection: what evidence means, weights, ids, signals | another family only through a named ruleset in `rules/mod.rs` |
| `rules/mod.rs` | the named rulesets, rule ids, and the `rules::bundle` entry points | its families |
| Rest of `engine/` | target traversal, the target-wide `ScanBudget`, orchestration, presentation | `rules/mod.rs`'s surface only |

- **One composition root.** Only `engine::scan`'s entry points pick a ruleset (`default_ruleset`). The rest of the engine takes `&[Box<dyn Rule>]`, so it doesn't know which rules NAV ships. Presentation may key on rule ids through `rules/mod.rs`.
- **Rules compose through named rulesets**, not by calling another family's rule. A rule that scans embedded content (a package member, a ZIP member) runs a named ruleset (`embedded_content_ruleset`, a package-member ruleset) through the rule API's runner, never through `engine::scan` or a concrete rule's `evaluate()`.
- **`ScanContext` caches** may hold derived evidence that more than one rule reads (string hits, ZIP inspection, the shared stream), as types from `rules::helpers`. That is the one upward edge, and it holds types only: the context never calls rule code. Single-rule state stays in the rule.
- **Helpers find evidence; families decide what it means.** A matcher used by more than one family (the shared text pass, string hits) lives in `rules::helpers` with its result type. Weights, rule ids, signal construction and verdict decisions stay in the families: helpers are not a second rule framework.
- **`engine::process`** is the rule API's way to run a platform tool (`codesign`, `spctl`): fixed argument lists, timeouts, bounded output, errors reported as gaps (§11.8). Rules and helpers may use it; it is not a general shell.
- **Bundle-level rules** (`rules::bundle`, signals judged across a bundle's members, §5.8) are a rule family like any other, reached through `rules/mod.rs`. `engine::target` drives them and applies their findings; it owns none of their definitions, weights or detection logic.
- Limits a parser needs come in as arguments, or live with that parser. Formats don't read engine constants.
- `cargo xtask arch` enforces this table in CI; its allowlist, with a reason per entry, lives in the xtask.

---

## 3. Tech Stack Decision

- **Rust** for the daemon core, CLI (`clap`), TUI (`ratatui`), and Mach-O/xar parsing.
  - Rationale: memory safety matters because Mach-O/xar/archive parsing is attacker-controlled input; strong CLI/TUI ecosystem; good fit for a performance-sensitive always-on daemon.
  - **Bounds-check every read, and separately bound the total output.** Memory safety and per-read bounds checking stop out-of-bounds access, not resource exhaustion — a parser where every individual read is in range can still be driven to allocate orders of magnitude more than its input. Two ways this showed up in `nav_core::formats::plist` (both found in review, both fixed): a text scanner that failed to advance past what it had already consumed went quadratic in time *and* output on a plain run of `&` characters, and a format that addresses objects by reference let a small file describe a DAG that re-materializes a shared object once per path reaching it. So a depth ceiling and a node-count ceiling are not a memory ceiling; parsers here carry an explicit cumulative byte budget as well, and their fuzz targets assert it. Note also that neither shape is reachable by mutating a valid-file seed corpus, so fuzzing alone will not find them — seed both deliberately.
- **No parsing of attacker-controlled input at uid 0, Apple's tools included** (threat model §7). Root `navd` reads no file content. `nav-core`, the Security.framework shim and the `codesign`/`spctl` calls run in the unprivileged sandboxed worker (§11.13), so a bug in any of them is a worker compromise, not a root one.
- **No third-party code on the attacker-controlled-input path.** Narrower than "no dependencies" and stronger than "few": `nav-core` links `serde` and `navctl` links `clap` without concern, but nothing that parses a file NAV was *pointed at* comes from outside this repo. `formats/macho/`, `formats/plist/`, `formats/inflate/` and `formats/bzip2/` are all hand-written for that reason. The thing being protected is the panic contract: the rule here is that hostile input yields `Err`, never a panic, and a third-party parser can only promise that by convention — under a root daemon (Phase 0b+) a panic reachable from a malformed `.pkg` is a denial of service, and wrapping a foreign state machine in `catch_unwind` is a worse shape than not having one. Two smaller benefits follow: the output budget above belongs to the decoder itself rather than being bolted onto a foreign stream from outside, and fuzzing (§11.9) spends its cycles on our code rather than on a library the ecosystem has already covered exhaustively. The tradeoff accepted in exchange is that a bug in our own decoder means a *coverage gap* — a legitimate file we fail to read and honestly report as unreadable per §10/§11.8 — rather than a memory-safety issue, which is why each such parser ships with a differential corpus checked against a reference implementation.
- **`nav-core`**: the heuristics/scoring engine (§5) lives in its own Rust crate, not inside the `navd` binary — see §2 for why. `navctl` and the scan worker (§11.13) link `nav-core`; the root `navd` broker does not; `navtop` will link it too. This is a build-organization decision as much as a runtime one: it keeps the engine testable and runnable in isolation (important for Phase 0a's corpus/CI harness, §12) without needing a daemon, root, or a socket connection to exercise it.
- **Thin Swift/Obj-C shim** only where required to call macOS frameworks with poor/no Rust bindings (Security.framework code-signing checks, NSWorkspace, DiskArbitration if needed). Code that touches file content, such as the code-signing checks, runs in the scan worker, not the root broker (§11.13). FFI bridge between Rust core and Swift shim.
- Avoid building the heuristics core in Swift — keep untrusted-input parsing in Rust.
- **Platforms.** NAV is a macOS product. It supports macOS 26 and later, the oldest version the release build and its smoke test run on. Older versions are unsupported and untested but not blocked: nothing sets a deployment target, and the installer doesn't check the version. `nav-core` builds on Unix only today: macOS, plus Linux for CI and contributors (#170). On Linux the macOS-only rules report `NotApplicable`, so nothing scanned there is `Complete`. Making `nav-core` portable is an open decision (§14): Linux first-class first, perhaps Windows later. Keep new code free of needless platform assumptions, so that door stays open.
