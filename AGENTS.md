# Instructions for agents working in this repository

This file is for AI agents (Codex, Claude Code and others). Humans should read
`README.md`, `docs/README.md` (the documentation index) and `docs/design.md` instead.

## Source of truth

The living design document for NAV is split across several files, with
`docs/design.md` as the index:

| File | Sections |
|---|---|
| `docs/design.md` | front matter, document map, §1–§3 (philosophy, architecture, tech stack) |
| `docs/design/heuristics.md` | §5 (heuristics engine) |
| `docs/design/scanner.md` | §6–§8 (containers, verdict tiers, CLI surface) |
| `docs/design/platform.md` | §4, §9 (event sources, daemon comms & notification) |
| `docs/design/gaps-and-requirements.md` | §10–§11 (known gaps, cross-cutting requirements) |
| `docs/design/roadmap.md` | §12–§14 (phased roadmap, locked & open decisions) |
| `docs/design-changelog.md` | revision history (older entries archived in `docs/design-changelog/`) |

**Section numbers are global and stable** — `§5.2`, `§11.9`, etc. mean the
same thing regardless of which file holds them, and are still the form to
cite in code comments and commit messages. The `docs/design.md` map is the
lookup table.

The design is authoritative over architecture, naming, scope, and phasing
(§12). If a task conflicts with it, the doc wins — flag the conflict to the
user rather than silently diverging from it, and don't build ahead of the
current phase (e.g. don't start Phase 2 behavioral-pipeline work while
Phase 0a is still the active scope) without being asked to.

If a change you're making represents a real design decision (not just an
implementation detail), update the relevant design file in the same commit
and add a dated entry to the top of `docs/design-changelog.md`, matching
that file's existing changelog style (and bump the `**Status:**` version in
`docs/design.md`). Don't let the doc drift out of sync with the code.

## Comments

Comments are read far more often than they're written. Keep them short and
factual — people have to get through this stuff.

- A doc comment (`///` / `//!`) states **what** the item does, its
  **inputs**, its **output / errors**, and any **invariant the caller must
  respect**. That is usually 1–5 lines. It is not the place for design
  history, review anecdotes ("a bug found in review was…"), or a narration
  of how the body works.
- One crisp line for a genuine gotcha — a format quirk, an ordering
  constraint, a footgun — earns its place. A paragraph on the same gotcha
  does not.
- Rationale lives in the design doc, not the source. Cite the section
  (`§6.2`) at most; don't transcribe it.
- Inline `//` comments explain a non-obvious *why*, not a restatement of the
  next line. If a block needs prose to follow, try renaming/restructuring
  first.
- Delete redundant doc comments (`/// The name.` above `fn name()`).

## File layout

All code follows these; `cargo xtask arch` checks the dependency rules.

- **Tests live in their own file.** A module's unit tests go in
  `<mod>/tests.rs`, declared with `#[cfg(test)] mod tests;`, not in an
  inline `mod tests { ... }` block (precedent: `formats/xar/oracle_tests.rs`).
- **A module with child files lives in `<mod>/mod.rs`**, never as
  `<mod>.rs` beside a `<mod>/` directory — even when the only child is
  `tests.rs`.
- **New `nav-core/src/` modules go in a group.** File-format parsers and
  decoders go in `formats/`, scan-pipeline code in `engine/`; only `model`,
  `rules/`, and `test_support` stay at the crate root.
- **`nav-core/src/rules/` holds only `mod.rs`, `helpers/`, and one
  directory per rule family.** A family is `<family>/mod.rs`, one
  `<rule_id>.rs` (or `<rule_id>/`) per rule (`foo-bar` → `foo_bar.rs`), and
  `tests.rs`.
  Code used by one rule stays in its file; code shared within a family
  goes in the family's `mod.rs`, or in a file beside it named by job when
  `mod.rs` gets large (e.g. `package/distribution.rs`). A rule whose file
  also holds a separate non-rule job (a tokeniser, decoder or detector)
  may become `<rule_id>/mod.rs`, with the rule in `mod.rs` and each job in
  a child file named by job. A family of bundle-level rules
  (`rules/bundle/`, §5.8) has no per-file `Rule`: one file per rule id,
  with `findings()` in `mod.rs`, driven by `engine::target`.
- **Code used by more than one family is a helper** in `rules/helpers/`,
  one file per responsibility. Rules import helpers, never another
  family's `mod.rs` or rule files. To run another family's rules, add or
  use a named ruleset in `rules/mod.rs`.
- **Dependencies follow §2.1.** `formats/` uses only `model`; rules and
  helpers use the rule API (`engine::context`, `engine::evaluate`,
  `engine::process`), never `engine::scan` or the rest of `engine/`; the
  engine reaches rules only through `rules/mod.rs` (bundle rules via
  `rules::bundle`), and only `engine::scan`'s entry points pick a ruleset.
  `cargo xtask arch` enforces this (known exceptions, with reasons, are in
  its allowlist). It also rejects root and `rules/mod.rs` globs, naming
  `crate::rules` itself, root paths lib.rs doesn't re-export, `#[path]`
  (written plainly; #626), `include!`, bundle rules outside
  `engine::target`, and rule-API helper use beyond `ScanContext`'s cache
  fields.
- **Helpers find evidence, families judge it.** A matcher several families
  read, or one run by a pass several families read (the shared text pass),
  goes in `rules/helpers/` with its result type; weights, rule ids
  and signals stay in the family.

## Commit discipline

This is the main thing this file exists to say: **commit small, and commit
on functional boundaries.**

- **One logical change per commit.** A new rule, a bug fix, a refactor, a
  doc update — each is its own commit. Don't bundle "add rule X" with
  "also reformat unrelated file Y" or "also bump a dependency."
- **Every commit should leave the repo in a working state** — it builds,
  and `cargo test --workspace` passes on that commit, not just at the tip
  of the branch. Don't split a change into a commit that lands broken code
  and a later commit that fixes it.
- **Commit messages explain what and why, not just what.** Reference the
  relevant design doc section (`§5.2`, `§11.1`, etc.) when the change
  implements or touches something the doc specifies. Look at `git log` for
  the tone/format already in use.
- **Don't mix refactors with behavior changes.** If you need to reshape
  code to make a feature easy to add, do the reshape as its own
  no-behavior-change commit first, then add the feature on top.
- Generated/build artifacts (`target/`) are already gitignored — don't
  force-add them. `Cargo.lock` **is** tracked (this workspace ships
  binaries) — commit it when it changes.

## Versioning

One workspace version (`[workspace.package] version` in `Cargo.toml`),
pre-1.0 SemVer (§13): bump the **minor** when a batch adds something (a
rule, format, command or option), changes detection or scoring (even as a
fix), or gives an existing contract a new meaning; the **patch** when it only
fixes or corrects, even when a fix changes visible behaviour (the release
notes then name it, with old and new behaviour). The minor is not
tied to the roadmap phase. Bump in its own commit, with `Cargo.lock` and
the README status line, rather than letting merged work pile up unversioned.
This is separate from `docs/design.md`'s `**Status:**` doc revision.

## Before every commit

Run, in order, and fix everything before committing — this is exactly what
CI (`.github/workflows/ci.yml`) checks, so a failure here is a failure
there:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask arch
```

The `navctl` disk-image tests (`tests/cli/scan_disk_image.rs`) skip locally
unless `NAV_DISK_IMAGE_TESTS=1` is set; CI always runs them. Set it when
you touch disk-image mounting or walking.

`crates/nav-core/fuzz` is a separate nightly workspace that those commands
skip; if you touch it, also run `cargo fmt` and
`cargo +nightly clippy --all-targets -- -D warnings` inside it (CI does).

`.githooks/pre-commit` runs the same checks on every commit once enabled
(`git config core.hooksPath .githooks`; worktrees share it). Don't bypass
it with `--no-verify` — fix the failure instead.

## Adding or changing a heuristic rule in `nav-core`

- A rule reports `Ok(None)` when it ran and found nothing, `Ok(Some(signal))`
  when it matched, and `Err(RuleOutcome::NotApplicable)` when it genuinely
  couldn't be evaluated (wrong platform, unreadable file). Never fold
  "couldn't check" into "checked and it's clean" — see design doc §10/§11.8.
- Rule `id()` strings are part of the public surface (scripts, the FP
  harness, and eventually `navctl rules test --json` consumers key off
  them) — treat renaming one as a breaking change, not a free-form edit.
- A single generic signal must not alone be able to push a verdict to
  high severity (§5.1's invariant, enforced today in `engine::evaluate`'s
  `classify()`) — keep new high-weight rules narrowly scoped and specific,
  or make sure they only contribute alongside another category.
- Add at least one fixture in a kind group under
  `crates/nav-core/fixtures/benign/` or `fixtures/suspicious/` (e.g.
  `suspicious/dropper/`; a group is an extensionless directory, a bundle
  like `Foo.app` is one fixture) that exercises the new rule, in the same
  commit.
  `crates/nav-core/tests/fp_harness.rs` picks up new fixtures automatically
  — no code changes needed, but a rule with zero fixture coverage is an
  untested rule.
- Before calling a score-moving change merge-ready, run
  `cargo xtask corpus compare` (real-machine benign corpus vs `origin/main`)
  and put the summary in the PR. Exit 2 means a file's recommendation or
  completeness got worse, a file went missing, or navctl failed on a
  chunk (named in `diff.txt`) — explain or fix it
  (exit 1 is the tool itself failing).

## Scope discipline

Don't add daemon/socket/root/FDA/network-capture code paths as a side
effect of an unrelated task — that's Phase 0b+ and depends on feasibility
spikes described in `docs/design/roadmap.md` §12 that haven't happened yet. If a
task seems to require it, say so and check with the user before building
it, rather than assuming it's now in scope.
