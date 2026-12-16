# Understanding detection

How NAV analyses software and how to read what it reports. For the commands,
see [usage.md](usage.md). Design rationale is in
[design/heuristics.md](design/heuristics.md) (§5); this page describes what the
current scanner does.

NAV is a static scanner. It reads a file and applies rules to how it is built.
It does not run the software, match virus signatures or watch behaviour (the
behavioural parts of the design are not built; §12 in
[design/roadmap.md](design/roadmap.md)).

## Signals, score and recommendation

Each rule that matches adds one **signal**: a rule id, a category, a weight
and a description of what it found. A file's **score** is the sum of its
signal weights. A few signals have weight 0 or a negative weight (for
example, a valid notarization is -3), so the score can be lowered as well as
raised.

Every signal carries one of these categories (shown in `--json` as
`static-suspicion`, `provenance-concern`, `trust-reduction`, `informational`):

| Category | Meaning |
| --- | --- |
| `static-suspicion` | What the file's content or structure does or contains |
| `provenance-concern` | Where it came from: signing and packaging evidence |
| `trust-reduction` | Evidence that a trust claim is broken, such as a revoked certificate |
| `informational` | Context, not suspicion. Never counts as a category for the high rule |

### Thresholds

| Recommendation | When |
| --- | --- |
| `no action` | Score below 15 |
| `notify` | Score 15 or more |
| `notify + suggest quarantine` | Score 45 or more, with signals from at least two different non-informational categories |

A score of 45 or more from one category stays at `notify`: no run of
same-category evidence reaches the top tier alone (§5.1). The thresholds live
in `crates/nav-core/src/model/mod.rs` and the rule in `classify()` in
`engine::evaluate`.

These labels describe the response NAV recommends. They are not actions. In
the current CLI, `notify` sends no notification and "suggest quarantine"
quarantines nothing; NAV never blocks, deletes or moves a file.

### Signal weights

`navctl rules list` prints each rule id and category but not weights. The
weights below come from each rule's implementation. Where a weight depends on
the evidence, the range is shown and the rule is marked conditional.

| Rule | Category | Weight |
| --- | --- | --- |
| `suspicious-strings` | static | Conditional. 15 each for download piped to a shell, decoded payload piped to a shell, and `osascript` download; 10 each for TCC database access and uploading local data. Name markers add 2 each, up to 5. In a Mach-O the patterns are capped at 14, and on comment lines or in documentation at 9 combined, so they alone cannot reach `notify` |
| `high-entropy-content` | static | Conditional: 15 for packed `__TEXT`, a writable and executable or oversized payload region, or a raw binary blob in a script; 8 for a large base64 payload; 5 for a binary-container blob; 4 for a moderately high-entropy `__TEXT` or a payload region with only one oddity |
| `credential-phish` | static | 15 |
| `credential-stores` | static | 10 |
| `quarantine-strip-exec` | static | Conditional: 15 when the fetched file is run with no arguments, 10 with arguments |
| `terminal-kill` | static | 5 |
| `launchd-persistence-plist` | static | Conditional: sum of findings (8 RunAtLoad with KeepAlive, 12 unusual program location, 12 inline fetch-and-run script, 6 `StartInterval` under 5 minutes, 8 repeated key with differing values, 10 plist staged inside an `.app` or on a mounted volume), capped at 30 |
| `installer-script-suspicious` | static | Conditional: sum of findings across installer scripts and Distribution JavaScript (a shell launch alone is 8), capped at 20 |
| `macho-loader-anomaly` | static | Conditional: 15 for a load path in a writable or transient location, 5 for another user's home path, 10 for `DYLD_INSERT_LIBRARIES`, and per risky entitlement 10 (18 on ad-hoc-signed code; signed entitlements combine to at most 10). Capped at 30 |
| `zip-member-suspicious` | static | Conditional: member findings summed, capped at 20 |
| `bundle-load-from-resources` | static | 6 (bundle level, per member) |
| `unsigned-binary` | provenance | 4 |
| `adhoc-signed-binary` | provenance | 3 (a hand-applied ad-hoc signature; the linker's default ad-hoc signature scores nothing) |
| `unanchored-signing-identity` | provenance | 5 |
| `invalid-code-signature` | provenance | 5 |
| `signed-not-notarized` | provenance | 2 |
| `unsigned-installer-package` | provenance | 6 |
| `zip-member-unsigned` | provenance | Conditional: 4 for an unsigned member, 3 for a hand-applied ad-hoc signature |
| `disk-image-root-executable` | provenance | Conditional: 10 when signed, 15 when ad-hoc signed, unsigned or unreadable |
| `bundle-signer-mismatch` | provenance | Conditional: 4, or 6 when the main executable has no real identity, plus 2 if it also lacks the hardened runtime the rest of the app has. Bundle signals add at most 8 per member |
| `revoked-code-signature` | trust-reduction | 15 |
| `notarized-binary` | informational | -3 |
| `quarantine-xattr-present`, `uninspected-container` | informational | 0 |

Weights are tuned to keep false positives low rather than to maximise
detection (§1, §11.1). They change between releases; do not hard-code them.
Corroboration-only signals, such as a base64 payload or a signed entitlement,
are deliberately too small to reach `notify` alone.

## What each family looks at

- **Code signing.** Unsigned, ad-hoc, invalid, revoked, not chained to an
  Apple anchor, or signed-but-not-notarized code, weighed in context. Notarization is a
  contributing negative signal, not an automatic pass.
- **Mach-O structure.** Library and rpath load paths into writable or
  transient places, `DYLD_INSERT_LIBRARIES`, risky entitlements such as
  disabled library validation (weighted higher on ad-hoc-signed code), and
  oddly shaped or high-entropy segments.
- **Obfuscation.** High-entropy regions where readable text or code is
  expected, judged by where they appear rather than one whole-file number.
- **Scripts and text.** Download-and-pipe-to-shell, decoded payloads run by an
  interpreter, `osascript` fetching code, Keychain and browser-store access,
  password prompts, quarantine stripping.
- **Persistence.** LaunchAgent and LaunchDaemon plists with staging-location
  programs, inline downloaders, or beacon-like intervals.
- **Installers and archives.** `.pkg` structure, signature, Distribution
  scripts and install scripts; ZIP members and disk images, scanned without
  running anything inside them.
- **App bundles.** A main executable signed by a different team from the rest
  of the app, or loading code from `Resources`.

A signal is evidence, not proof. Most of them also occur in legitimate
software. High scores need several independent pieces of evidence.

## Threat score and scan completeness

These are separate. The score says how suspicious what was read looks.
**Completeness** says whether everything could be read and checked:

- `Complete`: every applicable check ran.
- `Partial`: some checks could not run or part of the target was not covered,
  such as the macOS-only checks on Linux, a truncated archive, or a reached
  scan budget.
- `Indeterminate`: the file could not be read at all.

Each result also carries a `confidence` (`high`, `medium`, `low`) derived from
completeness and how many rules ran, and a list of `coverage_gaps`.

**An incomplete scan with no findings is not a clean result.** It is shown as
**Not fully checked** and exits `3`, never `0` (§8, §11.8). The unchecked part
might hold anything. A flagged file is still reported as flagged however
incomplete the scan, and only the unflagged, incomplete case becomes
"not checked". For folders, bundles and images, the summary lists what was
skipped: an exhausted budget, unreadable folders, unmounted images, links not
followed.

## False positives, misses and limits

- NAV is tuned against false positives, so it will miss things. A file that
  scores below 15 is not certified safe.
- Legitimate software can reach `notify`, because on disk it can look the
  same as what NAV targets: an ad-hoc-signed app requesting the entitlements
  that disable library validation is also how a code-injection loader is
  built. The benign survey set that probes this is described in §11.1b.
- NAV analyses the static file. Anything that only shows when the code runs,
  is fetched later, or is hidden in unparsed formats is invisible to it.
  Containers it cannot open are reported as not inspected.
- Obfuscation can lower a score. Treat a clean result on an unfamiliar file
  as "NAV found nothing", not "this is safe".
- It does not scan memory, network traffic or running processes, and has no
  signature or reputation database. Known gaps are listed in §10.
- Keep macOS's own protections (Gatekeeper, XProtect) on. NAV adds
  information. It is not protection.

To report a false positive or a missed detection, see the README.
