# Config candidates

Inventory of values that could become `navctl config` / `config.toml` options in Phase 3 (§12). Listing an item here is not a decision to make it configurable. Snapshot of staging on 2026-12-13 (v0.26.0 plus the layout refactor, #496–#499); line numbers drift, so check the source.

## Classes

Each item has one class, by what changing it puts at risk.

| Class | Meaning | Examples |
|---|---|---|
| **Boundary** (security boundary) | Must not be freely user-overridable; changing it can hand an attacker code execution, root writes or a TCC grant | Executable paths, service paths and permissions, the socket |
| **Detection** (detection integrity) | Changing it can let a malicious file evade detection or change its verdict | Verdict thresholds, rule weights, pattern tables, detection heuristics' bounds |
| **Resource** (resource protection) | Changing it affects resource exhaustion and scan completeness (§11.12); raising it lets a hostile input cost more, lowering it makes more scans `Partial` | Archive limits, read caps, timeouts |
| **Privacy** | Changing it changes what NAV records or sends off the device | Cloud lookups, process arguments in logs, log retention |
| **Operational** (operational preference) | Changing it affects convenience or performance only | Output defaults, polling interval, display caps |

## Scan limits

| Option | Value | Location | Controls | Class |
|---|---|---|---|---|
| ScanBudget.max_files | 50,000 | nav-core/src/engine/target/budget.rs:34 | Files scored per target (`--max-files` overrides) | Resource |
| ScanBudget.max_total_bytes | 4 GiB | nav-core/src/engine/target/budget.rs:35 | Bytes read plus bytes decompressed from containers across one target (`--max-total-bytes` overrides) | Resource |
| ScanBudget.max_depth | 64 | nav-core/src/engine/target/budget.rs:36 | Directory recursion depth | Resource |
| ScanBudget.max_entries | 1,000,000 | nav-core/src/engine/target/budget.rs:37 | Directory entries examined | Resource |
| MAX_CONTENT_BYTES | 8 MiB | nav-core/src/engine/context/mod.rs:28 | Per-file prefix read | Resource |
| MAX_RANGE_READ | 16 MiB | nav-core/src/formats/source.rs:7 | Largest single `read_at` | Resource |
| STREAM_CHUNK | 1 MiB | nav-core/src/engine/context/mod.rs:31 | Streamed-read window | Operational |
| MAX_STREAM_BYTES | 512 MiB | nav-core/src/engine/context/mod.rs:34 | Largest file streamed past the prefix | Resource |
| MAX_CAPTURE | 1 MiB/stream | nav-core/src/engine/process/mod.rs:14 | Child-process output kept | Resource |
| MAX_INFO_PLIST_BYTES | 1 MiB | nav-core/src/engine/bundle/mod.rs:20 | Info.plist read cap | Resource |
| MAX_RPATH_LOOKUPS | 4096 | nav-core/src/rules/bundle/mod.rs:28 | `@rpath/` expansions checked per bundle member; past it the load check is a gap | Resource |
| plist MAX_DEPTH / MAX_NODES / MAX_DATA_BYTES / MAX_TOTAL_BYTES | 32 / 100,000 / 4 MiB / 16 MiB | nav-core/src/formats/plist/mod.rs:11-21 | Plist parse bounds | Resource |
| DER entitlements MAX_DEPTH / MAX_NODES | 16 / 4096 | nav-core/src/formats/der_entitlements/mod.rs:14-16 | DER entitlements parse bounds | Resource |
| MAX_SIZEOFCMDS | 2 MiB | nav-core/src/formats/macho/mod.rs:128 | Load-command bytes | Resource |
| MAX_SIGNATURE_BYTES | 16 MiB | nav-core/src/formats/macho/mod.rs:130 | Code signature region (bounds entitlements blobs read from it; one read inside held load-command bytes is bounded by those) | Resource |
| MAX_RANGED_BYTES | 64 MiB | nav-core/src/formats/macho/mod.rs:133 | Total ranged reads per file | Resource |
| MAX_FAT_ARCHES | 1024 | nav-core/src/formats/macho/mod.rs:122 | Fat slices; source comment: don't lower | Resource |
| MAX_NSECTS / MAX_SECTIONS_PER_IMAGE / MAX_SEGMENTS | 4096 / 4096 / 1024 | nav-core/src/formats/macho/mod.rs:94-98 | Mach-O structure counts | Resource |
| MAX_DYLIBS / MAX_RPATHS / MAX_DYLD_ENVIRONMENT / MAX_LC_STR_BYTES / MAX_CS_BLOBS | 4096 / 256 / 256 / 4096 B / 256 | nav-core/src/formats/macho/mod.rs:113-117 | Mach-O list bounds | Resource |
| MAX_DYLD_ENV_PATHS | 1024 | nav-core/src/rules/macho/macho_loader_anomaly.rs:331 | `LC_DYLD_ENVIRONMENT` path elements judged per image | Resource |
| MAX_ALTERNATE_CODEDIRECTORIES | 5 | nav-core/src/formats/macho/mod.rs:72 | Alternate CDs examined | Resource |
| MAX_PAYLOAD_REGIONS | 4096 | nav-core/src/rules/helpers/macho_ranges.rs:16 | Payload regions measured | Resource |
| PNG MAX_CHUNKS | 65,536 | nav-core/src/formats/png/mod.rs:12 | PNG chunks walked before the file is treated as malformed | Resource |
| XML MAX_ENTITY_BODY | 32 | nav-core/src/formats/xml/mod.rs:11 | Entity-body lookahead (keeps text with bare `&`s linear) | Resource |
| CUT_LINE_BUDGET | 64 MiB | nav-core/src/rules/helpers/text_scan/mod.rs:152 | Bytes the cut-line pass scans for a zip (its nested zips share a second one) | Resource |
| CUT_LINE_MAX | 4096 B | nav-core/src/rules/helpers/text_scan/suspicious_strings/mod.rs:181 | Bytes the cut-line pass reads on each side of a span edge | Resource |
| MAX_EFI_MOUNTS | 1 | navctl/src/diskimage/mount.rs:30 | EFI slices mounted per image; each costs up to a diskutil timeout | Resource |
| ARCHIVE_MAX / SUMS_MAX | 256 MiB / 1 MiB | navctl/src/update/fetch.rs:14, 15 | `navctl update` download caps (release archive, checksums) | Resource |

## Detection heuristics' bounds

| Option | Value | Location | Controls | Class |
|---|---|---|---|---|
| MIN_SAMPLE_BYTES | 256 B | nav-core/src/formats/textclass/mod.rs:7 | Smallest sample classified as text or binary | Detection |
| PAYLOAD_MIN_BYTES | 64 KiB | nav-core/src/rules/helpers/macho_ranges.rs:13 | Smallest payload region | Detection |
| WINDOW_BLOCK_BYTES | 32 KiB | nav-core/src/rules/helpers/entropy/mod.rs:6 | Entropy window block | Detection |
| MIN_BASE64_RUN | 1024 chars | nav-core/src/rules/entropy/high_entropy_content/mod.rs:61 | Shortest base64 payload run | Detection |
| MIN_DECODED_BYTES | 768 B | nav-core/src/rules/entropy/high_entropy_content/mod.rs:65 | Shortest decoded run measured | Detection |
| MIN_WRAPPED_LINE_LEN / MIN_FREEFORM_LINE_LEN | 16 / 48 | nav-core/src/rules/entropy/high_entropy_content/mod.rs:71, 77 | Wrap-merge line widths | Detection |
| PEM_LOOKBACK_LINES / MAX_PEM_LINE_BYTES / MAX_MIME_LOOKBACK / CARRIER_MAGIC_PREFIX_BYTES | 8 / 1024 B / 64 B / 8 B | nav-core/src/rules/entropy/high_entropy_content/carrier.rs:5-61 | Entropy exemption lookbacks | Detection |
| PATTERN_SPAN | 4096 B | nav-core/src/rules/helpers/text_scan/suspicious_strings/mod.rs:93 | Span of a multi-token pattern | Detection |
| CONTEXT_LOOKBACK | 64 B | nav-core/src/rules/helpers/text_scan/suspicious_strings/mod.rs:97 | Pattern context lookback | Detection |
| MAX_WALK_BACK / MAX_ASSIGNMENTS / MAX_PIPE_TOKENS / MAX_FORM_ARG | 256 B / 16 / 64 / 256 B | nav-core/src/rules/helpers/text_scan/suspicious_strings/shell.rs:51, 52, 179, 278 | Shell-command parsing bounds | Detection |
| Quarantine-strip chain bounds: MAX_COMMANDS / MAX_COMMAND_BYTES / MAX_DEPTH / MAX_TRACKED / MAX_ENTRY / MAX_VARS / MAX_VAR_NAME / MAX_VAR_VALUE / MAX_EXPANDED / MAX_FAN_BYTES | 50,000 / 16 KiB / 3 / 256 / 1024 B / 256 / 64 B / 1024 B / 4096 B / 8 MiB | nav-core/src/rules/helpers/text_scan/quarantine_strip_exec/mod.rs:22-45, rules/helpers/text_scan/quarantine_strip_exec/mod.rs:47, 49, 51 | How much shell the download, strip and run chain follows: commands per window, `sh -c` nesting, tracked paths and variables | Detection |
| MAX_PREFIXES / MAX_CANDIDATES / MAX_VARIANTS / MAX_COMBOS / MAX_MKTEMP_SPAN / MAX_MKTEMP | 8 / 4 / 8 / 16 / 512 B / 64 | nav-core/src/rules/helpers/text_scan/quarantine_strip_exec/mod.rs:34, 38, 40, 42, 211, 213 | Wrapper peeling, variable-fan-out and `mktemp` substitution bounds in the same chain | Detection |
| credential-phish MAX_BLANKS / MAX_ECHO_BODY / MAX_SUDO_TOKENS / MAX_TOKEN | 16 / 40 / 4 / 32 | nav-core/src/rules/helpers/text_scan/credential_phish.rs:82, 84, 86, 87 | Phish-trait match widths | Detection |
| terminal-kill MAX_BLANKS / MAX_OPTIONS / MAX_OPTION_LEN | 16 / 2 / 8 | nav-core/src/rules/helpers/text_scan/terminal_kill/mod.rs:5, 7, 9 | `killall`/`pkill Terminal` match widths | Detection |
| PHISH_MIN_GROUPS | 2 | nav-core/src/rules/text/mod.rs:10 | Target groups a file must name besides a phish trait | Detection |
| credential-stores MIN_GROUPS | 3 | nav-core/src/rules/text/credential_stores.rs:12 | Credential-store groups a file must name | Detection |
| MIN_SIBLINGS | 3 | nav-core/src/rules/bundle/mod.rs:33 | Sibling members needed before a hardened-runtime gap counts | Detection |
| SYSTEM_PREFIXES | `/system/`, `/usr/lib/`, `/library/` | nav-core/src/rules/macho/macho_loader_anomaly.rs:499 | Load paths exempt from loader-anomaly | Detection |

## Containers

| Option | Value | Location | Controls | Class |
|---|---|---|---|---|
| XarLimits.max_toc_bytes | 8 MiB | nav-core/src/formats/xar/mod.rs:62 | Inflated TOC size | Resource |
| MAX_HEADER_LEN | 1024 B | nav-core/src/formats/xar/mod.rs:38 | Largest header length a xar may declare | Resource |
| PATH_BYTES_PER_TOC_BYTE | 2 | nav-core/src/formats/xar/mod.rs:166 | Resolved entry paths per byte of the TOC cap | Resource |
| MAX_NS_DECLARATIONS | 256 | nav-core/src/formats/xar/toc.rs:451 | TOC namespace declarations in scope at once | Resource |
| XarLimits.max_entries | 10,000 | nav-core/src/formats/xar/mod.rs:63 | TOC `<file>` nodes | Resource |
| XarLimits.max_depth | 4 | nav-core/src/formats/xar/mod.rs:64 | TOC nesting | Resource |
| XarLimits.max_entry_bytes | 4 MiB | nav-core/src/formats/xar/mod.rs:65 | One heap entry decoded; per-script scan cap | Resource |
| XarLimits.max_read_back_bytes | 256 MiB | nav-core/src/formats/xar/mod.rs:66 | Read-back budget per archive | Resource |
| HELD_ENTRY_MULTIPLE | 4 | nav-core/src/formats/xar/entry.rs:403 | Nested gzip hold = 4 × entry cap | Resource |
| SCANNED_ENTRY_MULTIPLE | 4 | nav-core/src/rules/package/scripts.rs:128 | Scripts text scanned per entry | Resource |
| ZipLimits.max_entries | 10,000 | nav-core/src/formats/zip/mod.rs:93 | Headers across views and nesting | Resource |
| ZipLimits.max_depth | 4 | nav-core/src/formats/zip/mod.rs:94 | Zip nesting | Resource |
| ZipLimits.max_member_bytes | 8 MiB | nav-core/src/formats/zip/mod.rs:95 | Decoded bytes per member | Resource |
| ZipLimits.max_read_back_bytes | 256 MiB | nav-core/src/formats/zip/mod.rs:96 | Read-back budget | Resource |
| ZipLimits.max_ratio | 300:1 | nav-core/src/formats/zip/mod.rs:97 | Per-member ratio | Resource |
| ZIP ENTRY_COST | 1024 B | nav-core/src/formats/zip/mod.rs:66 | Fixed charge per member | Resource |
| ZIP MAX_PROBE_BYTES | 8 MiB | nav-core/src/formats/zip/locate.rs:235 | Bytes read per file by zip detection's searches and record probes | Resource |
| ZIP MAX_PROBED_RECORDS | 64 | nav-core/src/formats/zip/detect.rs:117 | Directory records zip detection checks from one start | Resource |
| ZIP MAX_GAPS | 64 | nav-core/src/formats/zip/mod.rs:69 | Gap records kept | Operational |
| CpioLimits.max_entries | 1024 | nav-core/src/formats/cpio/mod.rs:38 | Cpio members | Resource |
| CpioLimits.max_total_bytes | 4 MiB | nav-core/src/formats/cpio/mod.rs:39 | Bytes per cpio archive | Resource |
| inflate BLOCK_WORK / DYNAMIC_BLOCK_WORK | 64 / 1024 | nav-core/src/formats/inflate/mod.rs:35, 38 | Work charged per block | Resource |
| inflate WORK_PER_BUDGET_BYTE / WORK_SLACK | 4 / 1 MiB | nav-core/src/formats/inflate/mod.rs:40-41 | Decode-work cap | Resource |
| bzip2 MAX_RUN_WEIGHT | 2 MiB | nav-core/src/formats/bzip2/mod.rs:65 | RUNA/RUNB run refused | Resource |
| Display caps (MAX_NAME_CHARS 256, MAX_LISTED 10, SHOWN_GAPS 3, MAX_SHOWN_ITEMS 10, MAX_SHOWN_CHARS 200) | — | nav-core/src/formats/zip/mod.rs:71, rules/helpers/zip_inspection/mod.rs:24, rules/container/uninspected_container.rs:40, rules/helpers/shown.rs:4-6 | Report text length | Operational |
| PATH_CAP / REASON_CAP / WRAP | 40 / 64 / 78 | navctl/src/render/mod.rs:22, 24, 26 | Path and reason column widths and the clean-name wrap width in `navctl` output | Operational |

## Disk images

| Option | Value | Location | Controls | Class |
|---|---|---|---|---|
| MAX_IMAGE_BYTES | 16 GiB | navctl/src/diskimage/mod.rs:33 | Largest image mounted | Resource |
| MAX_VOLUME_BYTES | 64 GiB | navctl/src/diskimage/mod.rs:35 | Largest logical size mounted | Resource |
| BUSY_RETRIES | 10 (~14 s) | navctl/src/diskimage/hdiutil.rs:173 | hdiutil EAGAIN retries | Operational |
| DEFAULT_MAX_IMAGES | 16 | navctl/src/walk_images/mod.rs:17 | Disk images one directory or bundle walk tries to mount (`--max-images` overrides) | Resource |
| Copy off-volume images | not built | — | Mount an image on another volume from `$TMPDIR` via a full copy; decided 2026-11-19 (#176) as a future opt-in, at the cost of longer scans | Operational |

## Timeouts

| Option | Value | Location | Controls | Class |
|---|---|---|---|---|
| MOUNT_TIMEOUT | 60 s | navctl/src/diskimage/mod.rs:37 | `hdiutil attach` | Resource |
| QUERY_TIMEOUT | 30 s | navctl/src/diskimage/hdiutil.rs:19 | Other `hdiutil` calls | Resource |
| MOUNT_TIME_BUDGET | 300 s | navctl/src/walk_images/mod.rs:20 | Mount time one walk spends across its images; none is started after | Resource |
| CANCEL_GRACE | 2 s | navctl/src/diskimage/mod.rs:39 | Worker wait after a signal | Operational |
| SETTLE | 5 s | navctl/src/diskimage/scratch.rs:239 | Watch for a killed attach to land before cleanup | Operational (with nothing seen, the run directory is kept anyway) |
| TOOL_TIMEOUT | 60 s | nav-core/src/rules/helpers/system_tool/mod.rs:15 | `codesign` / `spctl` | Resource |
| PIPE_GRACE | 2 s | nav-core/src/engine/process/mod.rs:17 | Output collection after exit | Resource |
| POLL_INTERVAL | 1 s | navd/src/daemon.rs:18 | Daemon loop tick | Operational |
| BOOTOUT_WAIT / BOOTOUT_POLL | 30 s / 100 ms | nav-service/src/orchestrate/mod.rs:28, 29 | Wait for launchd to drop the job after `bootout`, and its poll step | Operational |

## Scoring and verdicts

All Detection: raising a threshold or lowering a weight hides content.

| Option | Value | Location | Controls |
|---|---|---|---|
| HIGH_SCORE_THRESHOLD | 45 | nav-core/src/model/mod.rs:11 | High verdict |
| MEDIUM_SCORE_THRESHOLD | 15 | nav-core/src/model/mod.rs:13 | Notify |
| ENTROPY_THRESHOLD | 7.0 bits/byte | nav-core/src/rules/entropy/high_entropy_content/mod.rs:41 | Entropy gate |
| TEXT_PACKED_THRESHOLD | 7.5 bits/byte | nav-core/src/rules/entropy/high_entropy_content/mod.rs:45 | Packed `__TEXT` |
| TEXT_ELEVATED / TEXT_PACKED weights | 4 / 15 | nav-core/src/rules/entropy/high_entropy_content/mod.rs:50, 53 | `__TEXT` entropy |
| PAYLOAD_STRUCTURAL / PAYLOAD_CORROBORATING weights | 15 / 4 | nav-core/src/rules/entropy/high_entropy_content/mod.rs:96, 100 | Payload regions |
| PAYLOAD_TEXT_RATIO | 4 | nav-core/src/rules/helpers/macho_ranges.rs:19 | Small-text shape |
| BASE64_PAYLOAD / CONTAINER_BLOB / EMBEDDED_BLOB weights | 8 / 5 / 15 | nav-core/src/rules/entropy/high_entropy_content/mod.rs:84-92 | Blobs in text |
| NAME_WEIGHT / NAME_FLOOR_CAP | 2 / 5 | nav-core/src/rules/text/suspicious_strings.rs:18, 22 | Name markers |
| MACHO_PATTERN_CAP / COMMENT_PATTERN_CAP | 14 / 9 | nav-core/src/rules/text/suspicious_strings.rs:27, 32 | Caps on intent-pattern score in a Mach-O, and on patterns matched only in comments or documentation (both derived from MEDIUM_SCORE_THRESHOLD) |
| Intent pattern weights | 15, 15, 15, 10, 10 | nav-core/src/rules/text/suspicious_strings.rs:36 | download→shell, decoded→shell, osascript download, TCC.db, curl upload |
| QUARANTINE_STRIP_EXEC WEIGHT_NO_ARGS / WEIGHT_ARGS | 15 / 10 | nav-core/src/rules/text/quarantine_strip_exec.rs:14, 16 | Quarantine-strip then run, without / with arguments |
| credential-stores WEIGHT | 10 | nav-core/src/rules/text/credential_stores.rs:11 | Credential-store targeting (corroboration only; asserted below Notify) |
| terminal-kill WEIGHT | 5 | nav-core/src/rules/text/terminal_kill.rs:11 | `killall`/`pkill Terminal` |
| UNSIGNED / ADHOC_MANUAL / UNANCHORED_IDENTITY / INVALID_SIGNATURE weights | 4 / 3 / 5 / 5 | nav-core/src/rules/codesign/unsigned_binary.rs:6, adhoc_signed_binary.rs:7 (copied in rules/zip_member/zip_member_unsigned.rs); rules/codesign/unanchored_signing_identity.rs:5; rules/codesign/invalid_code_signature.rs:5 | Signing |
| REVOKED_CERT_WEIGHT | 15 | nav-core/src/rules/codesign/revoked_code_signature.rs:9 | Revoked cert |
| UNNOTARIZED / NOTARIZED weights | 2 / −3 | nav-core/src/rules/codesign/signed_not_notarized.rs:8; rules/codesign/notarized_binary.rs:7 | Notarization (only negative weight) |
| TRANSIENT_LOCATION / USER_HOME_PATH weights | 15 / 5 | nav-core/src/rules/macho/macho_loader_anomaly.rs:31, 35 | Load paths |
| DYLD_INSERT_WEIGHT | 10 | nav-core/src/rules/macho/macho_loader_anomaly.rs:39 | `DYLD_INSERT_LIBRARIES` in `LC_DYLD_ENVIRONMENT` |
| ENTITLEMENT weights (signed / ad-hoc / signed cap) | 10 / 18 / 10 | nav-core/src/rules/macho/macho_loader_anomaly.rs:44-53 | Suspicious entitlements |
| `LOADER_ANOMALY_MAX_WEIGHT` / `LAUNCHD_PLIST_MAX_WEIGHT` | 30 / 30 | nav-core/src/rules/macho/macho_loader_anomaly.rs:56, rules/persistence/launchd_persistence_plist.rs:27 | Rule ceilings |
| SHORT_INTERVAL_SECS | 300 s | nav-core/src/rules/persistence/launchd_persistence_plist.rs:30 | Beaconing interval |
| Persistence weights (RunAtLoad+KeepAlive, unusual location, inline interpreter, short interval, staged location) | 8 / 12 / 12 / 6 / 10 | nav-core/src/rules/persistence/launchd_persistence_plist.rs:98-136 | launchd findings (literals in the rule body) |
| DIFFERING_REPEAT_WEIGHT | 8 | nav-core/src/rules/persistence/launchd_persistence_plist.rs:33 | A launchd key repeated with differing values (corroboration only) |
| MAX_SCRIPT / DISTRIBUTION_INTERPRETER / INSTALLER_SCRIPTS_STARVED / UNSIGNED_PACKAGE weights | 20 / 8 / 10 / 6 | nav-core/src/rules/package/installer_script_suspicious.rs:5, 12; rules/package/distribution.rs:5; rules/package/unsigned_installer_package.rs:6 | Packages |
| MAX_ZIP_MEMBER_WEIGHT | 20 | nav-core/src/rules/zip_member/zip_member_suspicious.rs:5 | Zip members |
| MISMATCH / MISMATCH_WEAK / NO_RUNTIME_BONUS / LOAD_FROM_RESOURCES / MAX_PER_MEMBER weights | 4 / 6 / 2 / 6 / 8 | nav-core/src/rules/bundle/mod.rs:20-31 | Bundle signer mismatch and load-from-Resources; `MAX_PER_MEMBER` caps what bundle signals add to one member |
| ROOT / ROOT_UNSIGNED weights | 10 / 15 | nav-core/src/rules/container/disk_image_root_executable.rs:9, 12 | Executable at a disk image's root (unsigned) |
| Lists: TRANSIENT_PREFIXES, TOOL_ROOTS, SUSPICIOUS_ENTITLEMENTS, SYSTEM_PREFIXES, TEMP_PREFIXES, SCRIPT_EXTS, MARKERS, PATTERNS, STANDARD/PAYLOAD_EXCLUDED_SEGMENTS, IMAGE_FORMATS, INSTALL_SCRIPT_NAMES, INTERPRETERS | — | nav-core/src/rules/helpers/transient_path.rs:6, rules/persistence/launchd_persistence_plist.rs:350, rules/macho/macho_loader_anomaly.rs:99, rules/helpers/text_scan/quarantine_strip_exec/mod.rs:54, formats/textclass/mod.rs:50, rules/helpers/text_scan/suspicious_strings/mod.rs:28, 112, rules/helpers/macho_ranges.rs:31, 35, formats/disk_image.rs:21, rules/package/scripts.rs:97, rules/package/distribution.rs:686 | Allowlist/denylist-like tables |

## Paths

All Boundary: a user-chosen tool path runs that binary, and the service paths are written by root.

| Option | Value | Location |
|---|---|---|
| HDIUTIL / DISKUTIL / CODESIGN / SPCTL / PKGUTIL / LAUNCHCTL / TCCUTIL / CURL / TAR | `/usr/bin/hdiutil`, `/usr/sbin/diskutil`, `/usr/bin/codesign`, `/usr/sbin/spctl`, `/usr/sbin/pkgutil`, `/bin/launchctl`, `/usr/bin/tccutil`, `/usr/bin/curl`, `/usr/bin/tar` | navctl/src/diskimage/hdiutil.rs:17, diskimage/mount.rs:28, nav-core/src/rules/helpers/codesign_tool.rs:15, rules/codesign/mod.rs:47, 49, nav-service/src/ops/mod.rs:17, 19, navctl/src/update/fetch.rs:13, update/install.rs:18; absolute by design (§11.10) |
| Scratch root | `<temp dir>/navctl-scratch` | navctl/src/diskimage/scratch.rs:17 |
| Helper binary / LaunchDaemon plist | `Library/PrivilegedHelperTools/navd`, `Library/LaunchDaemons/com.nav.navd.plist` | nav-service/src/lib.rs:62, 63 |
| Config / state dirs | `etc/navd`, `private/var/db/navd` | nav-service/src/lib.rs:64, 65 |
| Daemon logs | `navd.out.log`, `navd.err.log` under the state dir | nav-service/src/lib.rs:67, 68 |
| launchd label / codesign id / TCC service | `com.nav.navd`, `com.nav.navd`, `SystemPolicyAllFiles` | nav-service/src/lib.rs:51-57 |

## CLI defaults a config file could set

| Flag | Default | Location | Class |
|---|---|---|---|
| `--max-files` / `--max-total-bytes` | 50,000 / 4 GiB | navctl/src/main.rs:39-43 | Resource |
| `--recursive` / `--json` / `--verbose` | off | navctl/src/main.rs:99-106 | Operational |
| `--no-mount` | off | navctl/src/main.rs:63 | Operational (an unmounted image is reported `Partial`, not clean) |
| `--max-images` | 16 | navctl/src/main.rs:66 | Resource |
| Stubs: `status --resource-usage`, `events tail --min-score/--signal`, `logs --since/--grep`, `quarantine purge --force`, `config get/set` | — | navctl/src/main.rs | Operational |

## Daemon and service

| Option | Value | Location | Class |
|---|---|---|---|
| DIR_MODE / PLIST_MODE / BIN_MODE | 0o755 / 0o644 / 0o755 | nav-service/src/orchestrate/mod.rs:20-24 | Boundary |
| PRIVATE_DIR_MODE | 0o700 | nav-service/src/orchestrate/mod.rs:22 | Boundary |

## In the design, not in code

| Option | Where | Class |
|---|---|---|
| Config files `~/.config/navctl/config.toml`, `/etc/navd/config.toml` | design.md (naming); scanner.md §8 | Boundary (daemon file root-owned, edited via the socket; gaps-and-requirements.md §11) |
| Socket `/var/run/navd.sock` | design.md; platform.md §9.1 | Boundary |
| Ruleset hot-reload + rollback | roadmap.md Phase 3 | Boundary |
| Opt-in auto-quarantine | scanner.md §7 | Boundary (acts on files without confirmation) |
| Allowlist / denylist | scanner.md §8; roadmap.md Phase 3 | Detection |
| Container limits (defaults in the §6.2 table; config ranges not yet chosen, #196) | scanner.md §6.2 | Resource |
| Opt-in `CloudFeedProvider` | heuristics.md §5.6 | Privacy |
| Full process args (redaction opt-out) | platform.md | Privacy |
| Event log retention | roadmap.md Phase 3 | Privacy |
| Notification opt-out | platform.md §9.2 | Operational |
