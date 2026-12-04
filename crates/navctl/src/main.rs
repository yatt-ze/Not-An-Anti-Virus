//! `navctl` — NAV's CLI.
//!
//! Phase 0a scope (§12): `scan` and `rules test`/`rules list` run in-process
//! against `nav-core` — no `navd`, root, or socket. The other §8 subcommands
//! are listed so the surface is documented, but need `navd` (Phase 0b+) and
//! say so plainly rather than pretending to work.

mod diskimage;
mod exit;
mod lifecycle;
mod output;
mod render;
mod service;
mod ui;
mod uninstall;
mod update;
mod walk_images;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use nav_core::ScanBudget;

#[derive(Parser)]
#[command(name = "navctl", version, about = "NAV — Not an Anti-Virus")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Overrides for the whole-target scan budget (§11.12). Unset fields keep
/// the default; a single-file target ignores the budget.
#[derive(Args)]
struct BudgetArgs {
    /// Most files collected in one directory or bundle scan, including
    /// bundle signature manifests that are then skipped.
    #[arg(long, value_name = "N")]
    max_files: Option<usize>,
    /// Byte budget for one directory or bundle scan: bytes read plus bytes
    /// decompressed from containers (§11.12). The first file is always
    /// scanned.
    #[arg(long, value_name = "BYTES")]
    max_total_bytes: Option<u64>,
}

impl BudgetArgs {
    fn budget(&self) -> ScanBudget {
        let default = ScanBudget::default();
        ScanBudget {
            max_files: self.max_files.unwrap_or(default.max_files),
            max_total_bytes: self.max_total_bytes.unwrap_or(default.max_total_bytes),
            ..default
        }
    }
}

/// How disk images are handled (§6.2): a named image is mounted, and so is
/// each one a folder or bundle walk finds, one at a time.
#[derive(Args)]
struct MountArgs {
    /// Scan disk images as files instead of mounting them (§6.2).
    #[arg(long)]
    no_mount: bool,
    /// Most disk images one folder or bundle scan mounts, one at a time (default 16).
    #[arg(long, value_name = "N")]
    max_images: Option<usize>,
}

impl MountArgs {
    fn limits(&self) -> walk_images::Limits {
        walk_images::Limits {
            max_images: self.max_images.unwrap_or(walk_images::DEFAULT_MAX_IMAGES),
            mount_time: walk_images::MOUNT_TIME_BUDGET,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Report daemon/agent health and per-area FDA coverage. Requires navd (Phase 0b).
    Status {
        #[arg(long)]
        resource_usage: bool,
    },
    /// Grant Full Disk Access to navd. Explicitly user-invoked only — never run automatically.
    SetupFda,
    /// Install, remove, or inspect navd's system service (§11.10). Install/uninstall need root.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Scan a file, directory, `.app` bundle or disk image and print a verdict.
    Scan {
        /// File, folder, `.app` bundle or disk image to scan.
        path: PathBuf,
        /// Also scan subfolders of a folder. A `.app` bundle is always scanned whole.
        #[arg(long)]
        recursive: bool,
        /// Print JSON (one object per file, then a target summary) instead of the readable layout.
        #[arg(long)]
        json: bool,
        /// Also list files with minor signals and with no findings (folders), or every member
        /// (bundles and disk images).
        #[arg(long)]
        verbose: bool,
        #[command(flatten)]
        mount: MountArgs,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// Ruleset inspection and testing.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Tail the live event stream. Requires navd (Phase 0b/2).
    Events {
        #[command(subcommand)]
        command: EventsCommand,
    },
    /// Quarantine management. Requires navd (Phase 3).
    Quarantine {
        #[command(subcommand)]
        command: QuarantineCommand,
    },
    /// Add a hash or path to the allowlist. Requires navd (Phase 3).
    Allowlist { hash_or_path: String },
    /// Add a hash to the denylist. Requires navd (Phase 3).
    Denylist { hash: String },
    /// Get/set config. Requires navd (Phase 3).
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// View daemon logs. Requires navd (Phase 3).
    Logs {
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        grep: Option<String>,
    },
    /// Enable/disable/inspect navnotify delivery. Requires navd (Phase 0b/3).
    Notify { action: Option<String> },
    /// Remove the navd service and a NAV-managed navctl (§8, §11.5). The service needs root.
    Uninstall,
    /// Replace a NAV-managed navctl with the latest release. Never automatic (§8, §13).
    Update {
        /// Only report whether a newer release exists.
        #[arg(long)]
        check: bool,
        /// With --check, print `current`, `latest` and `update_available` as JSON.
        #[arg(long, requires = "check")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ServiceCommand {
    /// Install navd as a root LaunchDaemon and bootstrap it. Requires root.
    Install,
    /// Remove navd and all its artifacts (best-effort, tolerant of a partial install). Requires root.
    Uninstall,
    /// Report install state: which artifacts are present and the launchd job status.
    Status,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Full signal breakdown for a file, directory, `.app` bundle or disk image —
    /// dry-run, no action taken.
    Test {
        /// File, folder, `.app` bundle or disk image to test.
        path: PathBuf,
        /// Also test subfolders of a folder. A `.app` bundle is always tested whole.
        #[arg(long)]
        recursive: bool,
        /// Print JSON (one document for a folder, bundle or image) instead of the readable layout.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        mount: MountArgs,
        #[command(flatten)]
        budget: BudgetArgs,
    },
    /// List the active ruleset.
    List,
    /// Reload the ruleset. Requires navd (Phase 3).
    Reload,
    /// Revert to the previous ruleset. Requires navd (Phase 3).
    Rollback,
}

#[derive(Subcommand)]
enum EventsCommand {
    Tail {
        #[arg(long)]
        min_score: Option<i32>,
        #[arg(long)]
        signal: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum QuarantineCommand {
    List,
    Restore {
        id: String,
    },
    Purge {
        id: String,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    Get { key: String },
    Set { key: String, value: String },
}

fn not_yet_implemented(feature: &str, phase: &str) -> ExitCode {
    nav_core::safe_eprintln!(
        "navctl: `{feature}` requires navd, which isn't built yet ({phase}). \
         See design doc §12 for the phased roadmap."
    );
    exit::code(exit::OPERATIONAL_ERROR)
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Command::Scan {
            path,
            json,
            recursive,
            verbose,
            mount,
            budget,
        } => output::run_scan(
            &path,
            recursive,
            json,
            verbose,
            &budget.budget(),
            mount.no_mount,
            mount.limits(),
        ),

        Command::Rules { command } => match command {
            RulesCommand::Test {
                path,
                recursive,
                json,
                mount,
                budget,
            } => output::run_rules_test(
                &path,
                recursive,
                json,
                &budget.budget(),
                mount.no_mount,
                mount.limits(),
            ),
            RulesCommand::List => output::run_rules_list(),
            RulesCommand::Reload => not_yet_implemented("rules reload", "Phase 3"),
            RulesCommand::Rollback => not_yet_implemented("rules rollback", "Phase 3"),
        },

        Command::Service { command } => match command {
            ServiceCommand::Install => service::run_install(),
            ServiceCommand::Uninstall => service::run_uninstall(),
            ServiceCommand::Status => service::run_status(),
        },

        Command::Status { .. } => not_yet_implemented("status", "Phase 0b"),
        Command::SetupFda => not_yet_implemented("setup fda", "Phase 0b"),
        Command::Events { .. } => not_yet_implemented("events tail", "Phase 2"),
        Command::Quarantine { .. } => not_yet_implemented("quarantine", "Phase 3"),
        Command::Allowlist { .. } => not_yet_implemented("allowlist", "Phase 3"),
        Command::Denylist { .. } => not_yet_implemented("denylist", "Phase 3"),
        Command::Config { .. } => not_yet_implemented("config", "Phase 3"),
        Command::Logs { .. } => not_yet_implemented("logs", "Phase 3"),
        Command::Notify { .. } => not_yet_implemented("notify", "Phase 0b/3"),
        Command::Uninstall => uninstall::run(),
        Command::Update { check, json } => update::run(check, json),
    }
}
