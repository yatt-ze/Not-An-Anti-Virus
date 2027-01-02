//! `navctl` — NAV's CLI.
//!
//! `scan` and `rules test`/`rules list` run in-process against `nav-core`.
//! The other §8 subcommands need `navd` features that aren't built yet: they
//! parse but are hidden from `--help` and exit with an error (§8).

mod diskimage;
mod exit;
mod fsutil;
mod lifecycle;
mod output;
mod render;
mod service;
mod shellquote;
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
    /// Most files one folder or bundle scan looks at.
    #[arg(long, value_name = "N")]
    max_files: Option<usize>,
    /// Most bytes one folder or bundle scan reads, counting unpacked archive
    /// contents. The first file is always scanned.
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
    /// Scan disk images as files instead of mounting them.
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
    /// Report daemon/agent health and per-area FDA coverage.
    #[command(hide = true)]
    Status {
        /// Also show how much CPU and memory navd uses.
        #[arg(long)]
        resource_usage: bool,
    },
    /// One-time setup steps.
    #[command(hide = true)]
    Setup {
        #[command(subcommand)]
        command: SetupCommand,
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
    /// List the rules, or see how they score a file.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Install, remove, or inspect navd's system service.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Tail the live event stream.
    #[command(hide = true)]
    Events {
        #[command(subcommand)]
        command: EventsCommand,
    },
    /// Quarantine management.
    #[command(hide = true)]
    Quarantine {
        #[command(subcommand)]
        command: QuarantineCommand,
    },
    /// Add a hash or path to the allowlist.
    #[command(hide = true)]
    Allowlist {
        #[command(subcommand)]
        command: AllowlistCommand,
    },
    /// Add a hash to the denylist.
    #[command(hide = true)]
    Denylist {
        #[command(subcommand)]
        command: DenylistCommand,
    },
    /// Get/set config.
    #[command(hide = true)]
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// View daemon logs.
    #[command(hide = true)]
    Logs {
        /// Only show entries from this far back, such as `1h`.
        #[arg(long)]
        since: Option<String>,
        /// Only show entries containing this text.
        #[arg(long)]
        grep: Option<String>,
    },
    /// Enable/disable/inspect navnotify delivery.
    #[command(hide = true)]
    Notify {
        #[command(subcommand)]
        command: NotifyCommand,
    },
    /// Update navctl to the latest release, if it was installed with NAV's install script.
    Update {
        /// Only report whether a newer release exists.
        #[arg(long)]
        check: bool,
        /// With --check, print `current`, `latest`, `update_available` and `channel` as JSON.
        #[arg(long, requires = "check")]
        json: bool,
        /// Follow the nightly channel: the newest nightly, release candidate or stable
        /// release. Later updates stay on it.
        #[arg(long, conflicts_with = "stable")]
        nightly: bool,
        /// Follow stable releases again. Later updates stay on them.
        #[arg(long)]
        stable: bool,
    },
    /// Remove navctl and the navd service, if installed. Removing the service needs root.
    Uninstall,
}

#[derive(Subcommand)]
enum ServiceCommand {
    /// Install navd as a root LaunchDaemon and start it. Needs root.
    Install,
    /// Remove navd and everything it installed, even a partial install. Needs root.
    Uninstall,
    /// Show which parts of navd are installed and whether it's running.
    Status,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Show every signal behind the score of a file, folder, `.app` bundle or disk image.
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
    /// Reload the ruleset.
    #[command(hide = true)]
    Reload,
    /// Revert to the previous ruleset.
    #[command(hide = true)]
    Rollback,
}

#[derive(Subcommand)]
enum SetupCommand {
    /// Open System Settings so you can grant navd Full Disk Access.
    Fda,
}

#[derive(Subcommand)]
enum EventsCommand {
    /// Follow events as they happen.
    Tail {
        /// Only show events scoring at least this much.
        #[arg(long, value_name = "N")]
        min_score: Option<i32>,
        /// Only show events from these sources, comma-separated (such as `exec,network`).
        #[arg(long, value_name = "SOURCES")]
        signal: Option<String>,
        /// Print JSON instead of the readable layout.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum QuarantineCommand {
    /// List quarantined files.
    List,
    /// Put a quarantined file back where it was.
    Restore {
        /// Id of the quarantined file.
        id: String,
    },
    /// Delete a quarantined file for good.
    Purge {
        /// Id of the quarantined file.
        id: String,
        /// Confirm the deletion.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum AllowlistCommand {
    /// Stop flagging a file hash or path.
    Add {
        /// SHA-256 hash or path to allow.
        hash_or_path: String,
        /// Why it is allowed.
        #[arg(long, value_name = "TEXT")]
        reason: String,
    },
}

#[derive(Subcommand)]
enum DenylistCommand {
    /// Always flag a file hash.
    Add {
        /// SHA-256 hash to flag.
        hash: String,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Print a setting.
    Get {
        /// Name of the setting.
        key: String,
    },
    /// Change a setting.
    Set {
        /// Name of the setting.
        key: String,
        /// New value.
        value: String,
    },
}

#[derive(Subcommand)]
enum NotifyCommand {
    /// Turn notifications on.
    Enable,
    /// Turn notifications off.
    Disable,
    /// Show whether notifications are on and being delivered.
    Status,
}

fn not_yet_implemented(feature: &str) -> ExitCode {
    nav_core::safe_eprintln!("navctl: `{feature}` isn't available in this version yet.");
    exit::code(exit::OPERATIONAL_ERROR)
}

/// Prints clap's message for `err`; exits 0 for `--help`/`--version`, else 4 (§8).
fn usage_exit(err: clap::Error) -> ExitCode {
    let _ = err.print();
    if err.use_stderr() {
        exit::code(exit::OPERATIONAL_ERROR)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => return usage_exit(err),
    };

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
            RulesCommand::Reload => not_yet_implemented("rules reload"),
            RulesCommand::Rollback => not_yet_implemented("rules rollback"),
        },

        Command::Service { command } => match command {
            ServiceCommand::Install => service::run_install(),
            ServiceCommand::Uninstall => service::run_uninstall(),
            ServiceCommand::Status => service::run_status(),
        },

        Command::Status { .. } => not_yet_implemented("status"),
        Command::Setup { command } => match command {
            SetupCommand::Fda => not_yet_implemented("setup fda"),
        },
        Command::Events { command } => match command {
            EventsCommand::Tail { .. } => not_yet_implemented("events tail"),
        },
        Command::Quarantine { command } => not_yet_implemented(match command {
            QuarantineCommand::List => "quarantine list",
            QuarantineCommand::Restore { .. } => "quarantine restore",
            QuarantineCommand::Purge { .. } => "quarantine purge",
        }),
        Command::Allowlist { command } => match command {
            AllowlistCommand::Add { .. } => not_yet_implemented("allowlist add"),
        },
        Command::Denylist { command } => match command {
            DenylistCommand::Add { .. } => not_yet_implemented("denylist add"),
        },
        Command::Config { command } => not_yet_implemented(match command {
            ConfigCommand::Get { .. } => "config get",
            ConfigCommand::Set { .. } => "config set",
        }),
        Command::Logs { .. } => not_yet_implemented("logs"),
        Command::Notify { command } => not_yet_implemented(match command {
            NotifyCommand::Enable => "notify enable",
            NotifyCommand::Disable => "notify disable",
            NotifyCommand::Status => "notify status",
        }),
        Command::Uninstall => uninstall::run(),
        Command::Update {
            check,
            json,
            nightly,
            stable,
        } => update::run(check, json, nightly, stable),
    }
}
