//! `navd` — NAV's privileged daemon.
//!
//! Two strictly separate process lifecycles behind one binary (§12 Phase
//! 0b A2): bare `navd` (no args) is the persistent A1 stay-alive daemon the
//! LaunchDaemon plist invokes (see [`daemon`]) — it never scans. `navd
//! scan-once <path>` is a separate short-lived invocation that runs one
//! `nav-core` scan and exits (see [`scan_once`]) — it never starts the
//! daemon loop. The subcommand is optional so the plist's zero-arg
//! invocation keeps routing to the daemon instead of erroring on a missing
//! subcommand.

mod daemon;
mod scan_once;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "navd", version, about = "NAV's privileged daemon")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// One-shot self-scan spike instrument for the Phase 0b B3 TCC-behavior
    /// check (§12). Temporary — not stable CLI surface (§9.1); removed once
    /// B3 is answered.
    ScanOnce {
        path: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        recursive: bool,
    },
}

/// Prints clap's message for `err`; exits 0 for `--help`/`--version`, else 4 (§8).
fn usage_exit(err: clap::Error) -> ExitCode {
    let _ = err.print();
    if err.use_stderr() {
        nav_core::exit_code(nav_core::OPERATIONAL_ERROR)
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
        None => {
            daemon::run();
            ExitCode::SUCCESS
        }
        Some(Command::ScanOnce {
            path,
            json,
            recursive,
        }) => scan_once::run(&path, recursive, json),
    }
}

#[cfg(test)]
mod tests;
