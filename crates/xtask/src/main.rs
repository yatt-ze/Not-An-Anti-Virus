//! Dev task runner: `arch` (nav-core layering, §2.1), `verify` (install/uninstall harness, §11.10), `corpus`
//! (benign FP diff of two navctl builds), `malware` (§11.1a) and `benign`
//! (§11.1b) benchmarks.

mod arch;
mod benign;
mod build;
mod compare_tail;
mod corpus;
mod curl;
mod guest;
mod malware;
mod manifest_common;
mod paths;
#[cfg(test)]
mod test_util;
mod tmp;
mod verify;
mod vm;

use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "xtask")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check nav-core's module layering against §2.1.
    Arch,
    /// Run install/uninstall/residue end-to-end and assert every step.
    Verify {
        /// Temp prefix + fake privileged ops (default; CI-safe).
        #[arg(long, conflicts_with = "real")]
        fake: bool,
        /// Real `/` prefix + real privileged ops. Requires root.
        #[arg(long, conflicts_with = "fake")]
        real: bool,
    },
    /// Real-machine false-positive check: scan a corpus, diff two builds.
    #[command(subcommand)]
    Corpus(corpus::CorpusCommand),
    /// Real-world malware benchmark: fetch, verify, scan and compare the sample store; `vm` runs it in Tart (§11.1a).
    #[command(subcommand)]
    Malware(malware::MalwareCommand),
    /// Benign survey set for rule research: fetch, verify, prepare; `vm survey` and `vm compare` run it in Tart (§11.1b).
    #[command(subcommand)]
    Benign(benign::BenignCommand),
}

fn main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::Arch => arch::run(),
        Command::Verify { real, .. } => {
            if real {
                verify::real()?
            } else {
                verify::fake()?
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Corpus(cmd) => corpus::run(cmd),
        Command::Malware(cmd) => malware::run(cmd),
        Command::Benign(cmd) => benign::run(cmd),
    }
}
