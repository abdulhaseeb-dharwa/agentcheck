//! `agentvetted` command-line tool.
#![forbid(unsafe_code)]

mod args;
mod claim;
mod cli;
mod evidence;
mod input;
mod keygen;
mod keys;
mod locate;
mod output;
mod proof;
mod publish;
mod report;
mod request;
mod sarif;

use clap::Parser;
use std::process::ExitCode;

/// Exit codes, as documented in the release plan.
pub mod exit {
    /// No failures (warnings allowed unless `--strict`).
    pub const OK: u8 = 0;
    /// A check failed.
    pub const FAILED: u8 = 1;
    /// Warnings only, with `--strict`.
    pub const WARNINGS: u8 = 2;
    /// Fetch, input or usage error.
    pub const INPUT: u8 = 3;
}

fn main() -> ExitCode {
    let cli = match cli::Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => return ExitCode::from(usage(&e)),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let code = match runtime {
        Ok(rt) => rt.block_on(cli::run(cli)),
        Err(e) => output::fatal(&format!("cannot start runtime: {e}")),
    };
    ExitCode::from(code)
}

/// Print a usage error (exit 3) or help and version text (exit 0). Clap's own
/// exit code 2 would read as "warnings only".
fn usage(e: &clap::Error) -> u8 {
    let _ = e.print();
    if e.use_stderr() {
        exit::INPUT
    } else {
        exit::OK
    }
}
