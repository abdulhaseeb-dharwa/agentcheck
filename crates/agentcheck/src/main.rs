//! `agentcheck` command-line tool.
#![forbid(unsafe_code)]

mod cli;
mod input;
mod output;
mod report;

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
    /// Fetch or input error.
    pub const INPUT: u8 = 3;
}

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let code = match runtime {
        Ok(rt) => rt.block_on(cli::run(cli)),
        Err(e) => output::fatal(&format!("cannot start runtime: {e}")),
    };
    ExitCode::from(code)
}
