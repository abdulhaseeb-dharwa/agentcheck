//! Argument parsing and command dispatch.

use crate::input::{self, Source};
use crate::{evidence, exit, output, report::Report};
use agentcheck_card::SchemaVersion;
use agentcheck_core::Outcome;
use agentcheck_origin::{Challenge, DomainClaim};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// Inspect an AI agent by its Agent Card and report typed evidence.
#[derive(Debug, Parser)]
#[command(name = "agentcheck", version, about)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate an Agent Card from a URL or a file and report origin and content evidence.
    Card(CardArgs),
}

#[derive(Debug, Args)]
struct CardArgs {
    /// HTTPS URL of the Agent Card.
    #[arg(required_unless_present = "file", conflicts_with = "file")]
    url: Option<String>,
    /// Read the card from a local file instead.
    #[arg(long, value_name = "PATH")]
    file: Option<PathBuf>,
    /// Print the report as JSON.
    #[arg(long)]
    json: bool,
    /// Exit 2 when there are warnings but no failures.
    #[arg(long)]
    strict: bool,
    /// Schema to check against.
    #[arg(long, value_enum, default_value_t = SchemaArg::Auto)]
    schema: SchemaArg,
    /// Redirects to follow (each re-vetted), 0 to 3.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=3))]
    follow_redirects: u8,
    #[command(flatten)]
    origin: OriginArgs,
}

/// Which domains the agent belongs to, and how to prove other hosts.
#[derive(Debug, Clone, Args)]
pub struct OriginArgs {
    /// Domain the agent belongs to: `acme.com` (that host) or `*.acme.com`
    /// (it and every name under it). Repeatable. Default: the registrable
    /// domain of `provider.url`, else of the card host.
    #[arg(long = "domain", value_name = "DOMAIN")]
    pub domains: Vec<DomainClaim>,
    /// AgentMesh-style challenge `TOKEN:VALUE` for hosts outside those
    /// domains: checked at `https://<host>/.well-known/agentmesh-challenge/TOKEN`,
    /// then as a TXT record at `_agentmesh-challenge.<host>`.
    #[arg(long, value_name = "TOKEN:VALUE")]
    pub challenge: Option<Challenge>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SchemaArg {
    Auto,
    #[value(name = "1.0")]
    V1_0,
    #[value(name = "0.3.0")]
    V0_3,
}

impl SchemaArg {
    fn version(self) -> Option<SchemaVersion> {
        match self {
            SchemaArg::Auto => None,
            SchemaArg::V1_0 => Some(SchemaVersion::V1_0),
            SchemaArg::V0_3 => Some(SchemaVersion::V0_3),
        }
    }
}

/// Run the parsed command and return the process exit code.
pub async fn run(cli: Cli) -> u8 {
    let Command::Card(args) = cli.command;
    let source = match (&args.file, &args.url) {
        (Some(path), _) => Source::File(path.clone()),
        (None, Some(url)) => Source::Url(url.clone()),
        (None, None) => return output::fatal("give a card URL or --file"),
    };
    let subject = source.to_string();
    match input::load(&source, args.follow_redirects).await {
        Err(e) => output::input_error(&subject, &e.to_string(), args.json),
        Ok(loaded) => {
            let card = agentcheck_card::check(&loaded.bytes, args.schema.version());
            let mut report = Report::new(subject, loaded.origin, card);
            evidence::attach(&mut report, &source, &loaded.bytes, &args.origin).await;
            output::report(&report, args.json);
            exit_code(report.card.outcome, args.strict)
        }
    }
}

fn exit_code(outcome: Outcome, strict: bool) -> u8 {
    match outcome {
        Outcome::Fail => exit::FAILED,
        Outcome::Warn if strict => exit::WARNINGS,
        Outcome::Pass | Outcome::Warn => exit::OK,
    }
}
