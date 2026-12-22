//! Argument parsing and command dispatch.

use crate::args::{CardArgs, ClaimArgs, KeygenArgs, PublishArgs, RequestArgs};
use crate::input::{self, Source};
use crate::{evidence, exit, keygen, keys, output, publish, report::Report, sarif};
use agentvetted_core::Outcome;
use agentvetted_inspect::card::CardKeys;
use agentvetted_sig::KeySet;
use clap::{Parser, Subcommand};
use std::path::Path;

/// Inspect an AI agent by its Agent Card and report typed evidence.
#[derive(Debug, Parser)]
#[command(name = "agentvetted", version, about)]
pub struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate an Agent Card from a URL or a file and report origin, content and signature evidence.
    Card(CardArgs),
    /// Check the Web Bot Auth signature on a captured HTTP request.
    Request(RequestArgs),
    /// Check the agent a User-Agent names against its vendor's published addresses.
    Claim(ClaimArgs),
    /// Make an Ed25519 key pair for an agent to sign its requests with.
    Keygen(KeygenArgs),
    /// Write an agent's public key directory, or check the live one.
    Publish(PublishArgs),
}

/// Run the parsed command and return the process exit code.
pub async fn run(cli: Cli) -> u8 {
    match cli.command {
        Command::Card(args) => card(args).await,
        Command::Request(args) => request(args).await,
        Command::Claim(args) => claim(args).await,
        Command::Keygen(args) => keygen::run(&args),
        Command::Publish(args) => publish::run(args).await,
    }
}

async fn card(args: CardArgs) -> u8 {
    let source = match (&args.file, &args.url) {
        (Some(path), _) => Source::File(path.clone()),
        (None, Some(url)) => Source::Url(url.clone()),
        (None, None) => return output::fatal("give a card URL or --file"),
    };
    let subject = source.to_string();
    let keys = match args.keys.as_deref().map(trusted_keys).transpose() {
        Ok(keys) => keys,
        Err(e) => return output::input_error(&subject, &e, args.json),
    };
    match input::load(&source, args.follow_redirects).await {
        Err(e) => output::input_error(&subject, &e.to_string(), args.json),
        Ok(loaded) => {
            let card = agentvetted_card::check(&loaded.bytes, args.schema.version());
            let mut report = Report::new(subject, loaded.origin, card);
            let keys = match (&keys, args.no_key_fetch) {
                (Some(set), _) => CardKeys::Trusted(set),
                (None, true) => CardKeys::Offline,
                (None, false) => CardKeys::Fetch,
            };
            evidence::attach(&mut report, &source, &loaded.bytes, &args.origin, keys).await;
            output::report(&report, args.json);
            if let Some(path) = &args.sarif
                && let Err(e) = sarif::write(path, &report, &loaded.bytes)
            {
                return output::fatal(&format!("cannot write SARIF: {e}"));
            }
            exit_code(report.card.outcome, args.strict)
        }
    }
}

fn trusted_keys(path: &Path) -> Result<KeySet, String> {
    KeySet::parse(&keys::read(path)?).map_err(|e| format!("{}: {e}", path.display()))
}

async fn request(args: RequestArgs) -> u8 {
    let subject = args.from.display().to_string();
    let keys = args.keys.as_deref();
    let authority = args.authority.as_deref();
    match crate::request::check(&args.from, keys, authority, args.peer).await {
        Err(e) => output::input_error(&subject, &e, args.json),
        Ok(report) => {
            output::request(&report, args.json);
            exit_code(report.outcome, args.strict)
        }
    }
}

async fn claim(args: ClaimArgs) -> u8 {
    match crate::claim::check(&args).await {
        Err(e) => output::input_error(&args.user_agent, &e, args.json),
        Ok(report) => {
            output::claim(&report, args.json);
            exit_code(report.outcome, false)
        }
    }
}

/// The exit code for `outcome`.
pub fn exit_code(outcome: Outcome, strict: bool) -> u8 {
    match outcome {
        Outcome::Fail => exit::FAILED,
        Outcome::Warn if strict => exit::WARNINGS,
        Outcome::Pass | Outcome::Warn => exit::OK,
    }
}
