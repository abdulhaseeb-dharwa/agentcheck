//! Command-line arguments for each command.

use agentcheck_card::SchemaVersion;
use agentcheck_origin::{Challenge, DomainClaim};
use clap::{Args, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Args)]
pub struct RequestArgs {
    /// The request as a `.http` file: request line, headers, blank line, body.
    #[arg(long, value_name = "PATH")]
    pub from: PathBuf,
    /// Trust only the keys in this JWK Set file instead of fetching the
    /// signer's key directory.
    #[arg(long, value_name = "PATH")]
    pub keys: Option<PathBuf>,
    /// Fail unless the request was signed for this host (and port, if not 443).
    #[arg(long, value_name = "HOST")]
    pub authority: Option<String>,
    /// Print the report as JSON.
    #[arg(long)]
    pub json: bool,
    /// Exit 2 when there are warnings but no failures.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Args)]
pub struct CardArgs {
    /// HTTPS URL of the Agent Card.
    #[arg(required_unless_present = "file", conflicts_with = "file")]
    pub url: Option<String>,
    /// Read the card from a local file instead.
    #[arg(long, value_name = "PATH")]
    pub file: Option<PathBuf>,
    /// Print the report as JSON.
    #[arg(long)]
    pub json: bool,
    /// Also write the findings as a SARIF 2.1.0 log to this file, for
    /// code-scanning views.
    #[arg(long, value_name = "PATH")]
    pub sarif: Option<PathBuf>,
    /// Exit 2 when there are warnings but no failures.
    #[arg(long)]
    pub strict: bool,
    /// Schema to check against.
    #[arg(long, value_enum, default_value_t = SchemaArg::Auto)]
    pub schema: SchemaArg,
    /// Redirects to follow (each re-vetted), 0 to 3.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=3))]
    pub follow_redirects: u8,
    /// Trust only the keys in this JWK Set file for card signatures, instead
    /// of fetching each signature's `jku`.
    #[arg(long, value_name = "PATH")]
    pub keys: Option<PathBuf>,
    /// Do not fetch signing keys; signatures without `--keys` report
    /// `key_unavailable`.
    #[arg(long, conflicts_with = "keys")]
    pub no_key_fetch: bool,
    #[command(flatten)]
    pub origin: OriginArgs,
}

/// Which domains the agent belongs to, and how to prove other hosts.
#[derive(Debug, Clone, Args)]
pub struct OriginArgs {
    /// Domain the agent belongs to, with every name under it: `acme.com`
    /// (same as `*.acme.com`). Repeatable. Default: the registrable domain
    /// of `provider.url` (unless on a shared site such as github.com), else
    /// of the card host.
    #[arg(long = "domain", value_name = "DOMAIN")]
    pub domains: Vec<DomainClaim>,
    /// AgentMesh-style challenge `TOKEN:VALUE` for hosts outside those
    /// domains: checked at `https://<host>/.well-known/agentmesh-challenge/TOKEN`,
    /// then as a TXT record at `_agentmesh-challenge.<host>`.
    #[arg(long, value_name = "TOKEN:VALUE")]
    pub challenge: Option<Challenge>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SchemaArg {
    Auto,
    #[value(name = "1.0")]
    V1_0,
    #[value(name = "0.3.0")]
    V0_3,
}

impl SchemaArg {
    pub fn version(self) -> Option<SchemaVersion> {
        match self {
            SchemaArg::Auto => None,
            SchemaArg::V1_0 => Some(SchemaVersion::V1_0),
            SchemaArg::V0_3 => Some(SchemaVersion::V0_3),
        }
    }
}
