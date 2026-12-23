//! Command-line arguments for each command.

use agentvetted_card::SchemaVersion;
use agentvetted_origin::{Challenge, DomainClaim};
use clap::{ArgGroup, Args, ValueEnum};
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
    /// The address the request came from: when it is unsigned, check the
    /// agent its `User-Agent` names against the vendor's addresses.
    #[arg(long, value_name = "IP")]
    pub peer: Option<std::net::IpAddr>,
    /// Print the report as JSON.
    #[arg(long)]
    pub json: bool,
    /// Exit 2 when there are warnings but no failures.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Args)]
pub struct ClaimArgs {
    /// The `User-Agent` header, quoted.
    #[arg(long, value_name = "HEADER")]
    pub user_agent: String,
    /// The address the request came from.
    #[arg(long, value_name = "IP")]
    pub ip: std::net::IpAddr,
    /// Use this range list file for the agents named, instead of fetching
    /// the vendor's.
    #[arg(long, value_name = "PATH")]
    pub ranges: Option<PathBuf>,
    /// Skip the reverse DNS check; only range lists count.
    #[arg(long)]
    pub no_reverse_dns: bool,
    /// Print the report as JSON.
    #[arg(long)]
    pub json: bool,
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

#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// Where to write the private key, as a JWK. An existing file is never
    /// overwritten. Keep it out of version control.
    #[arg(long, value_name = "PATH", default_value = "agent-key.jwk")]
    pub out: PathBuf,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("mode").required(true).args(["out", "check"])))]
pub struct PublishArgs {
    /// The private key file written by `agentvetted keygen`.
    #[arg(long, value_name = "PATH")]
    pub key: PathBuf,
    /// Write the public key directory under this folder, at
    /// `.well-known/http-message-signatures-directory`, ready to upload.
    #[arg(long, value_name = "DIR")]
    pub out: Option<PathBuf>,
    /// Check the live key directory of this agent (`https://agent.example`):
    /// fetch it as a server would and verify a request signed with the key.
    #[arg(long, value_name = "URL")]
    pub check: Option<String>,
    /// Print the check report as JSON.
    #[arg(long, requires = "check")]
    pub json: bool,
}
