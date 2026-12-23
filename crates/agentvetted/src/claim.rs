//! The `claim` command: check the agent a `User-Agent` names against its
//! vendor's published addresses.

use crate::args::ClaimArgs;
use crate::report::Tool;
use agentvetted_claim::{KnownAgent, MAX_LIST_BYTES, claimed_agents};
use agentvetted_core::{EvidenceRecord, Outcome, REPORT_FORMAT_VERSION, Rating};
use agentvetted_inspect::claim::ClaimChecker;
use serde::Serialize;
use std::net::IpAddr;
use time::OffsetDateTime;

/// The report for one claim.
#[derive(Debug, Serialize)]
pub struct ClaimReport {
    /// Report format version.
    pub format_version: &'static str,
    /// Producer.
    pub tool: Tool,
    /// The `User-Agent` checked.
    pub subject: String,
    /// The address it came from.
    pub peer: IpAddr,
    /// Overall outcome: a spoofed claim fails.
    pub outcome: Outcome,
    /// Verified is never given here: there is no signature to check.
    pub rating: Rating,
    /// The agent whose claim matched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The `agent_claim` evidence.
    pub evidence: Vec<EvidenceRecord>,
}

/// Check `args.user_agent` from `args.ip`. With `--ranges`, that file is
/// the list for every agent the header names and nothing is fetched.
pub async fn check(args: &ClaimArgs) -> Result<ClaimReport, String> {
    let now = OffsetDateTime::now_utc();
    let mut checker = ClaimChecker::new();
    if let Some(path) = &args.ranges {
        let bytes = crate::input::read_capped(path, MAX_LIST_BYTES)?;
        checker = checker.without_list_fetch();
        let agents = KnownAgent::builtin();
        for agent in claimed_agents(&args.user_agent, &agents) {
            checker = checker
                .with_list(agent.name(), &bytes, now)
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    if args.no_reverse_dns {
        checker = checker.without_reverse_dns();
    }
    let found = checker
        .check(Some(&args.user_agent), Some(args.ip), now)
        .await;
    let evidence = vec![found.evidence];
    Ok(ClaimReport {
        format_version: REPORT_FORMAT_VERSION,
        tool: Tool::current(),
        subject: args.user_agent.clone(),
        peer: args.ip,
        outcome: Outcome::from_evidence(&evidence),
        rating: Rating::from_evidence(&evidence),
        agent: found.agent,
        evidence,
    })
}
