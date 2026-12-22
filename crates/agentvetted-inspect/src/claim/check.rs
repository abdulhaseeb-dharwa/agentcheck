//! One request's claim, checked agent by agent.

use super::ClaimChecker;
use super::lists::ListState;
use super::reverse::Dns;
use agentvetted_claim::{KnownAgent, claimed_agents, record};
use agentvetted_core::{EvidenceRecord, EvidenceStatus};
use std::net::IpAddr;
use time::OffsetDateTime;

/// What the claim check learned about one request.
#[derive(Debug, Clone)]
pub struct ClaimInspection {
    /// The `agent_claim` evidence.
    pub evidence: EvidenceRecord,
    /// The agent's name, only when its claim matched.
    pub agent: Option<String>,
}

/// What the range list says: in it, not in it, or no usable list (why, reason).
enum Range {
    In(String),
    Out,
    Unusable(&'static str, String),
}

impl ClaimChecker {
    /// Check the agents `user_agent` names against `peer`, at time `now`.
    /// A match on any named agent wins; otherwise a mismatch on any of them
    /// fails the claim; otherwise it is `unknown`.
    pub async fn check(
        &self,
        user_agent: Option<&str>,
        peer: Option<IpAddr>,
        now: OffsetDateTime,
    ) -> ClaimInspection {
        let claimed = claimed_agents(user_agent.unwrap_or(""), &self.agents);
        let Some(first) = claimed.first() else {
            return ClaimInspection::of(record::not_present(), None);
        };
        let Some(ip) = peer else {
            let why = "the peer address is not known";
            return ClaimInspection::of(
                record::unknown(first.name(), record::NO_PEER_ADDRESS, why),
                None,
            );
        };
        let mut seen = Vec::new();
        for agent in claimed {
            let found = self.check_agent(agent, ip, now).await;
            if found.status == EvidenceStatus::Verified {
                return ClaimInspection::of(found, Some(agent.name().to_owned()));
            }
            seen.push(found);
        }
        let failed = seen.iter().position(|r| r.status == EvidenceStatus::Failed);
        ClaimInspection::of(seen.swap_remove(failed.unwrap_or(0)), None)
    }

    async fn check_agent(
        &self,
        agent: &KnownAgent,
        ip: IpAddr,
        now: OffsetDateTime,
    ) -> EvidenceRecord {
        let name = agent.name();
        let range = self.range(agent, ip, now).await;
        let in_range = matches!(range, Range::In(_));
        let dns = match &self.dns {
            Some(dns) if !in_range && !agent.reverse_dns().is_empty() => {
                Some(self.reverse.check(dns.as_ref(), agent, ip, now).await)
            }
            _ => None,
        };
        match (range, dns) {
            (Range::In(url), _) => {
                record::matched(name, ip, record::IP_RANGE, &format!("in the list at {url}"))
            }
            (_, Some(Dns::Confirmed(host))) => record::matched(
                name,
                ip,
                record::REVERSE_DNS,
                &format!("reverse DNS is {host}"),
            )
            .with_host(host),
            (Range::Out, _) => {
                record::wrong(name, ip, record::IP_RANGE, "not in the vendor's range list")
            }
            (_, Some(Dns::Denied(why))) => record::wrong(name, ip, record::REVERSE_DNS, &why),
            (Range::Unusable(reason, why), Some(Dns::NoAnswer(dns))) => {
                record::unknown(name, reason, &format!("{why}; {dns}"))
            }
            (Range::Unusable(reason, why), _) => record::unknown(name, reason, &why),
        }
    }

    async fn range(&self, agent: &KnownAgent, ip: IpAddr, now: OffsetDateTime) -> Range {
        let Some(url) = agent.ranges() else {
            let why = "the vendor publishes no range list".to_owned();
            return Range::Unusable(record::RANGE_LIST_UNAVAILABLE, why);
        };
        match self.lists.get(url, now).await {
            ListState::Fresh(list) if list.contains(ip) => Range::In(url.to_owned()),
            ListState::Fresh(_) => Range::Out,
            ListState::Stale(why) => Range::Unusable(record::RANGE_LIST_STALE, why),
            ListState::Missing(why) => Range::Unusable(record::RANGE_LIST_UNAVAILABLE, why),
        }
    }
}

impl ClaimInspection {
    fn of(evidence: EvidenceRecord, agent: Option<String>) -> Self {
        Self { evidence, agent }
    }
}
