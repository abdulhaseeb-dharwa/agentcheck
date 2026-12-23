//! The `agent_claim` evidence for each outcome of a claim check, and the
//! reason codes it uses.

use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType};
use std::net::IpAddr;

/// Method: the address is in the vendor's published range list.
pub const IP_RANGE: &str = "ip_range";
/// Method: the PTR name is under the vendor's domain and resolves back.
pub const REVERSE_DNS: &str = "reverse_dns";
/// Method: only the `User-Agent` was read.
pub const USER_AGENT: &str = "user_agent";

/// Reason: the address is in neither the range list nor the reverse DNS.
pub const CLAIM_MISMATCH: &str = "claim_mismatch";
/// Reason: the `User-Agent` names no known agent.
pub const NO_KNOWN_AGENT: &str = "no_known_agent";
/// Reason: the peer address was not available.
pub const NO_PEER_ADDRESS: &str = "no_peer_address";
/// Reason: the cached range list is older than allowed.
pub const RANGE_LIST_STALE: &str = "range_list_stale";
/// Reason: no range list could be read, and reverse DNS gave no answer.
pub const RANGE_LIST_UNAVAILABLE: &str = "range_list_unavailable";

/// The claim held: `agent` sent from `ip`, shown by `method`.
#[must_use]
pub fn matched(agent: &str, ip: IpAddr, method: &str, how: &str) -> EvidenceRecord {
    record(method, EvidenceStatus::Verified).with_detail(format!("{agent} from {ip}: {how}"))
}

/// The claim is false: `ip` is not one of `agent`'s addresses.
#[must_use]
pub fn wrong(agent: &str, ip: IpAddr, method: &str, why: &str) -> EvidenceRecord {
    record(method, EvidenceStatus::Failed)
        .with_reason(CLAIM_MISMATCH)
        .with_detail(format!("{agent} from {ip}: {why}"))
}

/// The claim could not be checked, for `reason`; context only.
#[must_use]
pub fn unknown(agent: &str, reason: &str, why: &str) -> EvidenceRecord {
    record(USER_AGENT, EvidenceStatus::Info)
        .with_reason(reason)
        .with_detail(format!("{agent}: {why}"))
}

/// The `User-Agent` names no known agent.
#[must_use]
pub fn not_present() -> EvidenceRecord {
    record(USER_AGENT, EvidenceStatus::NotPresent).with_reason(NO_KNOWN_AGENT)
}

fn record(method: &str, status: EvidenceStatus) -> EvidenceRecord {
    EvidenceRecord::new(EvidenceType::AgentClaim, method, status)
}
