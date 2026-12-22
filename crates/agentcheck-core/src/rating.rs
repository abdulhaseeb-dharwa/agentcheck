//! The one rating every checked request gets.

use crate::{EvidenceRecord, EvidenceStatus, EvidenceType};
use serde::{Deserialize, Serialize};

/// How far a request's claim about who sent it was checked. New ratings
/// may be added in a minor release; treat one you don't know as `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Rating {
    /// A Web Bot Auth signature verified.
    Verified,
    /// Unsigned, but the agent named in `User-Agent` came from an address
    /// its vendor publishes.
    ClaimedMatched,
    /// Unsigned, and the agent named in `User-Agent` came from an address
    /// its vendor does not publish: the name is spoofed.
    ClaimedWrong,
    /// Nothing could be checked: no known agent named, no peer address, or
    /// the vendor's list was out of date.
    Unknown,
}

impl Rating {
    /// The rating for a request's evidence. A verified request signature
    /// wins; then the `agent_claim` record decides.
    #[must_use]
    pub fn from_evidence(records: &[EvidenceRecord]) -> Self {
        let has = |kind, status| {
            records
                .iter()
                .any(|r| r.evidence_type == kind && r.status == status)
        };
        if has(EvidenceType::KeyPossession, EvidenceStatus::Verified) {
            Rating::Verified
        } else if has(EvidenceType::AgentClaim, EvidenceStatus::Verified) {
            Rating::ClaimedMatched
        } else if has(EvidenceType::AgentClaim, EvidenceStatus::Failed) {
            Rating::ClaimedWrong
        } else {
            Rating::Unknown
        }
    }
}
