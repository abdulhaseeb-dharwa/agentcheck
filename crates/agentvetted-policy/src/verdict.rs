//! A policy's answer about one agent, with the evidence behind it.

use crate::{Decision, Identity};
use agentvetted_core::{EvidenceRecord, EvidenceType, Rating};
use serde::Serialize;

/// What a policy decided about one agent, and why.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Verdict {
    /// Allow, deny or ask.
    pub decision: Decision,
    /// Why, one of the codes in [`crate::reason`].
    pub reason: &'static str,
    /// The signer's key id, when its signature verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keyid: Option<String>,
    /// The operator's host, when it was proved (by keys fetched from it, or
    /// by a card fetched from it over HTTPS).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// The agent whose `User-Agent` claim matched its vendor's addresses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claimed: Option<String>,
    /// For a request: verified, claimed and matched, claimed but wrong, or
    /// unknown. Not set for a card.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rating: Option<Rating>,
    /// The evidence the decision was made from.
    pub evidence: Vec<EvidenceRecord>,
}

impl Verdict {
    /// The verdict for `who`, rated when the evidence is about a request
    /// (a request signature or a claim check).
    pub(crate) fn new(
        (decision, reason): (Decision, &'static str),
        who: Identity,
        evidence: Vec<EvidenceRecord>,
    ) -> Self {
        let about_request = evidence.iter().any(|e| {
            matches!(
                e.evidence_type,
                EvidenceType::KeyPossession | EvidenceType::AgentClaim
            )
        });
        Self {
            decision,
            reason,
            keyid: who.keyid,
            operator: who.operator.map(|h| h.to_string()),
            claimed: who.claimed,
            rating: about_request.then(|| Rating::from_evidence(&evidence)),
            evidence,
        }
    }

    /// Whether the agent may go ahead (`allow` or `ask`).
    #[must_use]
    pub fn proceeds(&self) -> bool {
        self.decision != Decision::Deny
    }
}
