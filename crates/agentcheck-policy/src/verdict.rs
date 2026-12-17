//! A policy's answer about one agent, with the evidence behind it.

use crate::Decision;
use agentcheck_core::EvidenceRecord;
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
    /// The evidence the decision was made from.
    pub evidence: Vec<EvidenceRecord>,
}

impl Verdict {
    /// Whether the agent may go ahead (`allow` or `ask`).
    #[must_use]
    pub fn proceeds(&self) -> bool {
        self.decision != Decision::Deny
    }
}
