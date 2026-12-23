//! Evidence records in the AgentMesh v0.2 shape.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// The kind of fact an evidence record is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EvidenceType {
    /// The card was served from a host the agent's domain controls.
    CardOriginControl,
    /// A declared endpoint host is controlled by the agent's domain.
    EndpointOriginControl,
    /// A signature over the canonical card.
    CardSignature,
    /// A content lint finding.
    ContentFlag,
    /// Control of a domain, as AgentMesh records it.
    DomainControl,
    /// Proof of possession of a key.
    KeyPossession,
    /// An agent named in `User-Agent`, checked against its vendor's
    /// published IP ranges or reverse DNS.
    AgentClaim,
}

/// The outcome of one piece of evidence.
///
/// The first five match AgentMesh; `not_present`, `warning` and
/// `acknowledged` are agentvetted additions AgentMesh can map onto its enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EvidenceStatus {
    /// Check has not completed.
    Pending,
    /// The fact was verified.
    Verified,
    /// The check ran and the fact does not hold.
    Failed,
    /// Valid once, but its window has passed.
    Expired,
    /// Withdrawn.
    Revoked,
    /// The thing to check is not there.
    NotPresent,
    /// Worth a human look, not a failure.
    Warning,
    /// Context only; never changes the outcome.
    Info,
    /// A failure an administrator acknowledged.
    Acknowledged,
}

/// One typed fact about an agent, with how it was established.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    /// What the record is about.
    #[serde(rename = "type")]
    pub evidence_type: EvidenceType,
    /// How it was established, for example `https_fetch`.
    pub method: String,
    /// Outcome.
    pub status: EvidenceStatus,
    /// Host the record is about, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Machine-readable reason for a non-verified status, for example
    /// `outside_claimed_domains`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Human-readable detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// When the fact was verified.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<OffsetDateTime>,
    /// When the evidence stops being valid.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<OffsetDateTime>,
}

impl EvidenceRecord {
    /// A record with no host, detail or timestamps.
    #[must_use]
    pub fn new(kind: EvidenceType, method: impl Into<String>, status: EvidenceStatus) -> Self {
        Self {
            evidence_type: kind,
            method: method.into(),
            status,
            host: None,
            reason: None,
            detail: None,
            verified_at: None,
            expires_at: None,
        }
    }

    /// Set the host the record is about.
    #[must_use]
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    /// Set the machine-readable reason.
    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Set the human-readable detail.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}
