//! Card evidence: origin control, content flags and signatures.

mod remote;
mod signature;

pub use remote::{CARD_PATH, CardInspection, inspect_url};
pub use signature::{CardKeys, KEY_OUTSIDE, signature_evidence};

use agentcheck_core::{EvidenceRecord, EvidenceStatus, EvidenceType, Finding, Severity};
use agentcheck_origin::{Binder, CardFetch, DomainClaim, HostProof};
use serde_json::Value;
use time::OffsetDateTime;

/// Origin evidence for the card host (when it was fetched) and for each
/// endpoint URL, against `claims`, with `proofs` for hosts outside them.
#[must_use]
pub fn origin_evidence(
    claims: &[DomainClaim],
    fetch: Option<&CardFetch>,
    urls: &[&str],
    proofs: &[HostProof],
) -> Vec<EvidenceRecord> {
    let now = OffsetDateTime::now_utc();
    let binder = Binder {
        claims,
        proofs,
        now,
    };
    let mut out = vec![binder.card(fetch)];
    out.extend(binder.endpoints(urls.iter().copied()));
    out
}

/// Content flags for the raw card, one evidence record per lint finding.
#[must_use]
pub fn content_flags(raw: &Value, claims: &[DomainClaim]) -> Vec<EvidenceRecord> {
    let findings = agentcheck_lint::lint(raw, claims);
    findings.iter().map(content_flag).collect()
}

fn content_flag(f: &Finding) -> EvidenceRecord {
    let path = if f.path.is_empty() { "/" } else { &f.path };
    let status = match f.severity {
        Severity::Info => EvidenceStatus::Info,
        Severity::Warning | Severity::Error => EvidenceStatus::Warning,
    };
    EvidenceRecord::new(EvidenceType::ContentFlag, "lint", status)
        .with_reason(f.code.clone())
        .with_detail(format!("{path}: {}", f.message))
}
