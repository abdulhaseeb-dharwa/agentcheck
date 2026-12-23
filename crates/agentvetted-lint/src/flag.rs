//! Lint findings as `content_flag` evidence records.

use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType, Finding, Severity};
use agentvetted_origin::DomainClaim;
use serde_json::Value;

/// Content flags for the raw card, one evidence record per lint finding.
/// The detail starts with the JSON Pointer the flag is about.
#[must_use]
pub fn content_flags(raw: &Value, claims: &[DomainClaim]) -> Vec<EvidenceRecord> {
    crate::lint(raw, claims).iter().map(content_flag).collect()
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
