//! Evidence records for card signatures.

use super::{MAX_SIGNATURES, METHOD};
use crate::jws::Header;
use crate::reason;
use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType};
use time::OffsetDateTime;

/// The record for a card that declares no signatures.
#[must_use]
pub fn not_signed() -> EvidenceRecord {
    EvidenceRecord::new(
        EvidenceType::CardSignature,
        METHOD,
        EvidenceStatus::NotPresent,
    )
    .with_reason(reason::NOT_SIGNED)
}

/// The warning added when signatures past [`MAX_SIGNATURES`] were skipped.
#[must_use]
pub fn too_many() -> EvidenceRecord {
    fail(EvidenceStatus::Warning, reason::TOO_MANY).with_detail(format!(
        "only the first {MAX_SIGNATURES} signatures were checked"
    ))
}

pub(super) fn verified(form: &str, h: &Header, now: OffsetDateTime) -> EvidenceRecord {
    let mut r = EvidenceRecord::new(
        EvidenceType::CardSignature,
        METHOD,
        EvidenceStatus::Verified,
    )
    .with_detail(format!(
        "kid={} alg={} payload={form}",
        h.kid,
        h.alg.as_str()
    ));
    r.verified_at = Some(now);
    r.expires_at = h
        .exp
        .and_then(|e| OffsetDateTime::from_unix_timestamp(e).ok());
    r
}

pub(super) fn fail(status: EvidenceStatus, why: &str) -> EvidenceRecord {
    EvidenceRecord::new(EvidenceType::CardSignature, METHOD, status).with_reason(why)
}
