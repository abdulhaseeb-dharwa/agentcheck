//! Evidence records for request signatures.

use super::bot::METHOD;
use super::check::MAX_VALIDITY;
use crate::error::clip;
use crate::reason;
use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType};
use time::OffsetDateTime;
use web_bot_auth::{ImplementationError, WebBotAuthError};

pub(super) fn verified(now: OffsetDateTime, created: i64, expires: i64) -> EvidenceRecord {
    let mut r = if expires - created > MAX_VALIDITY {
        record(EvidenceStatus::Warning, reason::TOO_LONG)
    } else {
        EvidenceRecord::new(
            EvidenceType::KeyPossession,
            METHOD,
            EvidenceStatus::Verified,
        )
    };
    r.verified_at = Some(now);
    r.expires_at = OffsetDateTime::from_unix_timestamp(expires).ok();
    r
}

pub(super) fn failure(e: &ImplementationError) -> EvidenceRecord {
    let (status, why) = match e {
        ImplementationError::NoSuchKey => (EvidenceStatus::Failed, reason::UNKNOWN_KEY),
        ImplementationError::UnsupportedAlgorithm(_) => {
            (EvidenceStatus::Warning, reason::UNSUPPORTED_ALG)
        }
        ImplementationError::AlgorithmMismatch => (EvidenceStatus::Failed, reason::KEY_MISMATCH),
        ImplementationError::FailedToVerify(_)
        | ImplementationError::InvalidSignatureLength
        | ImplementationError::InvalidKeyLength => (EvidenceStatus::Failed, reason::BAD_SIGNATURE),
        ImplementationError::WebBotAuth(WebBotAuthError::SignatureIsExpired) => {
            (EvidenceStatus::Expired, reason::EXPIRED)
        }
        _ => (EvidenceStatus::Failed, reason::MALFORMED),
    };
    record(status, why).with_detail(clip(&e.to_string()))
}

pub(super) fn record(status: EvidenceStatus, why: &str) -> EvidenceRecord {
    EvidenceRecord::new(EvidenceType::KeyPossession, METHOD, status).with_reason(why)
}
