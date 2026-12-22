//! Inspect and verify one Web Bot Auth signature on a request.

use super::check::{CLOCK_SKEW, RequestCheck};
use super::keys::{KeySource, RequestKeys};
use super::message::{Message, authority};
use super::outcome::{failure, record, verified};
use crate::error::clip;
use crate::reason;
use agentvetted_core::{EvidenceRecord, EvidenceStatus};
use http::Request;
use web_bot_auth::WebBotAuthVerifier;
use web_bot_auth::message_signatures::ParameterDetails;

/// Evidence method for request signatures.
pub const METHOD: &str = "web_bot_auth";

/// A request carrying a well-formed Web Bot Auth signature, not yet verified.
pub struct SignedRequest {
    verifier: WebBotAuthVerifier,
    details: ParameterDetails,
    authority: Option<String>,
    sources: Vec<KeySource>,
}

/// Find the request's Web Bot Auth signature. A request without one, or
/// with a malformed one, gives its final evidence record instead.
///
/// # Errors
///
/// The `not_present` or `failed` record when there is nothing to verify.
pub fn inspect<B>(req: &Request<B>) -> Result<SignedRequest, Box<EvidenceRecord>> {
    if !req.headers().contains_key("signature-input") {
        return Err(Box::new(record(
            EvidenceStatus::NotPresent,
            reason::NOT_SIGNED,
        )));
    }
    if !super::tag::has_web_bot_auth(req) {
        return Err(Box::new(record(
            EvidenceStatus::NotPresent,
            reason::NOT_WEB_BOT_AUTH,
        )));
    }
    let verifier = WebBotAuthVerifier::parse(&Message(req)).map_err(|e| Box::new(failure(&e)))?;
    let details = verifier.get_parsed_label().base.parameters.details.clone();
    let sources = verifier
        .get_signature_agents()
        .iter()
        .filter_map(KeySource::from_link);
    let sources = sources.collect();
    Ok(SignedRequest {
        verifier,
        details,
        authority: authority(req),
        sources,
    })
}

impl SignedRequest {
    /// Where the signer's keys can be fetched, from `Signature-Agent`.
    #[must_use]
    pub fn key_sources(&self) -> &[KeySource] {
        &self.sources
    }

    /// The signature's `keyid` (a JWK thumbprint).
    #[must_use]
    pub fn keyid(&self) -> Option<&str> {
        self.details.keyid.as_deref()
    }

    /// Verify against `keys` (`None` when none could be obtained).
    #[must_use]
    pub fn verify(self, keys: Option<&RequestKeys>, check: &RequestCheck<'_>) -> EvidenceRecord {
        let host = self
            .sources
            .first()
            .and_then(|s| s.url().host_str().map(str::to_owned));
        let keyid = clip(self.keyid().unwrap_or(""));
        let mut r = self.judge(keys, check);
        r.host = host;
        r.detail.get_or_insert_with(|| format!("keyid={keyid}"));
        r
    }

    fn judge(self, keys: Option<&RequestKeys>, check: &RequestCheck<'_>) -> EvidenceRecord {
        let now = check.now.unix_timestamp();
        let (created, expires) = (self.details.created.unwrap_or(0), self.details.expires);
        let expires = expires.unwrap_or(0);
        if created > now + CLOCK_SKEW {
            return record(EvidenceStatus::Failed, reason::NOT_YET_VALID);
        }
        if expires <= now {
            return record(EvidenceStatus::Expired, reason::EXPIRED);
        }
        if let Some(want) = check.authority
            && !self
                .authority
                .as_deref()
                .is_some_and(|a| a.eq_ignore_ascii_case(want))
        {
            let got = clip(self.authority.as_deref().unwrap_or("none"));
            return record(EvidenceStatus::Failed, reason::WRONG_AUTHORITY)
                .with_detail(format!("signed for {got}, expected {}", clip(want)));
        }
        let Some(keys) = keys.filter(|k| !k.is_empty()) else {
            return record(EvidenceStatus::Warning, reason::KEY_UNAVAILABLE);
        };
        let (keyid, nonce) = (self.details.keyid.clone(), self.details.nonce.clone());
        if let Err(e) = self.verifier.verify_ignore_expiry(&keys.ring, None) {
            return failure(&e);
        }
        if let (Some(store), Some(nonce)) = (check.nonces, nonce)
            && !store.insert(keyid.as_deref().unwrap_or(""), &nonce, expires, now)
        {
            return record(EvidenceStatus::Failed, reason::REPLAYED_NONCE);
        }
        verified(check.now, created, expires)
    }
}
