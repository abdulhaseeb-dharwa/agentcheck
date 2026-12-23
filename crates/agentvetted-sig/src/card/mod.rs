//! Signed Agent Cards: one evidence record per JWS in `signatures`.

mod record;

pub use record::{not_signed, too_many};

use crate::jwk::KeySet;
use crate::jws::{self, Header};
use crate::payload::Payloads;
use crate::reason;
use agentvetted_core::{EvidenceRecord, EvidenceStatus};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use record::{fail, verified};
use serde_json::Value;
use time::OffsetDateTime;

/// Most signatures checked on one card.
pub const MAX_SIGNATURES: usize = 8;
/// Evidence method for card signatures.
pub const METHOD: &str = "jws";

/// One entry of the card's `signatures` array.
#[derive(Debug, Clone)]
pub struct CardSignature {
    protected: String,
    signature: String,
    /// The decoded protected header, or why it is unusable.
    pub header: Result<Header, &'static str>,
}

/// The card's signatures, at most [`MAX_SIGNATURES`], and whether more were
/// skipped. Entries without string `protected` and `signature` members are
/// kept as malformed.
#[must_use]
pub fn signatures(card: &Value) -> (Vec<CardSignature>, bool) {
    let list = card.get("signatures").and_then(Value::as_array);
    let list = list.map_or(&[][..], Vec::as_slice);
    let parsed = list.iter().take(MAX_SIGNATURES).map(entry).collect();
    (parsed, list.len() > MAX_SIGNATURES)
}

fn entry(value: &Value) -> CardSignature {
    let text = |k| {
        value
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let (protected, signature) = (text("protected"), text("signature"));
    let header = if protected.is_empty() || signature.is_empty() {
        Err(reason::MALFORMED)
    } else {
        Header::decode(&protected)
    };
    CardSignature {
        protected,
        signature,
        header,
    }
}

impl CardSignature {
    /// Check the signature against `keys` (`None` when no keys could be
    /// obtained) at time `now`.
    #[must_use]
    pub fn check(
        &self,
        payloads: &Payloads,
        keys: Option<&KeySet>,
        now: OffsetDateTime,
    ) -> EvidenceRecord {
        let header = match &self.header {
            Ok(h) => h,
            Err(why) if *why == reason::UNSUPPORTED_ALG => return self.unchecked_alg(),
            Err(why) => return fail(EvidenceStatus::Failed, why),
        };
        let mut record = self.check_header(header, payloads, keys, now);
        if let Some(jku) = &header.jku {
            record.host = jku.host_str().map(str::to_owned);
        }
        if record.detail.is_none() {
            record.detail = Some(format!("kid={} alg={}", header.kid, header.alg.as_str()));
        }
        record
    }

    /// An algorithm agentvetted cannot check is a warning, not a failure:
    /// being unable to check a signature does not show that it is forged.
    fn unchecked_alg(&self) -> EvidenceRecord {
        let alg = jws::alg_name(&self.protected).unwrap_or_default();
        fail(EvidenceStatus::Warning, reason::UNSUPPORTED_ALG)
            .with_detail(format!("alg={alg} is not checked by agentvetted"))
    }

    fn check_header(
        &self,
        h: &Header,
        payloads: &Payloads,
        keys: Option<&KeySet>,
        now: OffsetDateTime,
    ) -> EvidenceRecord {
        if h.exp.is_some_and(|exp| exp <= now.unix_timestamp()) {
            return fail(EvidenceStatus::Expired, reason::EXPIRED);
        }
        let Some(keys) = keys.filter(|k| !k.is_empty()) else {
            return fail(EvidenceStatus::Warning, reason::KEY_UNAVAILABLE);
        };
        let Ok(sig) = URL_SAFE_NO_PAD.decode(&self.signature) else {
            return fail(EvidenceStatus::Failed, reason::MALFORMED);
        };
        let mut why = reason::UNKNOWN_KID;
        for key in keys.by_kid(&h.kid) {
            for (form, payload) in payloads.iter() {
                let input = format!("{}.{}", self.protected, URL_SAFE_NO_PAD.encode(payload));
                match jws::verify(h.alg, key, input.as_bytes(), &sig) {
                    Ok(true) => return verified(form.as_str(), h, now),
                    Ok(false) => why = reason::BAD_SIGNATURE,
                    Err(e) if why == reason::UNKNOWN_KID => why = e,
                    Err(_) => {}
                }
            }
        }
        fail(EvidenceStatus::Failed, why)
    }
}
