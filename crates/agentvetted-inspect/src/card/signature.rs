//! Card signature evidence: one record per JWS, or `not_signed`.

use crate::keys;
use agentvetted_core::{EvidenceRecord, EvidenceStatus};
use agentvetted_origin::{DomainClaim, HostName};
use agentvetted_sig::card::{self, CardSignature};
use agentvetted_sig::{KeySet, Payloads};
use serde_json::Value;
use std::collections::HashMap;
use time::OffsetDateTime;
use url::Url;

/// Reason when a verified signature's key URL is outside the agent's domains.
pub const KEY_OUTSIDE: &str = "key_outside_claimed_domains";

/// Where card signature keys come from.
#[derive(Clone, Copy)]
pub enum CardKeys<'a> {
    /// A key set the user trusts; nothing is fetched.
    Trusted(&'a KeySet),
    /// Each signature's `jku`, fetched through the safe fetcher.
    Fetch,
    /// Nowhere: signatures report `key_unavailable`.
    Offline,
}

/// Check every signature on `raw`, one record each, or `not_signed`. Keys fetched from a `jku` must come from
/// a host inside `claims`: a failure for domains the user gave (`given`), a
/// warning for derived ones.
pub async fn signature_evidence(
    raw: &Value,
    claims: &[DomainClaim],
    given: bool,
    keys: CardKeys<'_>,
) -> Vec<EvidenceRecord> {
    let (list, skipped) = card::signatures(raw);
    if list.is_empty() {
        return vec![card::not_signed()];
    }
    let payloads = Payloads::new(raw);
    let now = OffsetDateTime::now_utc();
    let mut fetched: HashMap<Url, Result<KeySet, String>> = HashMap::new();
    let mut out = Vec::new();
    for sig in &list {
        let (record, why) = match keys {
            CardKeys::Trusted(set) => (sig.check(&payloads, Some(set), now), None),
            CardKeys::Offline => (sig.check(&payloads, None, now), None),
            CardKeys::Fetch => {
                let got = fetch_for(sig, &mut fetched).await;
                let record = sig.check(&payloads, got.as_ref().ok(), now);
                (bind(record, claims, given), got.err())
            }
        };
        out.push(keys::explain(record, why.as_deref()));
    }
    if skipped {
        out.push(card::too_many());
    }
    out
}

fn key_url(sig: &CardSignature) -> Option<Url> {
    sig.header.as_ref().ok()?.jku.clone()
}

async fn fetch_for(
    sig: &CardSignature,
    cache: &mut HashMap<Url, Result<KeySet, String>>,
) -> Result<KeySet, String> {
    let url = key_url(sig).ok_or_else(|| "no jku to fetch keys from".to_owned())?;
    if let Some(hit) = cache.get(&url) {
        return hit.clone();
    }
    let set = match keys::fetch(&url).await {
        Ok(bytes) => KeySet::parse(&bytes)
            .map_err(|e| format!("bad key set: {e}"))
            .and_then(non_empty),
        Err(e) => Err(format!("key fetch failed: {e}")),
    };
    cache.insert(url, set.clone());
    set
}

fn non_empty(set: KeySet) -> Result<KeySet, String> {
    if set.is_empty() {
        return Err("the key set has no keys".to_owned());
    }
    Ok(set)
}

/// A verified signature whose key URL host no claim covers is downgraded.
fn bind(mut record: EvidenceRecord, claims: &[DomainClaim], given: bool) -> EvidenceRecord {
    if record.status != EvidenceStatus::Verified {
        return record;
    }
    let host = record.host.as_deref().and_then(|h| HostName::parse(h).ok());
    if host.is_some_and(|h| claims.iter().any(|c| c.covers(&h))) {
        return record;
    }
    record.status = if given {
        EvidenceStatus::Failed
    } else {
        EvidenceStatus::Warning
    };
    record.reason = Some(KEY_OUTSIDE.to_owned());
    record
}
