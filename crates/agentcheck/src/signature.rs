//! Card signature evidence: one record per JWS, or `not_signed`.

use crate::keys;
use agentcheck_core::{EvidenceRecord, EvidenceStatus};
use agentcheck_origin::{DomainClaim, HostName};
use agentcheck_sig::card::{self, CardSignature};
use agentcheck_sig::{KeySet, Payloads};
use serde_json::Value;
use std::collections::HashMap;
use time::OffsetDateTime;
use url::Url;

/// Reason when a verified signature's key URL is outside the agent's domains.
pub const KEY_OUTSIDE: &str = "key_outside_claimed_domains";

/// Where card signature keys come from.
#[derive(Clone, Copy)]
pub enum Keys<'a> {
    /// A key set the user trusts; nothing is fetched.
    Trusted(&'a KeySet),
    /// Each signature's `jku`, fetched through the safe fetcher.
    Fetch,
    /// Nowhere: signatures report `key_unavailable`.
    Offline,
}

/// Check every signature on `raw`. Keys fetched from a `jku` must come from
/// a host inside `claims`: a failure for domains the user gave (`given`), a
/// warning for derived ones.
pub async fn evidence(
    raw: &Value,
    claims: &[DomainClaim],
    given: bool,
    keys: Keys<'_>,
) -> Vec<EvidenceRecord> {
    let (list, skipped) = card::signatures(raw);
    if list.is_empty() {
        return vec![card::not_signed()];
    }
    let payloads = Payloads::new(raw);
    let now = OffsetDateTime::now_utc();
    let mut fetched: HashMap<Url, Option<KeySet>> = HashMap::new();
    let mut out = Vec::new();
    for sig in &list {
        let fetched_keys;
        let set = match keys {
            Keys::Trusted(set) => Some(set),
            Keys::Offline => None,
            Keys::Fetch => {
                fetched_keys = fetch_for(sig, &mut fetched).await;
                fetched_keys.as_ref()
            }
        };
        let record = sig.check(&payloads, set, now);
        let fetched_from_jku = matches!(keys, Keys::Fetch);
        out.push(if fetched_from_jku {
            bind(record, claims, given)
        } else {
            record
        });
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
    cache: &mut HashMap<Url, Option<KeySet>>,
) -> Option<KeySet> {
    let url = key_url(sig)?;
    if let Some(hit) = cache.get(&url) {
        return hit.clone();
    }
    let set = keys::fetch(&url)
        .await
        .ok()
        .and_then(|b| KeySet::parse(&b).ok());
    cache.insert(url, set.clone());
    set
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
