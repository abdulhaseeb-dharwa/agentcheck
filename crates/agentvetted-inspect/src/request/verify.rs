//! One request through the verifier.

use super::RequestVerifier;
use crate::keys;
use agentvetted_core::{EvidenceRecord, EvidenceStatus};
use agentvetted_origin::HostName;
use agentvetted_sig::request::{RequestCheck, RequestKeys, inspect};
use http::Request;
use std::sync::Arc;
use time::OffsetDateTime;
use url::Url;

/// What a verifier learned about one request.
#[derive(Debug, Clone)]
pub struct RequestInspection {
    /// The request signature evidence.
    pub evidence: EvidenceRecord,
    /// The signer's key id, only when the signature verified.
    pub keyid: Option<String>,
    /// The host whose key directory vouched for the signer, only when the
    /// signature verified with keys fetched from it (not trusted keys).
    pub operator: Option<HostName>,
    /// Where the keys were fetched from, if they were.
    pub key_source: Option<Url>,
}

/// A body-less copy of `req` (method, URI, headers) to verify, so a request
/// whose body is not `Sync` can still be checked across an await.
#[must_use]
pub fn head_of<B>(req: &Request<B>) -> Request<()> {
    let mut head = Request::new(());
    head.method_mut().clone_from(req.method());
    head.uri_mut().clone_from(req.uri());
    head.headers_mut().clone_from(req.headers());
    head
}

/// Keys for one request, why there are none, and where they came from.
struct Loaded {
    keys: Option<Arc<RequestKeys>>,
    why: Option<String>,
    source: Option<Url>,
}

impl RequestVerifier {
    /// Verify the Web Bot Auth signature on `req` at time `now`. An
    /// unsigned request gives a `not_present` record, never an error.
    pub async fn verify(&self, req: &Request<()>, now: OffsetDateTime) -> RequestInspection {
        let source = match inspect(req) {
            Err(done) => return RequestInspection::bare(*done),
            Ok(signed) => signed.key_sources().first().map(|s| s.url().clone()),
        };
        let loaded = self.keys_for(source).await;
        let signed = match inspect(req) {
            Err(done) => return RequestInspection::bare(*done),
            Ok(signed) => signed,
        };
        let keyid = signed.keyid().map(str::to_owned);
        let record = signed.verify(loaded.keys.as_deref(), &self.check(now));
        let record = keys::explain(record, loaded.why.as_deref());
        RequestInspection::judged(record, keyid, loaded.source)
    }

    fn check(&self, now: OffsetDateTime) -> RequestCheck<'_> {
        let mut check = RequestCheck::new(now);
        if let Some(authority) = &self.authority {
            check = check.expect_authority(authority);
        }
        if let Some(nonces) = &self.nonces {
            check = check.with_nonces(nonces);
        }
        check
    }

    async fn keys_for(&self, source: Option<Url>) -> Loaded {
        let none = |why: &str, source| Loaded {
            keys: None,
            why: Some(why.to_owned()),
            source,
        };
        if let Some(keys) = &self.trusted {
            let keys = Some(Arc::clone(keys));
            return Loaded {
                keys,
                why: None,
                source: None,
            };
        }
        if !self.fetch {
            return none("key fetch is off", None);
        }
        let Some(url) = source else {
            return none("no Signature-Agent to fetch keys from", None);
        };
        let got = match self.cache.get(&url) {
            Some(hit) => hit,
            None => self.cache.put(url.clone(), fetch_keys(&url).await),
        };
        match got {
            Ok(keys) => Loaded {
                keys: Some(keys),
                why: None,
                source: Some(url),
            },
            Err(why) => none(&why, Some(url)),
        }
    }
}

async fn fetch_keys(url: &Url) -> Result<Arc<RequestKeys>, String> {
    let bytes = keys::fetch(url)
        .await
        .map_err(|e| format!("key fetch failed: {e}"))?;
    let mut keys = RequestKeys::default();
    keys.add_key_set(&bytes)
        .map_err(|e| format!("bad key set: {e}"))?;
    if keys.is_empty() {
        return Err("the key set has no supported keys".to_owned());
    }
    Ok(Arc::new(keys))
}

impl RequestInspection {
    fn bare(evidence: EvidenceRecord) -> Self {
        Self {
            evidence,
            keyid: None,
            operator: None,
            key_source: None,
        }
    }

    fn judged(evidence: EvidenceRecord, keyid: Option<String>, source: Option<Url>) -> Self {
        let verified = evidence.status == EvidenceStatus::Verified;
        let operator = source.as_ref().filter(|_| verified);
        Self {
            keyid: keyid.filter(|_| verified),
            operator: operator.and_then(|u| HostName::from_url(u).ok()),
            key_source: source,
            evidence,
        }
    }
}
