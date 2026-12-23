//! Verify a signed request and judge it by policy, for servers.

use crate::claims;
use crate::request::{head, invalid};
use agentvetted_core::EvidenceStatus;
use agentvetted_inspect::claim::ClaimChecker;
use agentvetted_inspect::request::RequestVerifier;
use agentvetted_policy::{Identity, Policy, Verdict};
use agentvetted_sig::request::RequestKeys;
use http::{Request, header::USER_AGENT};
use napi_derive::napi;
use std::collections::HashMap;
use std::net::IpAddr;
use time::OffsetDateTime;

/// How a `Verifier` finds keys and checks claims.
#[napi(object)]
#[derive(Default)]
pub struct VerifierOptions {
    /// A key directory to trust instead of fetching keys.
    pub keys: Option<String>,
    /// Fetch signers' key directories (default true).
    pub fetch_keys: Option<bool>,
    /// The host (and port) signatures must be made for.
    pub authority: Option<String>,
    /// Check unsigned requests' `User-Agent` claims (default false).
    pub claims: Option<bool>,
    /// Agent name to range list JSON, used instead of fetching lists.
    pub ranges: Option<HashMap<String, String>>,
    /// Confirm claims by reverse DNS (default true).
    pub reverse_dns: Option<bool>,
}

/// Verifies Web Bot Auth signatures, checks unsigned agents' `User-Agent`
/// claims, and applies a policy. Keep one per app: it caches keys, range
/// lists and DNS answers, and remembers nonces.
#[napi]
pub struct Verifier {
    requests: RequestVerifier,
    policy: Policy,
    claims: Option<ClaimChecker>,
}

#[napi]
impl Verifier {
    /// `policy` is policy TOML (deny everyone when left out).
    #[napi(constructor)]
    pub fn new(policy: Option<String>, options: Option<VerifierOptions>) -> napi::Result<Self> {
        let policy = policy.as_deref().map(Policy::parse).transpose();
        let policy = policy.map_err(invalid)?.unwrap_or_default();
        let options = options.unwrap_or_default();
        let claims = options
            .claims
            .unwrap_or(false)
            .then(|| claims::checker(options.ranges, options.reverse_dns.unwrap_or(true)))
            .transpose()?;
        let requests = requests(options.keys, options.fetch_keys, options.authority)?;
        Ok(Self {
            requests,
            policy,
            claims,
        })
    }

    /// The verdict on one request, as JSON. `peer` is the address it came
    /// from; anything that is not an IP address counts as unknown.
    #[napi]
    pub async fn verify(
        &self,
        method: String,
        url: String,
        headers: Vec<Vec<String>>,
        peer: Option<String>,
    ) -> napi::Result<String> {
        let head = head(&method, &url, &headers)?;
        let peer = peer.and_then(|p| p.parse::<IpAddr>().ok());
        let verdict = self.judge(&head, peer).await;
        serde_json::to_string(&verdict).map_err(invalid)
    }
}

impl Verifier {
    async fn judge(&self, head: &Request<()>, peer: Option<IpAddr>) -> Verdict {
        let now = OffsetDateTime::now_utc();
        let found = self.requests.verify(head, now).await;
        let signed = found.evidence.status == EvidenceStatus::Verified;
        let mut evidence = vec![found.evidence];
        let mut who = Identity {
            keyid: found.keyid,
            operator: found.operator,
            claimed: None,
        };
        if let Some(checker) = self.claims.as_ref().filter(|_| !signed) {
            let ua = head.headers().get(USER_AGENT).and_then(|v| v.to_str().ok());
            let claim = checker.check(ua, peer, now).await;
            evidence.push(claim.evidence);
            who.claimed = claim.agent;
        }
        self.policy.judge_agent(who, evidence)
    }
}

fn requests(
    keys: Option<String>,
    fetch_keys: Option<bool>,
    authority: Option<String>,
) -> napi::Result<RequestVerifier> {
    let mut verifier = RequestVerifier::new();
    if let Some(keys) = keys {
        let mut trusted = RequestKeys::default();
        trusted.add_key_set(keys.as_bytes()).map_err(invalid)?;
        verifier = verifier.with_keys(trusted);
    }
    if !fetch_keys.unwrap_or(true) {
        verifier = verifier.without_key_fetch();
    }
    if let Some(authority) = authority {
        verifier = verifier.expect_authority(authority);
    }
    Ok(verifier)
}
