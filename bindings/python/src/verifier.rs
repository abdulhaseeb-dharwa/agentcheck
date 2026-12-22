//! Verify a signed request and judge it by policy, for servers.

use crate::request::{head, value_error};
use crate::{claims, runtime};
use agentvetted_core::EvidenceStatus;
use agentvetted_inspect::claim::ClaimChecker;
use agentvetted_inspect::request::RequestVerifier;
use agentvetted_policy::{Identity, Policy, Verdict};
use agentvetted_sig::request::RequestKeys;
use http::{Request, header::USER_AGENT};
use pyo3::prelude::*;
use std::collections::HashMap;
use std::net::IpAddr;
use time::OffsetDateTime;

/// Verifies Web Bot Auth signatures, checks unsigned agents' `User-Agent`
/// claims, and applies a policy. Keep one per app: it caches keys, range
/// lists and DNS answers, and remembers nonces.
#[pyclass(frozen, module = "agentvetted._native")]
pub struct Verifier {
    requests: RequestVerifier,
    policy: Policy,
    claims: Option<ClaimChecker>,
}

#[pymethods]
impl Verifier {
    /// `policy` is policy TOML (deny everyone when `None`); `keys` is a
    /// key directory to trust instead of fetching keys; `authority` is the
    /// host (and port) signatures must be made for. With `claims`, unsigned
    /// requests' `User-Agent` claims are checked: against `ranges` (agent
    /// name to range list JSON) when given, else lists fetched from the
    /// vendors; and by reverse DNS unless `reverse_dns` is false.
    #[new]
    #[pyo3(signature = (policy=None, *, keys=None, fetch_keys=true, authority=None,
                        claims=false, ranges=None, reverse_dns=true))]
    fn new(
        policy: Option<&str>,
        keys: Option<&str>,
        fetch_keys: bool,
        authority: Option<String>,
        claims: bool,
        ranges: Option<HashMap<String, String>>,
        reverse_dns: bool,
    ) -> PyResult<Self> {
        let policy = policy.map(Policy::parse).transpose().map_err(value_error)?;
        let mut verifier = RequestVerifier::new();
        if let Some(keys) = keys {
            let mut trusted = RequestKeys::default();
            trusted.add_key_set(keys.as_bytes()).map_err(value_error)?;
            verifier = verifier.with_keys(trusted);
        }
        if !fetch_keys {
            verifier = verifier.without_key_fetch();
        }
        if let Some(authority) = authority {
            verifier = verifier.expect_authority(authority);
        }
        let claims = claims
            .then(|| claims::checker(ranges, reverse_dns))
            .transpose()?;
        Ok(Self {
            requests: verifier,
            policy: policy.unwrap_or_default(),
            claims,
        })
    }

    /// The verdict on one request, as JSON. `peer` is the address it came
    /// from; anything that is not an IP address counts as unknown.
    #[pyo3(signature = (method, url, headers, peer=None))]
    fn verify(
        &self,
        py: Python<'_>,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        peer: Option<&str>,
    ) -> PyResult<String> {
        let head = head(method, url, &headers)?;
        let peer = peer.and_then(|p| p.parse::<IpAddr>().ok());
        let verdict = py.detach(|| runtime::block_on(self.judge(&head, peer)))?;
        serde_json::to_string(&verdict).map_err(value_error)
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
