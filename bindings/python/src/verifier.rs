//! Verify a signed request and judge it by policy, for servers.

use crate::request::{head, value_error};
use crate::runtime;
use agentcheck_inspect::request::RequestVerifier;
use agentcheck_policy::Policy;
use agentcheck_sig::request::RequestKeys;
use pyo3::prelude::*;
use time::OffsetDateTime;

/// Verifies Web Bot Auth signatures and applies a policy. Keep one per
/// app: it caches keys and remembers nonces.
#[pyclass(frozen, module = "agentcheck._native")]
pub struct Verifier {
    verifier: RequestVerifier,
    policy: Policy,
}

#[pymethods]
impl Verifier {
    /// `policy` is policy TOML (allow everyone when `None`); `keys` is a
    /// key directory to trust instead of fetching keys; `authority` is the
    /// host (and port) signatures must be made for.
    #[new]
    #[pyo3(signature = (policy=None, *, keys=None, fetch_keys=true, authority=None))]
    fn new(
        policy: Option<&str>,
        keys: Option<&str>,
        fetch_keys: bool,
        authority: Option<String>,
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
        Ok(Self {
            verifier,
            policy: policy.unwrap_or_default(),
        })
    }

    /// The verdict on one request, as JSON.
    fn verify(
        &self,
        py: Python<'_>,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
    ) -> PyResult<String> {
        let head = head(method, url, &headers)?;
        let found = py
            .detach(|| runtime::block_on(self.verifier.verify(&head, OffsetDateTime::now_utc())))?;
        let verdict = self
            .policy
            .judge(found.keyid, found.operator, vec![found.evidence]);
        serde_json::to_string(&verdict).map_err(value_error)
    }
}
