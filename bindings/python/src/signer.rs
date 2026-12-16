//! Sign outgoing requests, for agents.

use crate::request::{head, value_error};
use agentcheck_client::sign;
use pyo3::prelude::*;
use std::time::Duration;

/// An agent's Ed25519 signing key and its key directory URL.
#[pyclass(frozen, module = "agentcheck._native")]
pub struct Signer {
    inner: agentcheck_client::Signer,
}

#[pymethods]
impl Signer {
    /// `seed` is the 32-byte Ed25519 private key; `agent` is the `https`
    /// URL where its key directory is served.
    #[new]
    #[pyo3(signature = (seed, agent, *, validity_secs=300))]
    fn new(seed: &[u8], agent: &str, validity_secs: u64) -> PyResult<Self> {
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| value_error("seed must be 32 bytes"))?;
        let agent = agent.parse().map_err(value_error)?;
        let inner = agentcheck_client::Signer::new(seed, agent).map_err(value_error)?;
        let inner = inner.with_validity(Duration::from_secs(validity_secs));
        Ok(Self { inner })
    }

    /// The key id sent with each signature.
    #[getter]
    fn keyid(&self) -> &str {
        self.inner.keyid()
    }

    /// The public key directory JSON to serve at the agent URL.
    fn key_directory(&self) -> String {
        self.inner.key_directory()
    }

    /// The signature headers to add to this request, as `(name, value)`.
    fn sign(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
    ) -> PyResult<Vec<(String, String)>> {
        let mut req = head(method, url, &headers)?;
        sign(&mut req, &self.inner).map_err(value_error)?;
        let names = ["signature-agent", "signature-input", "signature"];
        let found = names.into_iter().filter_map(|name| {
            let value = req.headers().get(name)?.to_str().ok()?;
            Some((name.to_owned(), value.to_owned()))
        });
        Ok(found.collect())
    }
}
