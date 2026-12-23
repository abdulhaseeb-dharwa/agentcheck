//! Sign outgoing requests, for agents.

use crate::request::{head, value_error};
use agentvetted_client::sign;
use pyo3::prelude::*;
use std::time::Duration;

/// An agent's Ed25519 signing key and its `https` URL.
#[pyclass(frozen, module = "agentvetted._native")]
pub struct Signer {
    inner: agentvetted_client::Signer,
}

#[pymethods]
impl Signer {
    /// `seed` is the 32-byte Ed25519 private key; `agent` is the agent's
    /// `https` URL, whose origin serves the key directory.
    #[new]
    #[pyo3(signature = (seed, agent, *, validity_secs=300))]
    fn new(seed: &[u8], agent: &str, validity_secs: u64) -> PyResult<Self> {
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| value_error("seed must be 32 bytes"))?;
        let agent = agent.parse().map_err(value_error)?;
        let inner = agentvetted_client::Signer::new(seed, agent).map_err(value_error)?;
        let inner = inner.with_validity(Duration::from_secs(validity_secs));
        Ok(Self { inner })
    }

    /// A signer for the private key file `agentvetted keygen` wrote (its
    /// text), for the agent at the `https` URL `agent`.
    #[staticmethod]
    #[pyo3(signature = (jwk, agent, *, validity_secs=300))]
    fn from_jwk(jwk: &str, agent: &str, validity_secs: u64) -> PyResult<Self> {
        let key = agentvetted_client::AgentKey::from_jwk(jwk).map_err(value_error)?;
        let agent = agent.parse().map_err(value_error)?;
        let inner = agentvetted_client::Signer::from_key(key, agent).map_err(value_error)?;
        let inner = inner.with_validity(Duration::from_secs(validity_secs));
        Ok(Self { inner })
    }

    /// The key id sent with each signature.
    #[getter]
    fn keyid(&self) -> &str {
        self.inner.keyid()
    }

    /// The public key directory JSON to serve at the agent's origin.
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
