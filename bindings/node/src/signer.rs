//! Sign outgoing requests, for agents.

use crate::request::{head, invalid};
use agentvetted_client::{AgentKey, sign};
use napi::bindgen_prelude::Uint8Array;
use napi_derive::napi;
use std::time::Duration;

/// An agent's Ed25519 signing key and its `https` URL.
#[napi]
pub struct Signer {
    inner: agentvetted_client::Signer,
}

#[napi]
impl Signer {
    /// `seed` is the 32-byte Ed25519 private key; `agent` is the agent's
    /// `https` URL, whose origin serves the key directory.
    #[napi(constructor)]
    pub fn new(seed: Uint8Array, agent: String, validity_secs: Option<u32>) -> napi::Result<Self> {
        let seed: [u8; 32] = seed
            .as_ref()
            .try_into()
            .map_err(|_| invalid("seed must be 32 bytes"))?;
        Self::build(AgentKey::from_seed(seed), &agent, validity_secs)
    }

    /// A signer for the private key file `agentvetted keygen` wrote (its
    /// text), for the agent at the `https` URL `agent`.
    #[napi(factory)]
    pub fn from_jwk(jwk: String, agent: String, validity_secs: Option<u32>) -> napi::Result<Self> {
        let key = AgentKey::from_jwk(&jwk).map_err(invalid)?;
        Self::build(key, &agent, validity_secs)
    }

    /// The key id sent with each signature.
    #[napi(getter)]
    #[must_use]
    pub fn keyid(&self) -> String {
        self.inner.keyid().to_owned()
    }

    /// The public key directory JSON to serve at the agent's origin.
    #[napi]
    #[must_use]
    pub fn key_directory(&self) -> String {
        self.inner.key_directory()
    }

    /// The signature headers to add to this request, as `[name, value]`.
    #[napi]
    pub fn sign(
        &self,
        method: String,
        url: String,
        headers: Vec<Vec<String>>,
    ) -> napi::Result<Vec<Vec<String>>> {
        let mut req = head(&method, &url, &headers)?;
        sign(&mut req, &self.inner).map_err(invalid)?;
        let names = ["signature-agent", "signature-input", "signature"];
        let found = names.into_iter().filter_map(|name| {
            let value = req.headers().get(name)?.to_str().ok()?;
            Some(vec![name.to_owned(), value.to_owned()])
        });
        Ok(found.collect())
    }
}

impl Signer {
    fn build(key: AgentKey, agent: &str, validity_secs: Option<u32>) -> napi::Result<Self> {
        let agent = agent.parse().map_err(invalid)?;
        let inner = agentvetted_client::Signer::from_key(key, agent).map_err(invalid)?;
        let secs = validity_secs.unwrap_or(300);
        let inner = inner.with_validity(Duration::from_secs(u64::from(secs)));
        Ok(Self { inner })
    }
}
