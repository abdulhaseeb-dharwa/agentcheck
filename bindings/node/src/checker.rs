//! Check a target agent's card and judge it by policy, for agents.

use crate::request::invalid;
use agentvetted_policy::Policy;
use napi_derive::napi;

/// Fetches target cards and applies a policy, caching per origin.
#[napi]
pub struct CardChecker {
    inner: agentvetted_client::CardChecker,
}

#[napi]
impl CardChecker {
    /// `policy` is policy TOML (deny every target when left out).
    #[napi(constructor)]
    pub fn new(policy: Option<String>) -> napi::Result<Self> {
        let policy = policy.as_deref().map(Policy::parse).transpose();
        let policy = policy.map_err(invalid)?.unwrap_or_default();
        let inner = agentvetted_client::CardChecker::new(policy);
        Ok(Self { inner })
    }

    /// The verdict on the agent at `url`'s origin, as JSON.
    #[napi]
    pub async fn check(&self, url: String) -> napi::Result<String> {
        let target: http::Uri = url.parse().map_err(invalid)?;
        let verdict = self.inner.check(&target).await;
        serde_json::to_string(&*verdict).map_err(invalid)
    }
}
