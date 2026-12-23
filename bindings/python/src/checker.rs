//! Check a target agent's card and judge it by policy, for agents.

use crate::request::value_error;
use crate::runtime;
use agentvetted_policy::Policy;
use pyo3::prelude::*;

/// Fetches target cards and applies a policy, caching per origin.
#[pyclass(frozen, module = "agentvetted._native")]
pub struct CardChecker {
    inner: agentvetted_client::CardChecker,
}

#[pymethods]
impl CardChecker {
    /// `policy` is policy TOML (deny every target when `None`).
    #[new]
    #[pyo3(signature = (policy=None))]
    fn new(policy: Option<&str>) -> PyResult<Self> {
        let policy = policy.map(Policy::parse).transpose().map_err(value_error)?;
        let inner = agentvetted_client::CardChecker::new(policy.unwrap_or_default());
        Ok(Self { inner })
    }

    /// The verdict on the agent at `url`'s origin, as JSON.
    fn check(&self, py: Python<'_>, url: &str) -> PyResult<String> {
        let target: http::Uri = url.parse().map_err(value_error)?;
        let verdict = py.detach(|| runtime::block_on(self.inner.check(&target)))?;
        serde_json::to_string(&*verdict).map_err(value_error)
    }
}
