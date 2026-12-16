//! A [tower] layer for servers that agents call.
//!
//! [`AgentCheckLayer`] verifies each request's Web Bot Auth signature
//! (fetching and caching the signer's keys, remembering nonces), applies a
//! [`Policy`], answers `403 Forbidden` when the policy denies, and
//! otherwise puts the [`Verdict`] in the request's extensions for the
//! handler. In axum, read it with `Extension<Verdict>`; an `ask` verdict
//! is the handler's to act on.
//!
//! ```
//! use agentcheck_tower::{AgentCheckLayer, Policy, RequestVerifier};
//!
//! # fn main() -> Result<(), agentcheck_tower::PolicyError> {
//! let policy = Policy::parse("default = \"ask\"\n[require]\nsigned_request = true")?;
//! let layer = AgentCheckLayer::new(RequestVerifier::new(), policy);
//! // axum::Router::new().route(...).layer(layer)
//! # let _ = layer;
//! # Ok(())
//! # }
//! ```
//!
//! [tower]: https://docs.rs/tower

mod service;

pub use agentcheck_inspect::request::RequestVerifier;
pub use agentcheck_policy::{Decision, Policy, PolicyError, Verdict};
pub use service::{AgentCheck, AgentCheckLayer};
