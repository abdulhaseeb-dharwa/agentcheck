//! A [tower] layer for servers that agents call.
//!
//! [`AgentVettedLayer`] verifies each request's Web Bot Auth signature
//! (fetching and caching the signer's keys, remembering nonces), applies a
//! [`Policy`], answers `403 Forbidden` when the policy denies, and
//! otherwise puts the [`Verdict`] in the request's extensions for the
//! handler. In axum, read it with `Extension<Verdict>`; an `ask` verdict
//! is the handler's to act on.
//!
//! With [`AgentVettedLayer::with_claims`], an unsigned request that names a
//! known agent in `User-Agent` (Googlebot, ChatGPT-User, `ClaudeBot`...) is
//! checked against that vendor's published addresses. Every verdict
//! carries a [`Rating`]: `verified`, `claimed_matched`, `claimed_wrong` or
//! `unknown`. A spoofed claim is always refused.
//!
//! ```
//! use agentvetted_tower::{AgentVettedLayer, Policy, RequestVerifier};
//!
//! # fn main() -> Result<(), agentvetted_tower::PolicyError> {
//! let policy = Policy::parse("default = \"ask\"\n[require]\nsigned_request = true")?;
//! let layer = AgentVettedLayer::new(RequestVerifier::new(), policy);
//! // axum::Router::new().route(...).layer(layer)
//! # let _ = layer;
//! # Ok(())
//! # }
//! ```
//!
//! [tower]: https://docs.rs/tower

mod gate;
mod service;

pub use agentvetted_core::Rating;
pub use agentvetted_inspect::claim::ClaimChecker;
pub use agentvetted_inspect::request::RequestVerifier;
pub use agentvetted_policy::{Decision, Identity, Policy, PolicyError, Verdict};
pub use gate::PeerAddr;
pub use service::{AgentVetted, AgentVettedLayer};
