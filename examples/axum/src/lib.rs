//! A server that only lets signed agents in, and an agent that calls it.
//!
//! The demo agent's key is fixed and public, so the server trusts it
//! directly instead of fetching it from the agent's key directory (the
//! fetcher only reaches public HTTPS hosts). In production, use
//! `RequestVerifier::new()` and let it fetch keys from `Signature-Agent`.

use agentcheck_client::{AgentMiddleware, Signer};
use agentcheck_sig::request::RequestKeys;
use agentcheck_tower::{AgentCheckLayer, Policy, RequestVerifier, Verdict};
use axum::routing::get;
use axum::{Extension, Json, Router};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use std::error::Error;

/// The demo agent's private key. Public on purpose: never use it for real.
const DEMO_SEED: [u8; 32] = [42; 32];

/// The example's policy file.
pub const POLICY: &str = include_str!("../policy.toml");

/// The demo agent's signer.
///
/// # Errors
///
/// Never in practice: the key directory URL is a fixed `https` URL.
pub fn demo_signer() -> Result<Signer, Box<dyn Error>> {
    let agent = "https://demo-agent.example/.well-known/http-message-signatures-directory";
    Ok(Signer::new(DEMO_SEED, agent.parse()?)?)
}

/// The server: `GET /rooms` behind the agentcheck layer, answering with the
/// verdict the layer reached. `authority` is the host and port agents call.
///
/// # Errors
///
/// When the policy file or the demo key directory is bad.
pub fn app(authority: &str) -> Result<Router, Box<dyn Error>> {
    let mut keys = RequestKeys::default();
    keys.add_key_set(demo_signer()?.key_directory().as_bytes())?;
    let verifier = RequestVerifier::new()
        .with_keys(keys)
        .expect_authority(authority);
    let policy = Policy::parse(POLICY)?;
    let layer = AgentCheckLayer::new(verifier, policy);
    Ok(Router::new().route("/rooms", get(rooms)).layer(layer))
}

async fn rooms(Extension(verdict): Extension<Verdict>) -> Json<Verdict> {
    Json(verdict)
}

/// An HTTP client that signs everything it sends as the demo agent.
///
/// # Errors
///
/// As [`demo_signer`].
pub fn demo_client() -> Result<ClientWithMiddleware, Box<dyn Error>> {
    let middleware = AgentMiddleware::new().signing(demo_signer()?);
    Ok(ClientBuilder::new(reqwest::Client::new())
        .with(middleware)
        .build())
}
