//! The native half of the `agentvetted` npm package. The TypeScript in
//! `ts/` wraps it: a signing `fetch`, and Express and Hono middleware.

mod checker;
mod claims;
mod request;
mod signer;
mod verifier;

use napi_derive::napi;

/// The version of the native core.
#[napi]
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
