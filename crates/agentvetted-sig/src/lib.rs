//! Signature checks for agentvetted.
//!
//! Two kinds of signature are covered:
//!
//! - signed Agent Cards: a JWS over the JCS-canonical card, as A2A section
//!   8.4 describes, with an `EdDSA` and `ES256` allowlist ([`card`]);
//! - Web Bot Auth: RFC 9421 HTTP Message Signatures on an incoming request,
//!   verified with Cloudflare's `web-bot-auth` crate ([`request`]).
//!
//! Every check returns an [`agentvetted_core::EvidenceRecord`]. This crate
//! does no network or file I/O: callers fetch key sets and pass the bytes.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod card;
mod curve;
mod error;
mod jwk;
pub mod jws;
mod payload;
pub mod reason;
pub mod request;

pub use error::SigError;
pub use jwk::{Jwk, KeySet, MAX_KEYS};
pub use payload::{Form, Payloads};
