//! Per-agent origin checks.
//!
//! The card host and every declared endpoint host each get an evidence record
//! saying whether a claimed domain covers them. Matching is by whole labels on
//! IDNA-normalized hosts, so `notacme.com` and `acme.com.evil.net` never match
//! `acme.com`; IP literals never match; public suffixes cannot be claimed.
//! Hosts outside the claims can be proved with a challenge file or DNS TXT
//! record ([`Challenge`]), which the caller fetches.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod bind;
mod claim;
mod error;
mod host;
mod proof;
pub mod reason;
mod shared;

pub use bind::{Binder, CardFetch, VALIDITY};
pub use claim::{ClaimSource, DomainClaim, Scope, derive_claims};
pub use error::OriginError;
pub use host::HostName;
pub use proof::{CHALLENGE_PATH, Challenge, HostProof, ProofMethod, TXT_LABEL};
