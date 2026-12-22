//! Safe HTTPS fetcher for Agent Cards, with SSRF defences.
//!
//! - HTTPS only; no credentials in URLs; internal host names refused.
//! - Every address is vetted ([`forbidden_reason`]) and the connection is
//!   pinned to the vetted addresses, which blocks DNS rebinding.
//! - Redirects are off by default; when on, each hop is vetted again (max 3).
//! - Timeouts, a body cap, JSON content types only (or `text/plain` for proof
//!   files, or any type for range lists the caller parses strictly), no
//!   proxy, no cookies and no ambient auth headers.
//! - [`SystemResolver::txt`] reads DNS TXT records for origin proofs;
//!   [`SystemResolver::reverse`] and [`SystemResolver::forward`] confirm a
//!   crawler's reverse DNS.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod body;
mod config;
mod error;
mod fetcher;
mod hop;
mod ip;
mod ip_ranges;
mod resolve;
mod reverse;
mod target;
mod txt;

pub use config::{FetchConfig, MAX_REDIRECTS_CAP};
pub use error::FetchError;
pub use fetcher::{Fetched, Fetcher};
pub use ip::forbidden_reason;
pub use resolve::{Resolve, ResolveFuture, SystemResolver};
