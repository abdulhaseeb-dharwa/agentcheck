//! The checks that need I/O, shared by the CLI, the tower middleware, the
//! client and the Python bindings, so every front door runs the same code.
//!
//! - [`card`]: origin, content and signature evidence for a card, and
//!   [`card::inspect_url`] to fetch a card and check it in one call.
//! - [`request`]: [`request::RequestVerifier`] checks a Web Bot Auth signed
//!   request, fetching and caching the signer's keys.
//! - [`claim`]: [`claim::ClaimChecker`] checks the agent an unsigned
//!   request names in `User-Agent` against its vendor's published ranges.
//! - [`keys`]: key sets fetched through the safe fetcher.
//!
//! Every network read goes through `agentvetted-fetch`.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod card;
pub mod claim;
pub mod keys;
pub mod request;
