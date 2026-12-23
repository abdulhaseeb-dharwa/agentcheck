//! The claim check: is an unsigned request from the agent its `User-Agent`
//! names?
//!
//! Vendors publish the addresses their crawlers and fetchers use, as a
//! JSON list of prefixes, as reverse DNS names, or both. This crate holds
//! the pure parts of the check and does no I/O:
//!
//! - [`KnownAgent`]: an agent's `User-Agent` token, its vendor's range list
//!   and reverse DNS names; [`KnownAgent::builtin`] lists the agents
//!   checked out of the box.
//! - [`claimed_agents`]: which known agents a `User-Agent` names.
//! - [`RangeList`]: a vendor's published prefixes, parsed and bounded.
//! - [`reverse_dns_matches`]: whole-label suffix match on a PTR name.
//! - [`record`]: the `agent_claim` evidence for each outcome.
//!
//! Fetching the lists and the DNS lookups live in `agentvetted-inspect`.
//! Unsigned bots that name no agent are out of scope.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod agent;
mod builtin;
mod error;
mod ranges;
pub mod record;
mod reverse;
mod user_agent;

pub use agent::KnownAgent;
pub use error::RangeListError;
pub use ranges::{MAX_LIST_BYTES, MAX_PREFIXES, RangeList};
pub use reverse::reverse_dns_matches;
pub use user_agent::{MAX_CLAIMS, claimed_agents};
