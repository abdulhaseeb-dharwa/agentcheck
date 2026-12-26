//! Policy for agentvetted: turn evidence about an agent into a [`Decision`].
//!
//! A policy is a small TOML file:
//!
//! ```toml
//! default = "deny"          # when no rule matches (deny if left out)
//! on_warning = "ask"        # optional: when any evidence is a warning
//!
//! [require]
//! signed_request = true     # a verified Web Bot Auth signature
//! signed_card = false       # a verified card signature
//!
//! [[agent]]
//! operator = "example.com"  # the signer's key directory host, subdomains included
//! decision = "allow"
//!
//! [[agent]]
//! keyid = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
//! decision = "deny"
//!
//! [[agent]]
//! claimed = "googlebot"     # an unsigned agent whose User-Agent claim matched
//! decision = "allow"
//!
//! [[route]]
//! path = "/rooms"           # /rooms and below, not /roomsx
//! methods = ["GET", "HEAD"] # optional: every method if left out
//! default = "allow"         # optional: the top-level default if left out
//! [route.require]
//! signed_request = false    # optional: each key left out keeps its top-level value
//! ```
//!
//! [`Policy::judge_route`] uses the route with the longest matching path,
//! or the top-level settings when none matches. Rules apply on every route.
//!
//! Failed or expired evidence always denies, whatever the rules say, so a
//! spoofed `User-Agent` (a claim that failed) is always refused.
//! A [`Verdict`] carries the decision, why, and the evidence behind it.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod error;
mod file;
mod identity;
mod judge;
pub mod reason;
mod route;
mod route_match;
mod verdict;

pub use agentvetted_core::Decision;
pub use error::PolicyError;
pub use file::{MAX_POLICY_BYTES, MAX_RULES, Require};
pub use identity::Identity;
pub use route::MAX_ROUTES;
pub use verdict::Verdict;

use agentvetted_origin::DomainClaim;

/// A parsed policy. Like a file with no `default`, [`Policy::default`]
/// denies every agent: deny by default.
#[derive(Debug, Clone)]
pub struct Policy {
    default: Decision,
    on_warning: Option<Decision>,
    require: Require,
    rules: Vec<Rule>,
    routes: Vec<route::Route>,
}

/// What a rule matches on.
#[derive(Debug, Clone)]
enum Match {
    KeyId(String),
    Operator(DomainClaim),
    Claimed(String),
}

#[derive(Debug, Clone)]
struct Rule {
    what: Match,
    decision: Decision,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            default: Decision::Deny,
            on_warning: None,
            require: Require::default(),
            rules: Vec::new(),
            routes: Vec::new(),
        }
    }
}
