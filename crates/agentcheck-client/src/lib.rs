//! The agent side of agentcheck.
//!
//! Two functions on [`http::Request`]: [`sign`] adds a Web Bot Auth
//! signature (RFC 9421) so the server can tell who is calling, and
//! [`CardChecker::check`] fetches the target agent's card and decides by
//! [`Policy`] whether to talk to it. [`AgentMiddleware`] wires both into a
//! `reqwest-middleware` client.
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use agentcheck_client::{AgentMiddleware, CardChecker, Policy, Signer};
//!
//! let signer = Signer::new([7; 32], "https://agent.example/keys".parse()?)?;
//! let policy = Policy::parse(r#"default = "allow""#)?;
//! let client = reqwest_middleware::ClientBuilder::new(reqwest::Client::new())
//!     .with(AgentMiddleware::new().signing(signer).checking(CardChecker::new(policy)))
//!     .build();
//! client.get("https://shop.example/rooms").send().await?;
//! # Ok(())
//! # }
//! ```

mod card;
mod error;
#[cfg(feature = "reqwest")]
mod middleware;
mod sign;
mod signer;

pub use agentcheck_policy::{Decision, Policy, Verdict};
pub use card::CardChecker;
pub use error::ClientError;
#[cfg(feature = "reqwest")]
pub use middleware::AgentMiddleware;
pub use sign::{LABEL, sign};
pub use signer::{DEFAULT_VALIDITY, Signer};
