//! The agent side of agentvetted.
//!
//! Two functions on [`http::Request`]: [`sign`] adds a Web Bot Auth
//! signature (RFC 9421) so the server can tell who is calling, and
//! [`CardChecker::check`] fetches the target agent's card and decides by
//! [`Policy`] whether to talk to it. [`AgentMiddleware`] wires both into a
//! `reqwest-middleware` client and signs every request unless built with
//! [`AgentMiddleware::unsigned`]. [`AgentKey`] reads the key file that
//! `agentvetted keygen` writes.
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use agentvetted_client::{AgentKey, AgentMiddleware, CardChecker, Policy, Signer};
//!
//! let key = AgentKey::from_jwk(&std::fs::read_to_string("agent-key.jwk")?)?;
//! let signer = Signer::from_key(key, "https://agent.example".parse()?)?;
//! let policy = Policy::parse(r#"default = "allow""#)?;
//! let client = reqwest_middleware::ClientBuilder::new(reqwest::Client::new())
//!     .with(AgentMiddleware::new(signer).checking(CardChecker::new(policy)))
//!     .build();
//! client.get("https://shop.example/rooms").send().await?;
//! # Ok(())
//! # }
//! ```

mod card;
mod error;
mod key;
#[cfg(feature = "reqwest")]
mod middleware;
mod sign;
mod signer;

pub use agentvetted_policy::{Decision, Policy, Verdict};
pub use card::CardChecker;
pub use error::ClientError;
pub use key::{AgentKey, MAX_KEY_FILE_BYTES};
#[cfg(feature = "reqwest")]
pub use middleware::AgentMiddleware;
pub use sign::{LABEL, sign};
pub use signer::{DEFAULT_VALIDITY, Signer};
