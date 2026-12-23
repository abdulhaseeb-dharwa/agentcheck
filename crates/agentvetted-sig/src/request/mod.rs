//! Web Bot Auth: RFC 9421 HTTP Message Signatures on incoming requests.

mod bot;
mod check;
mod keys;
mod message;
mod nonce;
mod outcome;
mod raw;
mod tag;

pub use bot::{METHOD, SignedRequest, inspect};
pub use check::RequestCheck;
pub use keys::{DIRECTORY_PATH, KeySource, RequestKeys};
pub use message::{Message, authority};
pub use nonce::{MemoryNonces, NonceStore};
pub use raw::{MAX_REQUEST_BYTES, parse_request};
