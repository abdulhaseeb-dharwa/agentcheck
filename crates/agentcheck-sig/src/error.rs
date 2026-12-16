//! Errors for inputs that cannot be read at all. A bad signature is not an
//! error: it becomes an evidence record.

/// Why a key set or captured request could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SigError {
    /// The key set is not a JSON object with a `keys` array.
    #[error("invalid key set: {0}")]
    KeySet(String),
    /// The key set holds more keys than allowed.
    #[error("key set has more than {0} keys")]
    TooManyKeys(usize),
    /// The captured request could not be parsed.
    #[error("invalid request: {0}")]
    Request(String),
}

/// Clip untrusted text before it goes into a message (200 chars).
pub(crate) fn clip(text: &str) -> String {
    const MAX: usize = 200;
    match text.char_indices().nth(MAX) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}
