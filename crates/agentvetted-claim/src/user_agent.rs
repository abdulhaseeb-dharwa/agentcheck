//! Which known agents a `User-Agent` header names.

use crate::KnownAgent;

/// Most agents taken from one `User-Agent`; the rest are ignored.
pub const MAX_CLAIMS: usize = 4;
/// Longest `User-Agent` read.
const MAX_HEADER: usize = 1024;

/// The known agents whose token appears in `user_agent` as a whole word
/// (not next to a letter, digit or `-`), ASCII case ignored, in the order
/// of `agents`, at most [`MAX_CLAIMS`].
#[must_use]
pub fn claimed_agents<'a>(user_agent: &str, agents: &'a [KnownAgent]) -> Vec<&'a KnownAgent> {
    let end = user_agent
        .char_indices()
        .map(|(i, _)| i)
        .find(|&i| i >= MAX_HEADER)
        .unwrap_or(user_agent.len());
    let header = user_agent[..end].to_ascii_lowercase();
    agents
        .iter()
        .filter(|a| names(&header, &a.token().to_ascii_lowercase()))
        .take(MAX_CLAIMS)
        .collect()
}

/// Whether `token` appears in `header` with word boundaries on both sides.
fn names(header: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    header.match_indices(token).any(|(at, _)| {
        let before = header[..at].chars().next_back();
        let after = header[at + token.len()..].chars().next();
        !before.is_some_and(joins) && !after.is_some_and(joins)
    })
}

fn joins(c: char) -> bool {
    c.is_alphanumeric() || c == '-' || c == '_'
}
