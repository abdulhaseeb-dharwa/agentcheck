//! Content flags for Agent Cards.
//!
//! [`lint`] walks every string in a card and flags instruction-like text in
//! names, descriptions and examples; hidden characters, mixed-script words and
//! look-alike names; and URLs outside the agent's claimed domains or hosts that
//! imitate one. Every finding is a warning: a flag is for a human to look at.
//! [`content_flags`] turns the findings into `content_flag` evidence.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod flag;
mod phrases;
mod script;
mod urls;
mod walk;

pub use flag::content_flags;

use agentvetted_core::Finding;
use agentvetted_origin::DomainClaim;
use serde_json::Value;

/// Most findings reported for one card.
pub const MAX_FINDINGS: usize = 50;

/// Lint a parsed card. `claims` are the agent's domains; with none, URL
/// checks are skipped.
#[must_use]
pub fn lint(card: &Value, claims: &[DomainClaim]) -> Vec<Finding> {
    let mut out = Vec::new();
    walk::strings(card, &mut |t| {
        if phrases::TEXT_KEYS.contains(&t.key) {
            out.extend(phrases::check(t.pointer, t.value));
        }
        out.extend(script::check(t.pointer, t.value, t.key == "name"));
        out.extend(urls::check(t.pointer, t.value, claims));
    });
    out.truncate(MAX_FINDINGS);
    out
}
