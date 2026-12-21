//! Shared types for agentcheck.
//!
//! Every check produces [`EvidenceRecord`]s or [`Finding`]s, never a verdict
//! on the agent. A [`Decision`] is what a caller's own policy makes from them.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod evidence;
mod finding;
mod rating;

pub use evidence::{EvidenceRecord, EvidenceStatus, EvidenceType};
pub use finding::{Finding, Outcome, Severity};
pub use rating::Rating;

use serde::{Deserialize, Serialize};

/// Version of the JSON report format. Not frozen until v1.0.0.
pub const REPORT_FORMAT_VERSION: &str = "0.1";

/// A policy decision a caller makes from evidence. Never produced by a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Let the agent proceed.
    Allow,
    /// Refuse the agent.
    Deny,
    /// Ask a human.
    Ask,
}
