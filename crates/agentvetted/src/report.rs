//! The report the CLI prints, in the AgentMesh-compatible JSON shape.

use crate::input::Origin;
use agentvetted_card::CardReport;
use agentvetted_core::{EvidenceRecord, REPORT_FORMAT_VERSION};
use serde::Serialize;

/// Tool name and version, so stored reports say what produced them.
#[derive(Debug, Serialize)]
pub struct Tool {
    name: &'static str,
    version: &'static str,
}

impl Tool {
    /// This build of agentvetted.
    #[must_use]
    pub fn current() -> Self {
        Self {
            name: "agentvetted",
            version: env!("CARGO_PKG_VERSION"),
        }
    }
}

/// A full run report.
#[derive(Debug, Serialize)]
pub struct Report {
    /// Report format version.
    pub format_version: &'static str,
    /// Producer.
    pub tool: Tool,
    /// The URL or file checked.
    pub subject: String,
    /// How the card was obtained.
    pub source: Origin,
    /// Validation, hash and normalized card.
    #[serde(flatten)]
    pub card: CardReport,
    /// Domains the origin evidence was checked against.
    pub claims: Vec<String>,
    /// Origin evidence and content flags; empty when the card is not valid.
    pub evidence: Vec<EvidenceRecord>,
}

impl Report {
    /// Assemble a report.
    #[must_use]
    pub fn new(subject: String, source: Origin, card: CardReport) -> Self {
        Self {
            format_version: REPORT_FORMAT_VERSION,
            tool: Tool::current(),
            subject,
            source,
            card,
            claims: Vec::new(),
            evidence: Vec::new(),
        }
    }
}
