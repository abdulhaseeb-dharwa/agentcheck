//! Findings from a check and the outcome they add up to.

use crate::{EvidenceRecord, EvidenceStatus};
use serde::{Deserialize, Serialize};

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Context only; never changes the outcome.
    Info,
    /// Worth a look; fails only under `--strict`.
    Warning,
    /// The check failed.
    Error,
}

/// One finding, located by JSON Pointer (RFC 6901) into the card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// Stable machine-readable code, for example `schema`.
    pub code: String,
    /// JSON Pointer into the card; `""` is the whole document.
    pub path: String,
    /// Human-readable message.
    pub message: String,
}

impl Finding {
    /// An error finding.
    #[must_use]
    pub fn error(code: &str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self::make(Severity::Error, code, path.into(), message.into())
    }

    /// An info finding.
    #[must_use]
    pub fn info(code: &str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self::make(Severity::Info, code, path.into(), message.into())
    }

    /// A warning finding.
    #[must_use]
    pub fn warning(code: &str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self::make(Severity::Warning, code, path.into(), message.into())
    }

    fn make(severity: Severity, code: &str, path: String, message: String) -> Self {
        Self {
            severity,
            code: code.to_owned(),
            path,
            message,
        }
    }
}

/// What a run adds up to; maps onto CLI exit codes. Ordered `Pass < Warn < Fail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// No errors and no warnings.
    Pass,
    /// Warnings only.
    Warn,
    /// At least one error.
    Fail,
}

impl Outcome {
    /// The outcome for a set of findings.
    pub fn from_findings<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Self {
        let mut outcome = Outcome::Pass;
        for finding in findings {
            match finding.severity {
                Severity::Error => return Outcome::Fail,
                Severity::Warning => outcome = Outcome::Warn,
                Severity::Info => {}
            }
        }
        outcome
    }

    /// The outcome for a set of evidence records: failed, expired or revoked
    /// evidence fails; pending or warning evidence warns.
    pub fn from_evidence<'a>(records: impl IntoIterator<Item = &'a EvidenceRecord>) -> Self {
        records
            .into_iter()
            .map(|r| match r.status {
                EvidenceStatus::Failed | EvidenceStatus::Expired | EvidenceStatus::Revoked => {
                    Outcome::Fail
                }
                EvidenceStatus::Pending | EvidenceStatus::Warning => Outcome::Warn,
                _ => Outcome::Pass,
            })
            .max()
            .unwrap_or(Outcome::Pass)
    }
}
