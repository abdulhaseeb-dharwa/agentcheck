//! A2A Agent Card validation, normalization and canonical hashing.
//!
//! [`check`] parses a card (rejecting duplicate keys), hashes its JCS form,
//! validates it against a pinned A2A schema, and returns a [`CardReport`].
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod hash;
mod lint;
mod normalize;
mod schema;
mod strict_json;
mod version;

pub use hash::canonical_sha256;
pub use normalize::{Interface, NormalizedCard, Skill, normalize};
pub use schema::{MAX_SCHEMA_FINDINGS, schemas_compile, validate};
pub use strict_json::parse;
pub use version::SchemaVersion;

use agentvetted_core::{Finding, Outcome};
use serde::Serialize;

/// Everything learned about one card.
#[derive(Debug, Clone, Serialize)]
pub struct CardReport {
    /// Pass, warn or fail.
    pub outcome: Outcome,
    /// Schema the card was checked against; `None` if it did not parse.
    pub schema_version: Option<SchemaVersion>,
    /// SHA-256 of the JCS-canonical card; `None` if it did not parse.
    pub card_sha256: Option<String>,
    /// Errors and warnings, located by JSON Pointer.
    pub findings: Vec<Finding>,
    /// Normalized view; present only when the schema check passed.
    pub card: Option<NormalizedCard>,
}

/// Check raw card bytes. `version` forces a schema; `None` detects it.
#[must_use]
pub fn check(bytes: &[u8], version: Option<SchemaVersion>) -> CardReport {
    match parse(bytes) {
        Err(e) => failed(Finding::error("parse", "", e.to_string())),
        Ok(value) if !value.is_object() => failed(Finding::error(
            "not_object",
            "",
            "an Agent Card must be a JSON object",
        )),
        Ok(value) => check_value(
            &value,
            version.unwrap_or_else(|| SchemaVersion::detect(&value)),
        ),
    }
}

fn check_value(value: &serde_json::Value, version: SchemaVersion) -> CardReport {
    let card_sha256 = canonical_sha256(value).ok();
    let mut findings = validate(value, version);
    let card = findings.is_empty().then(|| normalize(value, version));
    if let Some(card) = &card {
        findings.extend(lint::lint(card));
    }
    CardReport {
        outcome: Outcome::from_findings(&findings),
        schema_version: Some(version),
        card_sha256,
        findings,
        card,
    }
}

fn failed(finding: Finding) -> CardReport {
    let findings = vec![finding];
    CardReport {
        outcome: Outcome::Fail,
        schema_version: None,
        card_sha256: None,
        findings,
        card: None,
    }
}
