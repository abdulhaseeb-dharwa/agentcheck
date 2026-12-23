//! Compiled, pinned JSON Schemas and schema findings.

use crate::version::SchemaVersion;
use agentvetted_core::Finding;
use jsonschema::{ValidationError, Validator};
use serde_json::Value;
use std::sync::LazyLock;

const V1_0_SCHEMA: &str = include_str!("../schemas/a2a-agent-card-v1.0.json");
const V0_3_SCHEMA: &str = include_str!("../schemas/a2a-agent-card-v0.3.0.json");

/// Cap on reported schema errors, so a hostile card cannot flood output.
pub const MAX_SCHEMA_FINDINGS: usize = 50;

static V1_0: LazyLock<Option<Validator>> = LazyLock::new(|| compile(V1_0_SCHEMA));
static V0_3: LazyLock<Option<Validator>> = LazyLock::new(|| compile(V0_3_SCHEMA));

fn compile(source: &str) -> Option<Validator> {
    let schema: Value = serde_json::from_str(source).ok()?;
    jsonschema::validator_for(&schema).ok()
}

fn validator(version: SchemaVersion) -> Option<&'static Validator> {
    match version {
        SchemaVersion::V1_0 => V1_0.as_ref(),
        SchemaVersion::V0_3 => V0_3.as_ref(),
    }
}

/// Schema findings for `card` under `version`; empty means valid.
#[must_use]
pub fn validate(card: &Value, version: SchemaVersion) -> Vec<Finding> {
    let Some(validator) = validator(version) else {
        return vec![Finding::error(
            "internal",
            "",
            "pinned schema failed to compile",
        )];
    };
    validator
        .iter_errors(card)
        .take(MAX_SCHEMA_FINDINGS)
        .map(|e| Finding::error("schema", e.instance_path().as_str(), message(&e)))
        .collect()
}

/// The error text with any long quoted value shortened, so the verdict
/// after it (`is not of type "object"`) survives the length cap.
fn message(e: &ValidationError<'_>) -> String {
    const QUOTE: usize = 60;
    let full = e.to_string();
    let quoted = e.instance().to_string();
    match full.strip_prefix(quoted.as_str()) {
        Some(rest) if quoted.chars().count() > QUOTE => {
            let head: String = quoted.chars().take(QUOTE).collect();
            clip(&format!("{head}...{rest}"))
        }
        _ => clip(&full),
    }
}

/// Keep messages short: schema errors can quote the whole offending value.
fn clip(message: &str) -> String {
    const MAX: usize = 200;
    match message.char_indices().nth(MAX) {
        Some((cut, _)) => format!("{}...", &message[..cut]),
        None => message.to_owned(),
    }
}

/// True when both pinned schemas compiled. Checked by tests.
#[must_use]
pub fn schemas_compile() -> bool {
    V1_0.is_some() && V0_3.is_some()
}
