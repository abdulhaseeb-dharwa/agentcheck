//! Which pinned A2A schema a card is checked against.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A2A Agent Card schema versions pinned in this release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SchemaVersion {
    /// A2A v1.0 (supportedInterfaces, ProtoJSON names).
    #[serde(rename = "1.0")]
    V1_0,
    /// A2A v0.3.0 (top-level url and protocolVersion).
    #[serde(rename = "0.3.0")]
    V0_3,
}

impl SchemaVersion {
    /// Every pinned version, newest first.
    pub const ALL: [SchemaVersion; 2] = [SchemaVersion::V1_0, SchemaVersion::V0_3];

    /// Version label as used in reports.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            SchemaVersion::V1_0 => "1.0",
            SchemaVersion::V0_3 => "0.3.0",
        }
    }

    /// Guess the version from the card's shape.
    ///
    /// v1.0 cards list `supportedInterfaces`; v0.3 cards carry a top-level
    /// `url` or a `protocolVersion` starting with `0.`. Anything else is
    /// checked as the newest version.
    #[must_use]
    pub fn detect(card: &Value) -> SchemaVersion {
        let has = |key: &str| card.get(key).is_some();
        let old_protocol = card
            .get("protocolVersion")
            .and_then(Value::as_str)
            .is_some_and(|v| v.starts_with("0."));
        if !has("supportedInterfaces") && (has("url") || old_protocol) {
            SchemaVersion::V0_3
        } else {
            SchemaVersion::V1_0
        }
    }
}
