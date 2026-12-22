//! The bytes a card signature covers (A2A section 8.4.1).
//!
//! The signer drops `signatures`, removes default values the way Protocol
//! Buffers field presence does, then applies JCS (RFC 8785). A verifier can't
//! know which fields the signer's schema marks `optional`, so it tries two
//! forms of the card it received: as served, and with empty strings and
//! empty arrays removed. Both are the received card; neither adds content.

use serde_json::{Map, Value};

/// Which canonical form a signature matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// JCS of the card as served, without `signatures`.
    AsServed,
    /// JCS after removing empty strings and empty arrays.
    DefaultsRemoved,
}

impl Form {
    /// Name used in evidence details.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Form::AsServed => "jcs",
            Form::DefaultsRemoved => "jcs_defaults_removed",
        }
    }
}

/// Canonical payloads for a card, one per [`Form`], deduplicated.
#[derive(Debug, Clone)]
pub struct Payloads(Vec<(Form, Vec<u8>)>);

impl Payloads {
    /// Build the payloads. A card that is not a JSON object has none.
    #[must_use]
    pub fn new(card: &Value) -> Self {
        let Value::Object(map) = card else {
            return Self(Vec::new());
        };
        let mut unsigned = map.clone();
        unsigned.remove("signatures");
        let served = Value::Object(unsigned);
        let stripped = strip(&served);
        let mut out = Vec::new();
        for (form, value) in [
            (Form::AsServed, &served),
            (Form::DefaultsRemoved, &stripped),
        ] {
            if let Ok(bytes) = serde_json_canonicalizer::to_vec(value)
                && !out.iter().any(|(_, b)| *b == bytes)
            {
                out.push((form, bytes));
            }
        }
        Self(out)
    }

    /// The payloads in the order they are tried.
    pub fn iter(&self) -> impl Iterator<Item = (Form, &[u8])> {
        self.0.iter().map(|(f, b)| (*f, b.as_slice()))
    }
}

fn strip(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let kept: Map<String, Value> = map
                .iter()
                .filter(|(_, v)| !is_empty_default(v))
                .map(|(k, v)| (k.clone(), strip(v)))
                .collect();
            Value::Object(kept)
        }
        Value::Array(items) => Value::Array(items.iter().map(strip).collect()),
        other => other.clone(),
    }
}

fn is_empty_default(value: &Value) -> bool {
    match value {
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        _ => false,
    }
}
