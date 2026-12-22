//! A version-independent view of a schema-valid card.

use crate::version::SchemaVersion;
use serde::Serialize;
use serde_json::Value;

/// One way to reach the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interface {
    /// Endpoint URL as declared.
    pub url: String,
    /// Protocol binding (`JSONRPC`, `GRPC`, `HTTP+JSON`, ...).
    pub binding: String,
    /// A2A protocol version served there.
    pub protocol_version: String,
    /// JSON Pointers to the `url` and protocol version in the card.
    #[serde(skip)]
    pub pointers: (String, String),
}

/// A skill's identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skill {
    /// Skill id.
    pub id: String,
    /// Skill name.
    pub name: String,
}

/// The fields agentvetted reasons about, the same for every schema version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NormalizedCard {
    /// Agent name.
    pub name: String,
    /// Agent version string.
    pub version: String,
    /// Provider organization, if declared.
    pub provider: Option<String>,
    /// Declared interfaces; for v0.3 the main `url` comes first.
    pub interfaces: Vec<Interface>,
    /// Declared skills.
    pub skills: Vec<Skill>,
    /// Number of signatures attached (not verified until v0.3.0).
    pub signatures: usize,
}

fn text(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn items<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Build the normalized view. Call only on a card that passed its schema.
#[must_use]
pub fn normalize(card: &Value, version: SchemaVersion) -> NormalizedCard {
    let skills = items(card, "skills").iter();
    NormalizedCard {
        name: text(card, "name"),
        version: text(card, "version"),
        provider: card.get("provider").map(|p| text(p, "organization")),
        interfaces: interfaces(card, version),
        skills: skills
            .map(|s| Skill {
                id: text(s, "id"),
                name: text(s, "name"),
            })
            .collect(),
        signatures: items(card, "signatures").len(),
    }
}

fn interfaces(card: &Value, version: SchemaVersion) -> Vec<Interface> {
    match version {
        SchemaVersion::V1_0 => items(card, "supportedInterfaces")
            .iter()
            .enumerate()
            .map(|(n, i)| {
                let at = format!("/supportedInterfaces/{n}");
                let ptrs = (format!("{at}/url"), format!("{at}/protocolVersion"));
                iface(i, "protocolBinding", text(i, "protocolVersion"), ptrs)
            })
            .collect(),
        SchemaVersion::V0_3 => v0_3_interfaces(card),
    }
}

fn v0_3_interfaces(card: &Value) -> Vec<Interface> {
    let protocol = text(card, "protocolVersion");
    let declared = text(card, "preferredTransport");
    let binding = if declared.is_empty() {
        "JSONRPC".to_owned()
    } else {
        declared
    };
    let ptrs = ("/url".to_owned(), "/protocolVersion".to_owned());
    let main = iface(card, "", protocol.clone(), ptrs);
    let main = Interface { binding, ..main };
    let extra = items(card, "additionalInterfaces")
        .iter()
        .enumerate()
        .map(|(n, i)| {
            let ptrs = (
                format!("/additionalInterfaces/{n}/url"),
                "/protocolVersion".to_owned(),
            );
            iface(i, "transport", protocol.clone(), ptrs)
        })
        .filter(|i| (&i.url, &i.binding) != (&main.url, &main.binding));
    std::iter::once(main.clone()).chain(extra).collect()
}

fn iface(
    v: &Value,
    binding_key: &str,
    protocol_version: String,
    pointers: (String, String),
) -> Interface {
    Interface {
        url: text(v, "url"),
        binding: text(v, binding_key),
        protocol_version,
        pointers,
    }
}
