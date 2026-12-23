//! Every JSON report the CLI prints matches the published 1.x schema
//! (`schema/v1.json`), and the schema's names are the ones the code emits.
#![allow(clippy::unwrap_used)]

mod common;

use agentvetted_core::{EvidenceStatus, EvidenceType, REPORT_FORMAT_VERSION, Rating};
use common::{json, jwks, signed_card, signed_request, write};
use serde_json::{Value, json};

fn schema() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../schema/v1.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Validate `doc` against one definition of the schema.
fn assert_matches(def: &str, doc: &Value) {
    let root = json!({"$defs": schema()["$defs"], "$ref": format!("#/$defs/{def}")});
    let validator = jsonschema::validator_for(&root).unwrap();
    let errors: Vec<String> = validator.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{def}: {errors:?}\n{doc:#}");
    assert_eq!(doc["format_version"], REPORT_FORMAT_VERSION);
}

fn fixture(name: &str) -> String {
    let dir = env!("CARGO_MANIFEST_DIR");
    format!("{dir}/../agentvetted-card/tests/fixtures/{name}")
}

#[test]
fn card_reports_match_the_schema() {
    for name in [
        "v1-spec-sample.json",
        "v0.3-origin-flags.json",
        "v1-invalid.json",
        "dup-key.json",
    ] {
        let file = fixture(name);
        let (_, v) = json(&["card", "--file", &file, "--json", "--no-key-fetch"]);
        assert_matches("card_report", &v);
    }
    let card = signed_card("signed.json", false);
    let (_, v) = json(&["card", "--file", &card, "--keys", &jwks(), "--json"]);
    assert_matches("card_report", &v);
}

#[test]
fn request_reports_match_the_schema() {
    let req = signed_request("ok.http", "shop.example");
    let keys = jwks();
    let (_, v) = json(&["request", "--from", &req, "--keys", &keys, "--json"]);
    assert_eq!(v["rating"], "verified");
    assert_matches("request_report", &v);
    let plain = b"GET / HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: curl/8.0\r\n\r\n";
    let req = write("plain.http", plain);
    let (_, v) = json(&["request", "--from", &req, "--peer", "203.0.113.5", "--json"]);
    assert_matches("request_report", &v);
}

#[test]
fn claim_reports_match_the_schema() {
    let ranges = write(
        "ranges.json",
        br#"{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}"#,
    );
    let ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    for ip in ["192.0.2.10", "198.51.100.7"] {
        let args = ["claim", "--user-agent", ua, "--ip", ip, "--ranges", &ranges];
        let (_, v) = json(&[&args[..], &["--no-reverse-dns", "--json"]].concat());
        assert_matches("claim_report", &v);
    }
}

/// Each name the schema lists parses into the Rust type and prints back
/// unchanged, so the schema can't drift from the code.
#[test]
fn schema_names_round_trip_through_the_types() {
    let defs = &schema()["$defs"];
    let names = |def: &str| defs[def]["enum"].as_array().unwrap().clone();
    let check = |def: &str, round: &dyn Fn(Value) -> Value| {
        for name in names(def) {
            assert_eq!(round(name.clone()), name, "{def}");
        }
    };
    check("evidence_type", &|v| {
        let kind: EvidenceType = serde_json::from_value(v).unwrap();
        serde_json::to_value(kind).unwrap()
    });
    check("evidence_status", &|v| {
        let status: EvidenceStatus = serde_json::from_value(v).unwrap();
        serde_json::to_value(status).unwrap()
    });
    check("rating", &|v| {
        let rating: Rating = serde_json::from_value(v).unwrap();
        serde_json::to_value(rating).unwrap()
    });
    assert_eq!(names("evidence_type").len(), 7);
    assert_eq!(names("evidence_status").len(), 9);
}

#[test]
fn the_schema_rejects_renamed_or_unknown_fields() {
    let file = fixture("v0.3-origin-flags.json");
    let (_, good) = json(&["card", "--file", &file, "--json", "--no-key-fetch"]);
    let root = json!({"$defs": schema()["$defs"], "$ref": "#/$defs/card_report"});
    let validator = jsonschema::validator_for(&root).unwrap();
    let mut extra = good.clone();
    extra["surprise"] = json!(1);
    let mut renamed = good.clone();
    renamed["evidence"][0]["status"] = json!("ok");
    let mut old = good;
    old["format_version"] = json!("0.1");
    for bad in [extra, renamed, old] {
        assert!(!validator.is_valid(&bad), "{bad:#}");
    }
}
