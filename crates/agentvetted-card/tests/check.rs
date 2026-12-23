//! End-to-end checks of card bytes.
#![allow(clippy::unwrap_used)]

use agentvetted_card::{SchemaVersion, check, schemas_compile};
use agentvetted_core::{Outcome, Severity};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn codes(name: &str) -> Vec<String> {
    check(&fixture(name), None)
        .findings
        .into_iter()
        .map(|f| f.code)
        .collect()
}

#[test]
fn pinned_schemas_compile() {
    assert!(schemas_compile());
}

#[test]
fn spec_sample_v1_card_passes() {
    let r = check(&fixture("v1-spec-sample.json"), None);
    assert_eq!(r.outcome, Outcome::Pass, "{:?}", r.findings);
    assert_eq!(r.schema_version, Some(SchemaVersion::V1_0));
    let card = r.card.unwrap();
    assert_eq!(card.name, "GeoSpatial Route Planner Agent");
    assert_eq!(card.interfaces.len(), 3);
    assert_eq!(card.skills.len(), 2);
    assert_eq!(card.signatures, 1);
    assert_eq!(card.provider.as_deref(), Some("Example Geo Services Inc."));
}

#[test]
fn v0_3_card_is_detected_and_normalized() {
    let r = check(&fixture("v0.3-minimal.json"), None);
    assert_eq!(r.outcome, Outcome::Pass, "{:?}", r.findings);
    assert_eq!(r.schema_version, Some(SchemaVersion::V0_3));
    let card = r.card.unwrap();
    let bindings: Vec<_> = card.interfaces.iter().map(|i| i.binding.as_str()).collect();
    assert_eq!(
        bindings,
        ["JSONRPC", "GRPC"],
        "duplicate of main url is dropped"
    );
    assert!(
        card.interfaces
            .iter()
            .all(|i| i.protocol_version == "0.3.0")
    );
}

#[test]
fn invalid_card_reports_located_errors() {
    let r = check(&fixture("v1-invalid.json"), None);
    assert_eq!(r.outcome, Outcome::Fail);
    assert!(r.card.is_none());
    assert!(r.card_sha256.is_some(), "invalid cards are still hashed");
    let paths: Vec<_> = r.findings.iter().map(|f| f.path.as_str()).collect();
    assert!(paths.contains(&""), "missing name at root: {paths:?}");
    assert!(paths.contains(&"/skills/0/tags"), "{paths:?}");
    assert!(paths.contains(&"/capabilities/streaming"), "{paths:?}");
}

#[test]
fn security_scheme_must_pick_exactly_one_kind() {
    assert!(codes("v1-two-schemes.json").contains(&"schema".to_owned()));
}

#[test]
fn insecure_endpoint_and_unknown_protocol_are_warnings() {
    let r = check(&fixture("v1-warnings.json"), None);
    assert_eq!(r.outcome, Outcome::Warn);
    assert!(r.findings.iter().all(|f| f.severity == Severity::Warning));
    let codes: Vec<_> = r.findings.iter().map(|f| f.code.as_str()).collect();
    assert_eq!(codes, ["insecure_endpoint", "unpinned_protocol_version"]);
    let paths: Vec<_> = r.findings.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/supportedInterfaces/0/url",
            "/supportedInterfaces/1/protocolVersion"
        ]
    );
}

#[test]
fn forcing_the_wrong_version_fails() {
    let r = check(&fixture("v0.3-minimal.json"), Some(SchemaVersion::V1_0));
    assert_eq!(r.outcome, Outcome::Fail);
    assert_eq!(r.schema_version, Some(SchemaVersion::V1_0));
}

#[test]
fn malformed_inputs_fail_cleanly() {
    assert_eq!(codes("dup-key.json"), ["parse"]);
    for bytes in [
        &b""[..],
        b"[]",
        b"42",
        b"\"card\"",
        b"null",
        b"{",
        b"\xff\xfe{}",
    ] {
        let r = check(bytes, None);
        assert_eq!(r.outcome, Outcome::Fail, "{bytes:?}");
        assert!(r.card_sha256.is_none());
    }
}

#[test]
fn deep_nesting_does_not_panic() {
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    assert_eq!(check(deep.as_bytes(), None).outcome, Outcome::Fail);
    let deep_obj = format!("{}1{}", "{\"a\":".repeat(10_000), "}".repeat(10_000));
    assert_eq!(check(deep_obj.as_bytes(), None).outcome, Outcome::Fail);
}

#[test]
fn schema_findings_are_capped() {
    let skills: Vec<String> = (0..500).map(|_| "{}".to_owned()).collect();
    let card = format!(
        r#"{{"supportedInterfaces":[],"skills":[{}]}}"#,
        skills.join(",")
    );
    let r = check(card.as_bytes(), None);
    assert_eq!(r.findings.len(), agentvetted_card::MAX_SCHEMA_FINDINGS);
    assert!(r.findings.iter().all(|f| f.message.len() <= 210));
}
