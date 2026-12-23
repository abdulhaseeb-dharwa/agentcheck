//! Origin evidence and content flags in the CLI report.
#![allow(clippy::unwrap_used)]

use serde_json::Value;
use std::process::{Command, Output};

fn fixture(name: &str) -> String {
    let dir = env!("CARGO_MANIFEST_DIR");
    format!("{dir}/../agentvetted-card/tests/fixtures/{name}")
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentvetted"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn json(args: &[&str]) -> (i32, Value) {
    let mut all = vec!["card", "--json", "--no-key-fetch", "--file"];
    all.extend_from_slice(args);
    let out = run(&all);
    (
        out.status.code().unwrap(),
        serde_json::from_slice(&out.stdout).unwrap(),
    )
}

fn by_type<'a>(v: &'a Value, kind: &str) -> Vec<&'a Value> {
    let all = v["evidence"].as_array().unwrap();
    all.iter().filter(|e| e["type"] == kind).collect()
}

#[test]
fn derived_claim_gives_per_host_records_and_warnings() {
    let (code, v) = json(&[&fixture("v0.3-origin-flags.json")]);
    assert_eq!(code, 0, "derived-claim mismatches are warnings");
    assert_eq!(v["outcome"], "warn");
    assert_eq!(v["claims"][0], "*.acme.com (from provider.url)");
    let card = by_type(&v, "card_origin_control");
    assert_eq!(
        (&card[0]["status"], &card[0]["reason"]),
        (&"not_present".into(), &"no_card_url".into())
    );
    let ends = by_type(&v, "endpoint_origin_control");
    let hosts: Vec<_> = ends
        .iter()
        .map(|e| (e["host"].as_str().unwrap(), e["status"].as_str().unwrap()))
        .collect();
    assert_eq!(
        hosts,
        [
            ("api.acme.com", "verified"),
            ("acme-agent.fly.dev", "warning")
        ]
    );
    assert_eq!(ends[0]["method"], "label_match");
    assert!(ends[0]["expires_at"].is_string());
}

#[test]
fn content_flags_carry_code_and_pointer() {
    let (_, v) = json(&[&fixture("v0.3-origin-flags.json")]);
    let flags: Vec<String> = by_type(&v, "content_flag")
        .iter()
        .map(|f| {
            format!(
                "{} {}",
                f["reason"].as_str().unwrap(),
                f["detail"].as_str().unwrap()
            )
        })
        .collect();
    let has = |code: &str, path: &str| {
        flags
            .iter()
            .any(|f| f.starts_with(&format!("{code} {path}:")))
    };
    assert!(has("lookalike_host", "/description"), "{flags:?}");
    assert!(
        has("instruction_like_text", "/skills/0/description"),
        "{flags:?}"
    );
    assert!(
        has("invisible_characters", "/skills/0/description"),
        "{flags:?}"
    );
    assert!(has("mixed_script", "/skills/0/name"), "{flags:?}");
    assert!(
        by_type(&v, "content_flag")
            .iter()
            .all(|f| f["method"] == "lint" && f["status"] == "warning")
    );
}

#[test]
fn given_domains_turn_mismatches_into_failures() {
    let (code, v) = json(&[&fixture("v0.3-origin-flags.json"), "--domain", "*.acme.com"]);
    assert_eq!((code, &v["outcome"]), (1, &"fail".into()));
    let ends = by_type(&v, "endpoint_origin_control");
    assert_eq!(ends[1]["status"], "failed");
    assert_eq!(ends[1]["reason"], "outside_claimed_domains");
    let both = ["--domain", "*.acme.com", "--domain", "acme-agent.fly.dev"];
    let mut args = vec![fixture("v0.3-origin-flags.json")];
    args.extend(both.iter().map(ToString::to_string));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (_, v) = json(&refs);
    assert!(
        by_type(&v, "endpoint_origin_control")
            .iter()
            .all(|e| e["status"] == "verified")
    );
}

#[test]
fn a_bare_domain_covers_its_subdomains() {
    let (_, v) = json(&[&fixture("v0.3-origin-flags.json"), "--domain", "acme.com"]);
    assert_eq!(v["claims"], serde_json::json!(["*.acme.com (given)"]));
    let ends = by_type(&v, "endpoint_origin_control");
    assert_eq!(
        (&ends[0]["host"], &ends[0]["status"]),
        (&"api.acme.com".into(), &"verified".into())
    );
}

#[test]
fn outside_icons_are_info_only() {
    let (_, v) = json(&[&fixture("v1-spec-sample.json")]);
    let icon = by_type(&v, "content_flag").into_iter().find(|f| {
        f["detail"]
            .as_str()
            .is_some_and(|d| d.starts_with("/iconUrl"))
    });
    assert_eq!(icon.map(|f| f["status"].clone()), Some("info".into()));
}

#[test]
fn invalid_cards_get_no_evidence() {
    let (code, v) = json(&[&fixture("v1-invalid.json")]);
    assert_eq!(code, 1);
    assert_eq!(v["evidence"], serde_json::json!([]));
}
