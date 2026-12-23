//! The binary's exit codes and output, run as a subprocess.
#![allow(clippy::unwrap_used)]

use serde_json::Value;
use std::process::{Command, Output};

fn fixture(name: &str) -> String {
    let dir = env!("CARGO_MANIFEST_DIR");
    format!("{dir}/../agentvetted-card/tests/fixtures/{name}")
}

/// Run the binary. Card runs never fetch signing keys, so tests stay offline.
fn run(args: &[&str]) -> Output {
    let offline = (args.first() == Some(&"card")).then_some("--no-key-fetch");
    Command::new(env!("CARGO_BIN_EXE_agentvetted"))
        .args(args)
        .args(offline)
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn code(args: &[&str]) -> i32 {
    run(args).status.code().unwrap()
}

#[test]
fn exit_codes_follow_the_plan() {
    assert_eq!(
        code(&["card", "--file", &fixture("v1-spec-sample.json")]),
        0
    );
    assert_eq!(code(&["card", "--file", &fixture("v1-invalid.json")]), 1);
    assert_eq!(code(&["card", "--file", &fixture("v1-warnings.json")]), 0);
    assert_eq!(
        code(&["card", "--file", &fixture("v1-warnings.json"), "--strict"]),
        2
    );
    assert_eq!(code(&["card", "--file", "/no/such/card.json"]), 3);
    assert_eq!(
        code(&["card", "https://169.254.169.254/latest/meta-data/"]),
        3
    );
    assert_eq!(code(&["card", "http://example.com/card.json"]), 3);
}

#[test]
fn json_report_has_the_documented_shape() {
    let out = run(&["card", "--file", &fixture("v0.3-minimal.json"), "--json"]);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["format_version"], "1.0");
    assert_eq!(v["tool"]["name"], "agentvetted");
    assert_eq!(v["outcome"], "pass");
    assert_eq!(v["schema_version"], "0.3.0");
    assert_eq!(v["source"]["kind"], "file");
    assert_eq!(v["card_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(
        v["claims"],
        serde_json::json!(["*.example.com (from provider.url)"])
    );
    assert_eq!(v["evidence"].as_array().unwrap().len(), 3);
    assert_eq!(v["evidence"][2]["type"], "card_signature");
    assert_eq!(v["evidence"][2]["status"], "not_present");
    assert_eq!(v["card"]["interfaces"].as_array().unwrap().len(), 2);
}

#[test]
fn json_error_report_for_refused_urls() {
    let out = run(&["card", "https://[::ffff:127.0.0.1]/", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["outcome"], "error");
    assert!(v["error"].as_str().unwrap().contains("not allowed"));
}

#[test]
fn schema_can_be_forced() {
    let args = [
        "card",
        "--file",
        &fixture("v0.3-minimal.json"),
        "--schema",
        "1.0",
    ];
    assert_eq!(code(&args), 1);
}

#[test]
fn findings_are_printed_with_paths() {
    let out = run(&["card", "--file", &fixture("v1-invalid.json")]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("FAIL "), "{text}");
    assert!(text.contains("/skills/0/tags"), "{text}");
}

#[test]
fn usage_errors() {
    assert_eq!(code(&["card"]), 3, "usage errors are input errors");
    assert_eq!(
        code(&["card", "--follow-redirects", "9", "https://example.com/"]),
        3
    );
    assert_eq!(code(&["--version"]), 0);
}

#[test]
fn bad_domains_and_challenges_are_usage_errors() {
    let f = fixture("v0.3-origin-flags.json");
    for bad in [
        ["--domain", "*.github.io"],
        ["--domain", "10.0.0.1"],
        ["--challenge", "short:x"],
    ] {
        let out = run(&["card", "--file", &f, bad[0], bad[1]]);
        assert_eq!(out.status.code(), Some(3), "{bad:?}");
    }
}

#[test]
fn human_output_lists_domains_and_evidence() {
    let out = run(&["card", "--file", &fixture("v0.3-origin-flags.json")]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("domains  *.acme.com (from provider.url)"),
        "{text}"
    );
    assert!(
        text.contains("verified endpoint api.acme.com [label_match]"),
        "{text}"
    );
    assert!(
        text.contains("warning endpoint acme-agent.fly.dev [outside_claimed_domains]"),
        "{text}"
    );
}
