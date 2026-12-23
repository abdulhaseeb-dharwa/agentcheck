//! `--sarif` writes a SARIF 2.1.0 log next to the usual output.
#![allow(clippy::unwrap_used)]

use serde_json::Value;
use std::path::PathBuf;
use std::process::Command;

fn fixture(name: &str) -> String {
    let dir = env!("CARGO_MANIFEST_DIR");
    format!("{dir}/../agentvetted-card/tests/fixtures/{name}")
}

/// Check `card` offline, write SARIF, and return the exit code and the log.
/// Each test writes its own file, so tests running at once don't clash.
fn sarif(card: &str, extra: &[&str]) -> (i32, Value) {
    let test = std::thread::current()
        .name()
        .unwrap_or("test")
        .replace("::", "-");
    let out: PathBuf = [env!("CARGO_TARGET_TMPDIR"), &format!("{test}-{card}.sarif")]
        .iter()
        .collect();
    let status = Command::new(env!("CARGO_BIN_EXE_agentvetted"))
        .args([
            "card",
            "--file",
            &fixture(card),
            "--no-key-fetch",
            "--sarif",
        ])
        .arg(&out)
        .args(extra)
        .output()
        .unwrap()
        .status;
    let log = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    (status.code().unwrap(), log)
}

fn results(log: &Value) -> &Vec<Value> {
    log["runs"][0]["results"].as_array().unwrap()
}

#[test]
fn log_has_the_sarif_shape() {
    let (code, log) = sarif("v0.3-origin-flags.json", &[]);
    assert_eq!(code, 0);
    assert_eq!(log["version"], "2.1.0");
    let driver = &log["runs"][0]["tool"]["driver"];
    assert_eq!(driver["name"], "agentvetted");
    let rules: Vec<&str> = driver["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    for r in results(&log) {
        assert!(rules.contains(&r["ruleId"].as_str().unwrap()));
        let uri = &r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"];
        assert!(uri.as_str().unwrap().ends_with("v0.3-origin-flags.json"));
    }
}

#[test]
fn content_flags_point_at_their_line() {
    let (_, log) = sarif("v0.3-origin-flags.json", &[]);
    let flag = results(&log)
        .iter()
        .find(|r| r["ruleId"] == "content_flag/instruction_like_text")
        .unwrap();
    let place = &flag["locations"][0];
    assert_eq!(
        place["logicalLocations"][0]["fullyQualifiedName"],
        "/skills/0/description"
    );
    assert!(
        place["physicalLocation"]["region"]["startLine"]
            .as_u64()
            .unwrap()
            > 1
    );
}

#[test]
fn invalid_card_gives_error_results() {
    let (code, log) = sarif("v1-invalid.json", &[]);
    assert_eq!(code, 1);
    assert!(results(&log).iter().any(|r| r["level"] == "error"));
}

#[test]
fn mismatched_domain_is_an_error() {
    let (code, log) = sarif("v1-spec-sample.json", &["--domain", "other.org"]);
    assert_eq!(code, 1);
    let origin = |r: &&Value| r["ruleId"].as_str().unwrap().contains("origin_control");
    assert!(
        results(&log)
            .iter()
            .filter(origin)
            .all(|r| r["level"] == "error")
    );
    assert!(results(&log).iter().any(|r| origin(&r)));
}

#[test]
fn passing_card_has_no_error_results() {
    let (code, log) = sarif("v1-spec-sample.json", &[]);
    assert_eq!(code, 0);
    assert!(results(&log).iter().all(|r| r["level"] != "error"));
}
