//! `keygen` and `publish`: from no key to a key directory, run as a subprocess.
#![allow(clippy::unwrap_used)]

use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentvetted"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

/// A fresh, empty folder for one test.
fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("agentvetted-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn keygen(dir: &std::path::Path) -> (String, Output) {
    let key = dir.join("agent-key.jwk").display().to_string();
    let out = run(&["keygen", "--out", &key]);
    (key, out)
}

#[test]
fn keygen_writes_a_private_key_and_never_prints_it() {
    let (key, out) = keygen(&folder("keygen"));
    assert_eq!(out.status.code(), Some(0));
    let jwk: Value = serde_json::from_str(&std::fs::read_to_string(&key).unwrap()).unwrap();
    let d = jwk["d"].as_str().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(jwk["kid"].as_str().unwrap()));
    assert!(!stdout.contains(d) && !String::from_utf8_lossy(&out.stderr).contains(d));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn keygen_never_replaces_a_key() {
    let dir = folder("keygen-twice");
    let (key, _) = keygen(&dir);
    let before = std::fs::read(&key).unwrap();
    assert_eq!(keygen(&dir).1.status.code(), Some(3));
    assert_eq!(std::fs::read(&key).unwrap(), before);
}

#[test]
fn publish_writes_the_public_key_directory() {
    let dir = folder("publish");
    let (key, _) = keygen(&dir);
    let public = dir.join("public").display().to_string();
    let out = run(&["publish", "--key", &key, "--out", &public]);
    assert_eq!(out.status.code(), Some(0));
    let file = dir.join("public/.well-known/http-message-signatures-directory");
    let directory: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let jwk: Value = serde_json::from_str(&std::fs::read_to_string(&key).unwrap()).unwrap();
    let published = &directory["keys"][0];
    assert_eq!(published["kid"], jwk["kid"]);
    assert_eq!(published["x"], jwk["x"]);
    assert!(published.get("d").is_none());
}

#[test]
fn publish_needs_a_good_key_and_one_mode() {
    let dir = folder("publish-bad");
    let (key, _) = keygen(&dir);
    assert_eq!(run(&["publish", "--key", &key]).status.code(), Some(3));
    let missing = dir.join("none.jwk").display().to_string();
    let out = run(&["publish", "--key", &missing, "--out", "x"]);
    assert_eq!(out.status.code(), Some(3));
    let check = ["publish", "--key", &key, "--check", "http://agent.example"];
    assert_eq!(run(&check).status.code(), Some(3));
}

#[test]
fn check_reports_why_the_live_directory_is_unusable() {
    let (key, _) = keygen(&folder("publish-check"));
    let out = run(&[
        "publish",
        "--key",
        &key,
        "--check",
        "https://127.0.0.1",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    let want = "https://127.0.0.1/.well-known/http-message-signatures-directory";
    assert_eq!(report["subject"], want);
    assert_eq!(report["evidence"][0]["reason"], "key_unavailable");
    assert!(
        report["evidence"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("key fetch failed")
    );
}
