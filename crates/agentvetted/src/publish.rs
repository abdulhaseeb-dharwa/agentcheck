//! The `publish` command: write an agent's key directory, or check it live.

use crate::args::PublishArgs;
use crate::request::RequestReport;
use crate::{cli, input, output};
use agentvetted_client::{AgentKey, MAX_KEY_FILE_BYTES, Signer, sign};
use agentvetted_core::{EvidenceStatus, Outcome};
use agentvetted_inspect::request::RequestVerifier;
use agentvetted_sig::request::{DIRECTORY_PATH, authority};
use std::io::Write;
use std::path::Path;
use time::OffsetDateTime;
use url::Url;

/// The media type servers must send the key directory with.
const MEDIA_TYPE: &str = "application/http-message-signatures-directory+json";

/// Write the key directory (`--out`) or check the live one (`--check`).
pub async fn run(args: PublishArgs) -> u8 {
    let key = match load(&args.key) {
        Ok(key) => key,
        Err(e) => return output::fatal(&e),
    };
    match (&args.out, &args.check) {
        (Some(dir), _) => write(dir, &key, &args.key),
        (None, Some(origin)) => check(origin, key, args.json).await,
        (None, None) => output::fatal("give --out or --check"),
    }
}

fn load(path: &Path) -> Result<AgentKey, String> {
    let bytes = input::read_capped(path, MAX_KEY_FILE_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{}: not text", path.display()));
    AgentKey::from_jwk(text?).map_err(|e| format!("{}: {e}", path.display()))
}

fn write(dir: &Path, key: &AgentKey, key_path: &Path) -> u8 {
    let path = dir.join(DIRECTORY_PATH.trim_start_matches('/'));
    let written = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| std::fs::write(&path, key.key_directory()));
    if let Err(e) = written {
        return output::fatal(&format!("cannot write {}: {e}", path.display()));
    }
    let mut out = anstream::stdout();
    let _ = writeln!(
        out,
        "wrote key directory {} (public key only)",
        path.display()
    );
    let _ = writeln!(out, "serve it at https://<your agent>{DIRECTORY_PATH}");
    let _ = writeln!(out, "with Content-Type: {MEDIA_TYPE}");
    let shown = key_path.display();
    let _ = writeln!(
        out,
        "then: agentvetted publish --key {shown} --check https://<your agent>"
    );
    crate::exit::OK
}

/// Sign a request as the agent at `origin`, then verify it as a server
/// would: keys fetched from the live directory, authority checked. Anything
/// short of a verified signature fails.
async fn check(origin: &str, key: AgentKey, json: bool) -> u8 {
    let agent = match agent_origin(origin) {
        Ok(url) => url,
        Err(e) => return output::input_error(origin, &e, json),
    };
    let directory = agent
        .join(DIRECTORY_PATH)
        .map_or(agent.to_string(), String::from);
    let mut req = http::Request::new(());
    *req.uri_mut() = match agent.as_str().parse() {
        Ok(uri) => uri,
        Err(e) => return output::input_error(origin, &format!("{e}"), json),
    };
    let signed = Signer::from_key(key, agent).map(|s| sign(&mut req, &s));
    if let Err(e) | Ok(Err(e)) = signed {
        return output::input_error(origin, &e.to_string(), json);
    }
    let Some(host) = authority(&req) else {
        return output::input_error(origin, "no host", json);
    };
    let verifier = RequestVerifier::new()
        .without_nonces()
        .expect_authority(&host);
    let seen = verifier.verify(&req, OffsetDateTime::now_utc()).await;
    let keys = seen.key_source.map(|u| u.to_string());
    let accepted = seen.evidence.status == EvidenceStatus::Verified;
    let mut report = RequestReport::new(directory, Some(host), keys, vec![seen.evidence]);
    if !accepted {
        // A server would not accept this agent yet, so the check fails.
        report.outcome = Outcome::Fail;
    }
    output::request(&report, json);
    cli::exit_code(report.outcome, false)
}

/// The `https` origin of `raw`, with no path.
fn agent_origin(raw: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("not a URL: {e}"))?;
    if url.scheme() != "https" || url.host().is_none() {
        return Err("the agent URL must be https://<host>".to_owned());
    }
    Url::parse(&url.origin().ascii_serialization()).map_err(|e| e.to_string())
}
