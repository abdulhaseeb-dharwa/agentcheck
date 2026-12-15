//! The `request` command: check a captured request's Web Bot Auth signature.

use crate::keys;
use crate::report::Tool;
use agentcheck_core::{EvidenceRecord, Outcome, REPORT_FORMAT_VERSION};
use agentcheck_sig::request::{
    MAX_REQUEST_BYTES, RequestCheck, RequestKeys, SignedRequest, authority, inspect, parse_request,
};
use serde::Serialize;
use std::path::Path;
use time::OffsetDateTime;
use url::Url;

/// The report for one request.
#[derive(Debug, Serialize)]
pub struct RequestReport {
    /// Report format version.
    pub format_version: &'static str,
    /// Producer.
    pub tool: Tool,
    /// The file checked.
    pub subject: String,
    /// Overall outcome.
    pub outcome: Outcome,
    /// The `@authority` the request was sent to.
    pub authority: Option<String>,
    /// Where the verification keys came from, if anywhere.
    pub keys: Option<String>,
    /// The request signature evidence.
    pub evidence: Vec<EvidenceRecord>,
}

/// Check the request in `path`. Keys come from `keys_file` when given,
/// otherwise from the signer's `Signature-Agent` directory. With
/// `expected`, the request must have been signed for that authority.
pub async fn check(
    path: &Path,
    keys_file: Option<&Path>,
    expected: Option<&str>,
) -> Result<RequestReport, String> {
    let bytes = crate::input::read_capped(path, MAX_REQUEST_BYTES)?;
    let req = parse_request(&bytes).map_err(|e| e.to_string())?;
    let (record, source) = match inspect(&req) {
        Err(done) => (*done, None),
        Ok(signed) => {
            let loaded = load_keys(&signed, keys_file).await?;
            let mut check = RequestCheck::new(OffsetDateTime::now_utc());
            if let Some(want) = expected {
                check = check.expect_authority(want);
            }
            let record = signed.verify(loaded.keys.as_ref(), &check);
            (keys::explain(record, loaded.why.as_deref()), loaded.source)
        }
    };
    let evidence = vec![record];
    Ok(RequestReport {
        format_version: REPORT_FORMAT_VERSION,
        tool: Tool::current(),
        subject: path.display().to_string(),
        outcome: Outcome::from_evidence(&evidence),
        authority: authority(&req),
        keys: source,
        evidence,
    })
}

/// Keys for one request, where they came from, and why there are none.
struct Loaded {
    keys: Option<RequestKeys>,
    source: Option<String>,
    why: Option<String>,
}

async fn load_keys(signed: &SignedRequest, keys_file: Option<&Path>) -> Result<Loaded, String> {
    if let Some(path) = keys_file {
        let mut keys = RequestKeys::default();
        keys.add_key_set(&keys::read(path)?)
            .map_err(|e| e.to_string())?;
        let source = Some(path.display().to_string());
        return Ok(Loaded {
            keys: Some(keys),
            source,
            why: None,
        });
    }
    let Some(source) = signed.key_sources().first() else {
        let why = Some("no Signature-Agent to fetch keys from".to_owned());
        return Ok(Loaded {
            keys: None,
            source: None,
            why,
        });
    };
    let (keys, why) = match fetch_keys(source.url()).await {
        Ok(keys) => (Some(keys), None),
        Err(why) => (None, Some(why)),
    };
    let source = Some(source.url().to_string());
    Ok(Loaded { keys, source, why })
}

async fn fetch_keys(url: &Url) -> Result<RequestKeys, String> {
    let bytes = keys::fetch(url)
        .await
        .map_err(|e| format!("key fetch failed: {e}"))?;
    let mut keys = RequestKeys::default();
    keys.add_key_set(&bytes)
        .map_err(|e| format!("bad key set: {e}"))?;
    if keys.is_empty() {
        return Err("the key set has no supported keys".to_owned());
    }
    Ok(keys)
}
