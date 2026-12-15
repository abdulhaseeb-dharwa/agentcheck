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
            let (keys, source) = load_keys(&signed, keys_file).await?;
            let mut check = RequestCheck::new(OffsetDateTime::now_utc());
            if let Some(want) = expected {
                check = check.expect_authority(want);
            }
            (signed.verify(keys.as_ref(), &check), source)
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

async fn load_keys(
    signed: &SignedRequest,
    keys_file: Option<&Path>,
) -> Result<(Option<RequestKeys>, Option<String>), String> {
    if let Some(path) = keys_file {
        let mut keys = RequestKeys::default();
        keys.add_key_set(&keys::read(path)?)
            .map_err(|e| e.to_string())?;
        return Ok((Some(keys), Some(path.display().to_string())));
    }
    let Some(source) = signed.key_sources().first() else {
        return Ok((None, None));
    };
    let fetched = keys::fetch(source.url()).await.ok().and_then(|bytes| {
        let mut keys = RequestKeys::default();
        keys.add_key_set(&bytes).ok().map(|_| keys)
    });
    Ok((fetched, Some(source.url().to_string())))
}
