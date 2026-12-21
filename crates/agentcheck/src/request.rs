//! The `request` command: check a captured request's Web Bot Auth signature.

use crate::keys;
use crate::report::Tool;
use agentcheck_core::{EvidenceRecord, Outcome, REPORT_FORMAT_VERSION};
use agentcheck_inspect::request::RequestVerifier;
use agentcheck_sig::request::{MAX_REQUEST_BYTES, RequestKeys, authority, parse_request};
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
    let mut verifier = RequestVerifier::new().without_nonces();
    if let Some(file) = keys_file {
        let mut trusted = RequestKeys::default();
        trusted
            .add_key_set(&keys::read(file)?)
            .map_err(|e| e.to_string())?;
        verifier = verifier.with_keys(trusted);
    }
    if let Some(want) = expected {
        verifier = verifier.expect_authority(want);
    }
    let seen = verifier
        .verify(
            &agentcheck_inspect::request::head_of(&req),
            OffsetDateTime::now_utc(),
        )
        .await;
    let source = keys_file.map(|p| p.display().to_string());
    let keys = source.or_else(|| seen.key_source.map(|u| u.to_string()));
    let subject = path.display().to_string();
    Ok(RequestReport::new(
        subject,
        authority(&req),
        keys,
        vec![seen.evidence],
    ))
}

impl RequestReport {
    /// A report on `subject` from the request signature `evidence`.
    pub fn new(
        subject: String,
        authority: Option<String>,
        keys: Option<String>,
        evidence: Vec<EvidenceRecord>,
    ) -> Self {
        Self {
            format_version: REPORT_FORMAT_VERSION,
            tool: Tool::current(),
            subject,
            outcome: Outcome::from_evidence(&evidence),
            authority,
            keys,
            evidence,
        }
    }
}
