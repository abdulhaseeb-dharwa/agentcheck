//! Fetch an agent's card and gather all its evidence in one call.

use super::{CardKeys, content_flags, origin_evidence, signature_evidence};
use agentvetted_card::CardReport;
use agentvetted_core::{EvidenceRecord, Outcome};
use agentvetted_fetch::{FetchConfig, Fetcher};
use agentvetted_origin::{CardFetch, DomainClaim, derive_claims};
use serde_json::Value;
use url::Url;

/// Where A2A agents publish their card, under their origin.
pub const CARD_PATH: &str = "/.well-known/agent-card.json";

/// A fetched card with its schema report, claimed domains and evidence.
#[derive(Debug, Clone)]
pub struct CardInspection {
    /// The URL the card came from, after any redirects.
    pub url: Url,
    /// Schema validation, hash and normalized card.
    pub report: CardReport,
    /// The domains the agent was checked against.
    pub claims: Vec<DomainClaim>,
    /// Origin, content and signature evidence; empty when the schema failed.
    pub evidence: Vec<EvidenceRecord>,
}

impl CardInspection {
    /// The worse of the schema outcome and the evidence outcome.
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        self.report
            .outcome
            .max(Outcome::from_evidence(&self.evidence))
    }
}

/// Fetch the card at `url` through the safe fetcher (no redirects) and
/// check it as the CLI does with no `--domain`: claims come from
/// `provider.url`, else the card host; signature keys are fetched from `jku`.
///
/// # Errors
///
/// The fetch error as text, when no card could be read.
pub async fn inspect_url(url: &Url) -> Result<CardInspection, String> {
    let client = Fetcher::new(FetchConfig::default()).map_err(|e| e.to_string())?;
    let fetched = client
        .fetch(url.as_str())
        .await
        .map_err(|e| e.to_string())?;
    let fetch = CardFetch {
        requested: url.clone(),
        final_url: fetched.url.clone(),
        redirects: fetched.redirects,
    };
    let report = agentvetted_card::check(&fetched.body, None);
    let mut out = CardInspection {
        url: fetched.url,
        report,
        claims: Vec::new(),
        evidence: Vec::new(),
    };
    let (Some(card), Ok(raw)) = (&out.report.card, agentvetted_card::parse(&fetched.body)) else {
        return Ok(out);
    };
    let provider = raw.pointer("/provider/url").and_then(Value::as_str);
    let claims = derive_claims(Vec::new(), provider, Some(url));
    let urls: Vec<&str> = card.interfaces.iter().map(|i| i.url.as_str()).collect();
    let mut evidence = origin_evidence(&claims, Some(&fetch), &urls, &[]);
    evidence.extend(content_flags(&raw, &claims));
    evidence.extend(signature_evidence(&raw, &claims, false, CardKeys::Fetch).await);
    out.claims = claims;
    out.evidence = evidence;
    Ok(out)
}
