//! The check behind [`crate::check_card`], kept free of browser types so it
//! runs and tests natively.

use agentvetted_card::CardReport;
use agentvetted_core::{EvidenceRecord, Outcome, REPORT_FORMAT_VERSION};
use agentvetted_origin::{Binder, CardFetch, DomainClaim, derive_claims};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use url::Url;

/// What the page passes in.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// The card's text.
    pub text: &'a str,
    /// URL the page asked for; empty for pasted text.
    pub requested: &'a str,
    /// URL the body came from after redirects; empty means `requested`.
    pub fetched: &'a str,
    /// Claimed domains, separated by spaces or commas.
    pub domains: &'a str,
    /// Milliseconds since the Unix epoch.
    pub now_ms: f64,
}

/// The report the page shows: the CLI's card report without signatures.
#[derive(Debug, Serialize)]
pub struct WebReport {
    /// Report format version.
    pub format_version: &'static str,
    /// The URL checked, or `pasted card`.
    pub subject: String,
    /// Validation, hash and normalized card.
    #[serde(flatten)]
    pub card: CardReport,
    /// Domains the origin evidence was checked against.
    pub claims: Vec<String>,
    /// Origin evidence and content flags; empty when the card is not valid.
    pub evidence: Vec<EvidenceRecord>,
}

/// Check the card in `input`. A bad card is a failing report, not an error.
///
/// # Errors
///
/// A message naming the URL or domain in `input` that could not be parsed.
pub fn inspect(input: &Input<'_>) -> Result<WebReport, String> {
    let given = parse_domains(input.domains)?;
    let fetch = card_fetch(input.requested, input.fetched)?;
    let mut card = agentvetted_card::check(input.text.as_bytes(), None);
    let subject = fetch
        .as_ref()
        .map_or("pasted card".to_owned(), |f| f.requested.to_string());
    let mut report = WebReport {
        format_version: REPORT_FORMAT_VERSION,
        subject,
        claims: Vec::new(),
        evidence: Vec::new(),
        card: card.clone(),
    };
    let (Some(normal), Ok(raw)) = (&card.card, agentvetted_card::parse(input.text.as_bytes()))
    else {
        return Ok(report);
    };
    let provider = raw.pointer("/provider/url").and_then(Value::as_str);
    let claims = derive_claims(given, provider, fetch.as_ref().map(|f| &f.requested));
    let binder = Binder {
        claims: &claims,
        proofs: &[],
        now: now(input.now_ms),
    };
    let mut evidence = vec![binder.card(fetch.as_ref())];
    evidence.extend(binder.endpoints(normal.interfaces.iter().map(|i| i.url.as_str())));
    evidence.extend(agentvetted_lint::content_flags(&raw, &claims));
    card.outcome = card.outcome.max(Outcome::from_evidence(&evidence));
    report.card = card;
    report.claims = claims.iter().map(ToString::to_string).collect();
    report.evidence = evidence;
    Ok(report)
}

fn parse_domains(text: &str) -> Result<Vec<DomainClaim>, String> {
    let names = text.split([' ', ',']).filter(|d| !d.is_empty());
    names
        .map(|d| d.parse().map_err(|e| format!("domain `{d}`: {e}")))
        .collect()
}

fn card_fetch(requested: &str, fetched: &str) -> Result<Option<CardFetch>, String> {
    if requested.is_empty() {
        return Ok(None);
    }
    let url = |u: &str| Url::parse(u).map_err(|e| format!("URL `{u}`: {e}"));
    let requested = url(requested)?;
    let final_url = if fetched.is_empty() {
        requested.clone()
    } else {
        url(fetched)?
    };
    let redirects = if final_url == requested {
        vec![]
    } else {
        vec![requested.clone()]
    };
    Ok(Some(CardFetch {
        requested,
        final_url,
        redirects,
    }))
}

/// The page's clock; the epoch if the value is out of range.
#[allow(clippy::cast_possible_truncation)] // Milliseconds fit an i128 many times over.
fn now(ms: f64) -> OffsetDateTime {
    let nanos = (ms.trunc() as i128).saturating_mul(1_000_000);
    OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}
