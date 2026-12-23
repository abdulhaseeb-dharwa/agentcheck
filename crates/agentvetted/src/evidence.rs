//! Origin evidence and content flags for a schema-valid card.

use crate::args::OriginArgs;
use crate::input::{Origin, Source};
use crate::proof;
use crate::report::Report;
use agentvetted_core::{EvidenceRecord, EvidenceStatus, Finding, Outcome};
use agentvetted_inspect::card::{CardKeys, content_flags, origin_evidence, signature_evidence};
use agentvetted_origin::{CardFetch, HostName, derive_claims, reason};
use serde_json::Value;
use url::Url;

/// Add claims, origin evidence, content flags and signature evidence to
/// `report`, and fold them into its outcome. Does nothing for a card that failed its schema.
pub async fn attach(
    report: &mut Report,
    source: &Source,
    bytes: &[u8],
    args: &OriginArgs,
    keys: CardKeys<'_>,
) {
    let (Some(card), Ok(raw)) = (&report.card.card, agentvetted_card::parse(bytes)) else {
        return;
    };
    let fetch = card_fetch(source, &report.source);
    let provider = raw.pointer("/provider/url").and_then(Value::as_str);
    let requested = fetch.as_ref().map(|f| &f.requested);
    let claims = derive_claims(args.domains.clone(), provider, requested);
    let urls: Vec<&str> = card.interfaces.iter().map(|i| i.url.as_str()).collect();
    let mut evidence = origin_evidence(&claims, fetch.as_ref(), &urls, &[]);
    if let Some(challenge) = &args.challenge {
        let proofs = proof::prove(challenge, &outside(&evidence)).await;
        evidence = origin_evidence(&claims, fetch.as_ref(), &urls, &proofs);
    }
    evidence.extend(content_flags(&raw, &claims));
    let given = !args.domains.is_empty();
    evidence.extend(signature_evidence(&raw, &claims, given, keys).await);
    report.claims = claims.iter().map(ToString::to_string).collect();
    report.card.findings.extend(failures(&evidence));
    report.card.outcome = report.card.outcome.max(Outcome::from_evidence(&evidence));
    report.evidence = evidence;
}

/// Hosts that no claim covered, so a proof could bind them.
fn outside(evidence: &[EvidenceRecord]) -> Vec<HostName> {
    let outside = |r: &&EvidenceRecord| r.reason.as_deref() == Some(reason::OUTSIDE);
    let hosts = evidence
        .iter()
        .filter(outside)
        .filter_map(|r| r.host.as_deref());
    hosts.filter_map(|h| HostName::parse(h).ok()).collect()
}

fn card_fetch(source: &Source, origin: &Origin) -> Option<CardFetch> {
    let (
        Source::Url(requested),
        Origin::Url {
            final_url,
            redirects,
            ..
        },
    ) = (source, origin)
    else {
        return None;
    };
    Some(CardFetch {
        requested: Url::parse(requested).ok()?,
        final_url: Url::parse(final_url).ok()?,
        redirects: redirects
            .iter()
            .filter_map(|u| Url::parse(u).ok())
            .collect(),
    })
}

/// Code of the finding added for each failed or expired evidence record.
pub const EVIDENCE_FAILED: &str = "evidence_failed";

/// A finding for each failed or expired record, so a card that fails on
/// evidence alone still says why in `findings`.
fn failures(evidence: &[EvidenceRecord]) -> Vec<Finding> {
    let bad =
        |e: &&EvidenceRecord| matches!(e.status, EvidenceStatus::Failed | EvidenceStatus::Expired);
    let kind = |e: &EvidenceRecord| serde_json::to_value(e.evidence_type).ok();
    let line = |e: &EvidenceRecord| {
        let kind = kind(e).and_then(|v| v.as_str().map(str::to_owned));
        let why = e.reason.as_deref().unwrap_or("failed");
        let detail = e.detail.as_deref().map(|d| format!(" ({d})"));
        format!(
            "{}: {why}{}",
            kind.unwrap_or_default(),
            detail.unwrap_or_default()
        )
    };
    let found = |e: &EvidenceRecord| Finding::error(EVIDENCE_FAILED, "", line(e));
    evidence.iter().filter(bad).map(found).collect()
}
