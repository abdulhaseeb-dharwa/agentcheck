//! Turning hosts into `card_origin_control` and `endpoint_origin_control`
//! evidence, host by host, as AgentMesh v0.2 section 10a describes. A host
//! outside claims the caller gave fails; outside a claim derived from the card
//! it is a warning.

use crate::claim::{ClaimSource, DomainClaim};
use crate::host::HostName;
use crate::proof::HostProof;
use crate::reason;
use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType};
use time::{Duration, OffsetDateTime};
use url::Url;

/// How long verified origin evidence stays valid before a recheck.
pub const VALIDITY: Duration = Duration::hours(24);

/// How the card was fetched: the URL asked for, where the body came from,
/// and every URL that redirected on the way.
#[derive(Debug, Clone)]
pub struct CardFetch {
    /// URL requested.
    pub requested: Url,
    /// URL the body came from.
    pub final_url: Url,
    /// URLs that redirected, in order.
    pub redirects: Vec<Url>,
}

/// Evaluates hosts against claims and proofs at a fixed time.
#[derive(Debug, Clone)]
pub struct Binder<'a> {
    /// Claimed domains.
    pub claims: &'a [DomainClaim],
    /// Proofs the caller checked.
    pub proofs: &'a [HostProof],
    /// Timestamp for `verified_at`.
    pub now: OffsetDateTime,
}

impl Binder<'_> {
    /// `card_origin_control` for the card. `None` means it came from a file.
    #[must_use]
    pub fn card(&self, fetch: Option<&CardFetch>) -> EvidenceRecord {
        let kind = EvidenceType::CardOriginControl;
        let Some(fetch) = fetch else {
            return record(kind, "https_fetch", EvidenceStatus::NotPresent)
                .with_reason(reason::NO_CARD_URL);
        };
        let hosts = std::iter::once(&fetch.requested)
            .chain(&fetch.redirects)
            .chain(std::iter::once(&fetch.final_url));
        let mut seen: Vec<String> = hosts
            .filter_map(|u| u.host_str().map(str::to_owned))
            .collect();
        seen.dedup();
        if seen.len() > 1 {
            return record(kind, "https_fetch", EvidenceStatus::Failed)
                .with_reason(reason::CROSS_HOST_REDIRECT)
                .with_detail(format!("redirected across hosts: {}", seen.join(" -> ")));
        }
        self.url(kind, &fetch.final_url)
    }

    /// One `endpoint_origin_control` record per distinct endpoint host,
    /// in the order the hosts first appear.
    #[must_use]
    pub fn endpoints<'u>(&self, urls: impl IntoIterator<Item = &'u str>) -> Vec<EvidenceRecord> {
        let kind = EvidenceType::EndpointOriginControl;
        let mut out: Vec<EvidenceRecord> = Vec::new();
        for raw in urls {
            let rec = match Url::parse(raw) {
                Ok(url) => self.url(kind, &url),
                Err(e) => record(kind, "label_match", EvidenceStatus::Failed)
                    .with_reason(reason::INVALID_URL)
                    .with_detail(format!("`{}`: {e}", crate::error::clip(raw))),
            };
            if rec.host.is_none() || !out.iter().any(|r| r.host == rec.host) {
                out.push(rec);
            }
        }
        out
    }

    fn url(&self, kind: EvidenceType, url: &Url) -> EvidenceRecord {
        match HostName::from_url(url) {
            Ok(host) => self.host(kind, &host),
            Err(e) => {
                let why = if url.host().is_some() {
                    reason::IP_LITERAL
                } else {
                    reason::INVALID_URL
                };
                let rec = record(kind, "label_match", EvidenceStatus::Failed).with_reason(why);
                let rec = rec.with_detail(e.to_string());
                match url.host_str() {
                    Some(h) => rec.with_host(h),
                    None => rec,
                }
            }
        }
    }

    fn host(&self, kind: EvidenceType, host: &HostName) -> EvidenceRecord {
        if let Some(claim) = self.claims.iter().find(|c| c.covers(host)) {
            return self.verified(kind, "label_match", host, format!("under {claim}"));
        }
        if let Some(p) = self.proofs.iter().find(|p| &p.host == host) {
            return self.verified(kind, p.method.as_str(), host, "proof checked".to_owned());
        }
        let rec = record(kind, "label_match", EvidenceStatus::Failed).with_host(host.as_str());
        if self.claims.is_empty() {
            let rec = EvidenceRecord {
                status: EvidenceStatus::NotPresent,
                ..rec
            };
            return rec.with_reason(reason::NO_CLAIM);
        }
        // A mismatch with a claim the caller gave fails; with a claim guessed
        // from the card it is a warning, since the guess may be too narrow.
        let given = self.claims.iter().all(|c| c.source == ClaimSource::Given);
        let status = if given {
            EvidenceStatus::Failed
        } else {
            EvidenceStatus::Warning
        };
        let names: Vec<String> = self.claims.iter().map(ToString::to_string).collect();
        EvidenceRecord { status, ..rec }
            .with_reason(reason::OUTSIDE)
            .with_detail(format!("not under {}", names.join(", ")))
    }

    fn verified(
        &self,
        kind: EvidenceType,
        method: &str,
        host: &HostName,
        detail: String,
    ) -> EvidenceRecord {
        let mut rec = record(kind, method, EvidenceStatus::Verified)
            .with_host(host.as_str())
            .with_detail(detail);
        rec.verified_at = Some(self.now);
        rec.expires_at = Some(self.now + VALIDITY);
        rec
    }
}

fn record(kind: EvidenceType, method: &str, status: EvidenceStatus) -> EvidenceRecord {
    EvidenceRecord::new(kind, method, status)
}
