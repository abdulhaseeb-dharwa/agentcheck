//! Card evidence: origin control, content flags and signatures.

mod remote;
mod signature;

pub use agentvetted_lint::content_flags;
pub use remote::{CARD_PATH, CardInspection, inspect_url};
pub use signature::{CardKeys, KEY_OUTSIDE, signature_evidence};

use agentvetted_core::EvidenceRecord;
use agentvetted_origin::{Binder, CardFetch, DomainClaim, HostProof};
use time::OffsetDateTime;

/// Origin evidence for the card host (when it was fetched) and for each
/// endpoint URL, against `claims`, with `proofs` for hosts outside them.
#[must_use]
pub fn origin_evidence(
    claims: &[DomainClaim],
    fetch: Option<&CardFetch>,
    urls: &[&str],
    proofs: &[HostProof],
) -> Vec<EvidenceRecord> {
    let now = OffsetDateTime::now_utc();
    let binder = Binder {
        claims,
        proofs,
        now,
    };
    let mut out = vec![binder.card(fetch)];
    out.extend(binder.endpoints(urls.iter().copied()));
    out
}
