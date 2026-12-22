//! Checking an origin challenge for hosts outside the claimed domains: the
//! well-known file first, then the DNS TXT record.

use agentvetted_fetch::{FetchConfig, Fetcher, SystemResolver};
use agentvetted_origin::{Challenge, HostName, HostProof, ProofMethod};

/// Most hosts a single run will try to prove.
const MAX_HOSTS: usize = 8;
/// Largest challenge file read.
const MAX_FILE_BYTES: usize = 1024;

/// The hosts for which the challenge holds.
pub async fn prove(challenge: &Challenge, hosts: &[HostName]) -> Vec<HostProof> {
    let mut proofs = Vec::new();
    for host in hosts.iter().take(MAX_HOSTS) {
        if let Some(method) = prove_one(challenge, host).await {
            let host = host.clone();
            proofs.push(HostProof { host, method });
        }
    }
    proofs
}

async fn prove_one(challenge: &Challenge, host: &HostName) -> Option<ProofMethod> {
    if file_holds(challenge, host).await {
        return Some(ProofMethod::OriginChallenge);
    }
    txt_holds(challenge, host)
        .await
        .then_some(ProofMethod::DnsTxt)
}

async fn file_holds(challenge: &Challenge, host: &HostName) -> bool {
    let Some(url) = challenge.url(host) else {
        return false;
    };
    let mut config = FetchConfig::default().accept_plain_text();
    config.max_body_bytes = MAX_FILE_BYTES;
    let Ok(fetcher) = Fetcher::new(config) else {
        return false;
    };
    let result = fetcher.fetch(url.as_str()).await;
    result.is_ok_and(|f| challenge.file_holds(&f.body))
}

async fn txt_holds(challenge: &Challenge, host: &HostName) -> bool {
    let Ok(resolver) = SystemResolver::new() else {
        return false;
    };
    let records = resolver.txt(&challenge.txt_name(host)).await;
    records.is_ok_and(|r| challenge.txt_holds(&r))
}
