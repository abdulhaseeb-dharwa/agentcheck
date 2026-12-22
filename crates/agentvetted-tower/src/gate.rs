//! What the layer shares across requests, and how it judges one.

use agentvetted_core::EvidenceStatus;
use agentvetted_inspect::claim::ClaimChecker;
use agentvetted_inspect::request::RequestVerifier;
use agentvetted_policy::{Identity, Policy, Verdict};
use http::{Extensions, HeaderMap, Request, header::USER_AGENT};
use std::net::IpAddr;
use std::sync::Arc;
use time::OffsetDateTime;

/// Finds the address a request came from, in its extensions or headers.
pub type PeerAddr = Arc<dyn Fn(&Extensions, &HeaderMap) -> Option<IpAddr> + Send + Sync>;

/// The claim check and where to find the peer address.
struct Claims {
    checker: ClaimChecker,
    peer: PeerAddr,
}

/// The verifier (key cache, nonce store), the policy, and the claim check.
#[derive(Clone)]
pub(crate) struct Gate {
    verifier: Arc<RequestVerifier>,
    policy: Arc<Policy>,
    claims: Option<Arc<Claims>>,
}

impl Gate {
    pub(crate) fn new(verifier: RequestVerifier, policy: Policy) -> Self {
        Self {
            verifier: Arc::new(verifier),
            policy: Arc::new(policy),
            claims: None,
        }
    }

    pub(crate) fn with_claims(mut self, checker: ClaimChecker, peer: PeerAddr) -> Self {
        self.claims = Some(Arc::new(Claims { checker, peer }));
        self
    }

    /// The peer address of `req`, when claims are checked and it is known.
    pub(crate) fn peer_of<B>(&self, req: &Request<B>) -> Option<IpAddr> {
        let claims = self.claims.as_ref()?;
        (claims.peer)(req.extensions(), req.headers())
    }

    /// Verify the signature; when it does not verify, check the
    /// `User-Agent` claim too; then apply the policy.
    pub(crate) async fn judge(&self, head: Request<()>, peer: Option<IpAddr>) -> Verdict {
        let now = OffsetDateTime::now_utc();
        let found = self.verifier.verify(&head, now).await;
        let signed = found.evidence.status == EvidenceStatus::Verified;
        let mut evidence = vec![found.evidence];
        let mut who = Identity {
            keyid: found.keyid,
            operator: found.operator,
            claimed: None,
        };
        if let Some(claims) = self.claims.as_ref().filter(|_| !signed) {
            let ua = head.headers().get(USER_AGENT).and_then(|v| v.to_str().ok());
            let claim = claims.checker.check(ua, peer, now).await;
            evidence.push(claim.evidence);
            who.claimed = claim.agent;
        }
        self.policy.judge_agent(who, evidence)
    }
}
