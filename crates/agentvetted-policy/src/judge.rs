//! Applying a policy to evidence.

use crate::{Decision, Identity, Match, Policy, Verdict, reason};
use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType, Rating};
use agentvetted_origin::HostName;

impl Policy {
    /// Decide about an agent from its `evidence`. Pass `keyid` only when
    /// its signature verified, and `operator` only when that host was
    /// proved; unproved names must not match rules.
    #[must_use]
    pub fn judge(
        &self,
        keyid: Option<String>,
        operator: Option<HostName>,
        evidence: Vec<EvidenceRecord>,
    ) -> Verdict {
        let who = Identity {
            keyid,
            operator,
            claimed: None,
        };
        self.judge_agent(who, evidence)
    }

    /// Decide about an agent shown to be `who` by `evidence`. When the
    /// evidence is about a request (a request signature or a claim check),
    /// the verdict carries its [`Rating`].
    #[must_use]
    pub fn judge_agent(&self, who: Identity, evidence: Vec<EvidenceRecord>) -> Verdict {
        let (decision, reason) = self.decide(&who, &evidence);
        let about_request = evidence.iter().any(|e| {
            matches!(
                e.evidence_type,
                EvidenceType::KeyPossession | EvidenceType::AgentClaim
            )
        });
        Verdict {
            decision,
            reason,
            keyid: who.keyid,
            operator: who.operator.map(|h| h.to_string()),
            claimed: who.claimed,
            rating: about_request.then(|| Rating::from_evidence(&evidence)),
            evidence,
        }
    }

    fn decide(&self, who: &Identity, evidence: &[EvidenceRecord]) -> (Decision, &'static str) {
        let bad = |e: &EvidenceRecord| {
            matches!(e.status, EvidenceStatus::Failed | EvidenceStatus::Expired)
        };
        if let Some(e) = evidence.iter().find(|e| bad(e)) {
            let spoofed = e.evidence_type == EvidenceType::AgentClaim;
            let why = if spoofed {
                reason::CLAIM_MISMATCH
            } else {
                reason::EVIDENCE_FAILED
            };
            return (Decision::Deny, why);
        }
        if self.require.signed_request && !verified(evidence, EvidenceType::KeyPossession) {
            return (Decision::Deny, reason::SIGNED_REQUEST_REQUIRED);
        }
        if self.require.signed_card && !verified(evidence, EvidenceType::CardSignature) {
            return (Decision::Deny, reason::SIGNED_CARD_REQUIRED);
        }
        if let Some(found) = self.rule_for(who) {
            return found;
        }
        let warned = evidence.iter().any(|e| e.status == EvidenceStatus::Warning);
        match self.on_warning.filter(|_| warned) {
            Some(decision) => (decision, reason::WARNING),
            None => (self.default, reason::DEFAULT),
        }
    }

    /// Key id rules first, then operator rules, then claimed-agent rules,
    /// each in file order.
    fn rule_for(&self, who: &Identity) -> Option<(Decision, &'static str)> {
        let first = |test: &dyn Fn(&Match) -> bool, why| {
            let rule = self.rules.iter().find(|r| test(&r.what));
            rule.map(|r| (r.decision, why))
        };
        let key = |m: &Match| matches!((m, &who.keyid), (Match::KeyId(w), Some(g)) if w == g);
        let op = |m: &Match| match (m, &who.operator) {
            (Match::Operator(claim), Some(host)) => claim.covers(host),
            _ => false,
        };
        let named = |m: &Match| matches!((m, &who.claimed), (Match::Claimed(w), Some(g)) if w == g);
        first(&key, reason::KEYID_RULE)
            .or_else(|| first(&op, reason::OPERATOR_RULE))
            .or_else(|| first(&named, reason::CLAIMED_RULE))
    }
}

fn verified(evidence: &[EvidenceRecord], kind: EvidenceType) -> bool {
    evidence
        .iter()
        .any(|e| e.evidence_type == kind && e.status == EvidenceStatus::Verified)
}
