//! Applying a policy to evidence.

use crate::{Decision, Match, Policy, Verdict, reason};
use agentcheck_core::{EvidenceRecord, EvidenceStatus, EvidenceType};
use agentcheck_origin::HostName;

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
        let (decision, reason) = self.decide(keyid.as_deref(), operator.as_ref(), &evidence);
        Verdict {
            decision,
            reason,
            keyid,
            operator: operator.map(|h| h.to_string()),
            evidence,
        }
    }

    fn decide(
        &self,
        keyid: Option<&str>,
        operator: Option<&HostName>,
        evidence: &[EvidenceRecord],
    ) -> (Decision, &'static str) {
        let bad = |e: &EvidenceRecord| {
            matches!(e.status, EvidenceStatus::Failed | EvidenceStatus::Expired)
        };
        if evidence.iter().any(bad) {
            return (Decision::Deny, reason::EVIDENCE_FAILED);
        }
        if self.require.signed_request && !verified(evidence, EvidenceType::KeyPossession) {
            return (Decision::Deny, reason::SIGNED_REQUEST_REQUIRED);
        }
        if self.require.signed_card && !verified(evidence, EvidenceType::CardSignature) {
            return (Decision::Deny, reason::SIGNED_CARD_REQUIRED);
        }
        if let Some(found) = self.rule_for(keyid, operator) {
            return found;
        }
        let warned = evidence.iter().any(|e| e.status == EvidenceStatus::Warning);
        match self.on_warning.filter(|_| warned) {
            Some(decision) => (decision, reason::WARNING),
            None => (self.default, reason::DEFAULT),
        }
    }

    /// Key id rules first, then operator rules, each in file order.
    fn rule_for(
        &self,
        keyid: Option<&str>,
        operator: Option<&HostName>,
    ) -> Option<(Decision, &'static str)> {
        let by_key = self.rules.iter().find(|r| match (&r.what, keyid) {
            (Match::KeyId(want), Some(got)) => want == got,
            _ => false,
        });
        if let Some(rule) = by_key {
            return Some((rule.decision, reason::KEYID_RULE));
        }
        let by_operator = self.rules.iter().find(|r| match (&r.what, operator) {
            (Match::Operator(claim), Some(host)) => claim.covers(host),
            _ => false,
        });
        by_operator.map(|r| (r.decision, reason::OPERATOR_RULE))
    }
}

fn verified(evidence: &[EvidenceRecord], kind: EvidenceType) -> bool {
    evidence
        .iter()
        .any(|e| e.evidence_type == kind && e.status == EvidenceStatus::Verified)
}
