use agentvetted_core::{EvidenceRecord, EvidenceStatus, EvidenceType, Rating};

fn rec(kind: EvidenceType, status: EvidenceStatus) -> EvidenceRecord {
    EvidenceRecord::new(kind, "test", status)
}

#[test]
fn a_verified_signature_wins_over_any_claim() {
    let records = [
        rec(EvidenceType::KeyPossession, EvidenceStatus::Verified),
        rec(EvidenceType::AgentClaim, EvidenceStatus::Failed),
    ];
    assert_eq!(Rating::from_evidence(&records), Rating::Verified);
}

#[test]
fn unsigned_requests_are_rated_by_their_claim() {
    let unsigned = rec(EvidenceType::KeyPossession, EvidenceStatus::NotPresent);
    let rate =
        |status| Rating::from_evidence(&[unsigned.clone(), rec(EvidenceType::AgentClaim, status)]);
    assert_eq!(rate(EvidenceStatus::Verified), Rating::ClaimedMatched);
    assert_eq!(rate(EvidenceStatus::Failed), Rating::ClaimedWrong);
    assert_eq!(rate(EvidenceStatus::Info), Rating::Unknown);
    assert_eq!(rate(EvidenceStatus::NotPresent), Rating::Unknown);
    assert_eq!(Rating::from_evidence(&[unsigned]), Rating::Unknown);
}

#[test]
fn ratings_serialize_in_snake_case() {
    let names = [
        (Rating::Verified, "\"verified\""),
        (Rating::ClaimedMatched, "\"claimed_matched\""),
        (Rating::ClaimedWrong, "\"claimed_wrong\""),
        (Rating::Unknown, "\"unknown\""),
    ];
    for (rating, json) in names {
        assert_eq!(serde_json::to_string(&rating).unwrap(), json);
    }
}
