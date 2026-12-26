//! Why a policy reached its decision, as the `reason` of a [`crate::Verdict`].

/// The agent named in `User-Agent` sent from an address its vendor does
/// not publish.
pub const CLAIM_MISMATCH: &str = "claim_mismatch";
/// Some evidence failed or expired.
pub const EVIDENCE_FAILED: &str = "evidence_failed";
/// The policy requires a verified request signature and there is none.
pub const SIGNED_REQUEST_REQUIRED: &str = "signed_request_required";
/// The request path could be read more than one way (`..`, `//`, `%2F`
/// and the like) and the policy has routes, so it is refused.
pub const PATH_NOT_CANONICAL: &str = "path_not_canonical";
/// The policy requires a verified card signature and there is none.
pub const SIGNED_CARD_REQUIRED: &str = "signed_card_required";
/// An `[[agent]]` rule matched the signer's key id.
pub const KEYID_RULE: &str = "keyid_rule";
/// An `[[agent]]` rule matched the operator's domain.
pub const OPERATOR_RULE: &str = "operator_rule";
/// An `[[agent]]` rule matched the agent whose `User-Agent` claim matched.
pub const CLAIMED_RULE: &str = "claimed_rule";
/// Some evidence is a warning and the policy sets `on_warning`.
pub const WARNING: &str = "warning";
/// No rule matched.
pub const DEFAULT: &str = "default";
