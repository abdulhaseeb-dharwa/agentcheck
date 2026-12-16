//! Reading a policy from TOML.

use crate::{Decision, Match, Policy, PolicyError, Rule};
use agentcheck_origin::{ClaimSource, DomainClaim, Scope};
use serde::Deserialize;

/// Largest policy file accepted.
pub const MAX_POLICY_BYTES: usize = 64 * 1024;
/// Most `[[agent]]` rules in one policy.
pub const MAX_RULES: usize = 1000;

/// Evidence a policy insists on before any rule is consulted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Require {
    /// Deny unless the request carries a verified Web Bot Auth signature.
    #[serde(default)]
    pub signed_request: bool,
    /// Deny unless the agent's card carries a verified signature.
    #[serde(default)]
    pub signed_card: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default = "allow")]
    default: Decision,
    #[serde(default)]
    on_warning: Option<Decision>,
    #[serde(default)]
    require: Require,
    #[serde(default)]
    agent: Vec<RuleFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    keyid: Option<String>,
    operator: Option<String>,
    decision: Decision,
}

fn allow() -> Decision {
    Decision::Allow
}

impl Policy {
    /// Parse a policy from TOML text.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] when the text is too big, not valid TOML, has unknown
    /// keys, has too many rules, or a rule names neither or both of `keyid`
    /// and `operator`, or an operator that is not a registrable domain.
    pub fn parse(text: &str) -> Result<Self, PolicyError> {
        if text.len() > MAX_POLICY_BYTES {
            return Err(PolicyError::TooBig(text.len()));
        }
        let file: PolicyFile =
            toml::from_str(text).map_err(|e| PolicyError::Toml(e.message().to_owned()))?;
        if file.agent.len() > MAX_RULES {
            return Err(PolicyError::TooManyRules(file.agent.len()));
        }
        let rules = file
            .agent
            .into_iter()
            .enumerate()
            .map(|(i, r)| rule(i + 1, r));
        Ok(Self {
            default: file.default,
            on_warning: file.on_warning,
            require: file.require,
            rules: rules.collect::<Result<_, _>>()?,
        })
    }

    /// The evidence this policy requires.
    #[must_use]
    pub fn require(&self) -> Require {
        self.require
    }
}

fn rule(index: usize, raw: RuleFile) -> Result<Rule, PolicyError> {
    let bad = |why: &str| PolicyError::Rule {
        index,
        why: why.to_owned(),
    };
    let what = match (raw.keyid, raw.operator) {
        (Some(keyid), None) if !keyid.is_empty() => Match::KeyId(keyid),
        (None, Some(domain)) => {
            let claim = DomainClaim::new(&domain, Scope::Subdomains, ClaimSource::Given);
            Match::Operator(claim.map_err(|e| bad(&e.to_string()))?)
        }
        (Some(_), Some(_)) => return Err(bad("give keyid or operator, not both")),
        _ => return Err(bad("give a keyid or an operator")),
    };
    Ok(Rule {
        what,
        decision: raw.decision,
    })
}
