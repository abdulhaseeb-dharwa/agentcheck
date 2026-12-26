//! Reading a policy from TOML.

use crate::route::{RouteFile, routes};
use crate::{Decision, Match, Policy, PolicyError, Rule};
use agentvetted_origin::{ClaimSource, DomainClaim, Scope};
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
    #[serde(default = "deny")]
    default: Decision,
    #[serde(default)]
    on_warning: Option<Decision>,
    #[serde(default)]
    require: Require,
    #[serde(default)]
    agent: Vec<RuleFile>,
    #[serde(default)]
    route: Vec<RouteFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    keyid: Option<String>,
    operator: Option<String>,
    claimed: Option<String>,
    decision: Decision,
}

/// Longest agent name in a `claimed` rule.
const MAX_AGENT_NAME: usize = 64;

fn deny() -> Decision {
    Decision::Deny
}

impl Policy {
    /// Parse a policy from TOML text.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] when the text is too big, not valid TOML, has unknown
    /// keys, has too many rules or routes, a route that is not usable (see
    /// the crate docs), or a rule names other than exactly one of
    /// `keyid`, `operator` and `claimed`, an operator that is not a
    /// registrable domain, or an agent name that is not lowercase letters,
    /// digits and `-`.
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
            routes: routes(file.route, file.default, file.require)?,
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
    let what = match (raw.keyid, raw.operator, raw.claimed) {
        (Some(keyid), None, None) if !keyid.is_empty() => Match::KeyId(keyid),
        (None, Some(domain), None) => {
            let claim = DomainClaim::new(&domain, Scope::Subdomains, ClaimSource::Given);
            Match::Operator(claim.map_err(|e| bad(&e.to_string()))?)
        }
        (None, None, Some(name)) if agent_name(&name) => Match::Claimed(name),
        (None, None, Some(_)) => return Err(bad("claimed must be an agent name like googlebot")),
        (None, None, None) => return Err(bad("give a keyid, an operator or a claimed agent")),
        _ => return Err(bad("give only one of keyid, operator and claimed")),
    };
    Ok(Rule {
        what,
        decision: raw.decision,
    })
}

/// A known agent's name: lowercase ASCII letters, digits and `-`.
fn agent_name(name: &str) -> bool {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    !name.is_empty() && name.len() <= MAX_AGENT_NAME && name.chars().all(ok)
}
