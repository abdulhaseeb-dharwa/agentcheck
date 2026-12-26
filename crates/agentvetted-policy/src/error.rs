//! Errors reading a policy file.

/// Why a policy could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PolicyError {
    /// The file is larger than [`crate::MAX_POLICY_BYTES`].
    #[error("policy is {0} bytes, more than the {max} allowed", max = crate::MAX_POLICY_BYTES)]
    TooBig(usize),
    /// The file is not valid TOML or has unknown keys.
    #[error("policy is not valid: {0}")]
    Toml(String),
    /// More than [`crate::MAX_RULES`] `[[agent]]` rules.
    #[error("policy has {0} rules, more than the {max} allowed", max = crate::MAX_RULES)]
    TooManyRules(usize),
    /// More than [`crate::MAX_ROUTES`] `[[route]]` blocks.
    #[error("policy has {0} routes, more than the {max} allowed", max = crate::MAX_ROUTES)]
    TooManyRoutes(usize),
    /// A `[[route]]` block is not usable.
    #[error("route {index}: {why}")]
    Route {
        /// Position of the route, from 1.
        index: usize,
        /// What is wrong with it.
        why: String,
    },
    /// An `[[agent]]` rule is not usable.
    #[error("agent rule {index}: {why}")]
    Rule {
        /// Position of the rule, from 1.
        index: usize,
        /// What is wrong with it.
        why: String,
    },
}
