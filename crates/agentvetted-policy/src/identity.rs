//! Who an agent was shown to be, for rules to match on.

use agentvetted_origin::HostName;

/// The names rules may match. Fill each only when it was proved: `keyid`
/// when its signature verified, `operator` when that host was proved, and
/// `claimed` when the agent's `User-Agent` claim matched its vendor's
/// published addresses.
#[derive(Debug, Clone, Default)]
pub struct Identity {
    /// The signer's key id.
    pub keyid: Option<String>,
    /// The operator's host.
    pub operator: Option<HostName>,
    /// The known agent's name, such as `googlebot`.
    pub claimed: Option<String>,
}
