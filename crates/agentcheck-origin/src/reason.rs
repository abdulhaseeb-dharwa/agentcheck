//! Reason strings used in evidence records.

/// No claimed domain covers the host and no proof was given.
pub const OUTSIDE: &str = "outside_claimed_domains";
/// The card fetch was redirected to another host.
pub const CROSS_HOST_REDIRECT: &str = "cross_host_redirect";
/// The host is an IP address.
pub const IP_LITERAL: &str = "ip_literal";
/// The URL or host could not be parsed.
pub const INVALID_URL: &str = "invalid_url";
/// There was nothing to compare against.
pub const NO_CLAIM: &str = "no_claimed_domain";
/// The card was read from a file, so it has no origin.
pub const NO_CARD_URL: &str = "no_card_url";
