//! Matching a reverse DNS name to a vendor's domains.

/// Whether `host` (a PTR name) is one of `domains` or a name under one, by
/// whole labels with ASCII case and a trailing dot ignored: for
/// `googlebot.com`, `crawl-1.googlebot.com` matches but
/// `notgooglebot.com` and `googlebot.com.evil.net` do not.
#[must_use]
pub fn reverse_dns_matches(host: &str, domains: &[String]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    domains.iter().any(|domain| {
        !domain.is_empty()
            && (host == *domain
                || host
                    .strip_suffix(domain.as_str())
                    .is_some_and(|rest| rest.ends_with('.') && rest.len() > 1))
    })
}
