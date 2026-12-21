//! A known agent and how its vendor lets others check it.

/// An agent that names itself in `User-Agent`, and where its vendor
/// publishes the addresses it sends from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownAgent {
    name: String,
    token: String,
    ranges: Option<String>,
    reverse_dns: Vec<String>,
}

impl KnownAgent {
    /// An agent called `name` (lowercase, used in policies and reports)
    /// that sends `token` in its `User-Agent`, matched as a whole word
    /// with ASCII case ignored. It has no range list or reverse DNS yet.
    #[must_use]
    pub fn new(name: &str, token: &str) -> Self {
        Self {
            name: name.to_ascii_lowercase(),
            token: token.to_owned(),
            ranges: None,
            reverse_dns: Vec::new(),
        }
    }

    /// The HTTPS URL of the vendor's JSON list of IP prefixes.
    #[must_use]
    pub fn with_ranges(mut self, url: &str) -> Self {
        self.ranges = Some(url.to_owned());
        self
    }

    /// A domain the vendor's reverse DNS names end in (whole labels). The
    /// PTR name must also resolve back to the address.
    #[must_use]
    pub fn with_reverse_dns(mut self, domain: &str) -> Self {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        self.reverse_dns.push(domain);
        self
    }

    /// The agent's name, as policies and reports use it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The `User-Agent` token.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The range list URL, if the vendor publishes one.
    #[must_use]
    pub fn ranges(&self) -> Option<&str> {
        self.ranges.as_deref()
    }

    /// The reverse DNS domains, if the vendor documents any.
    #[must_use]
    pub fn reverse_dns(&self) -> &[String] {
        &self.reverse_dns
    }
}
