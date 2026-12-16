//! Sites where unrelated people publish under one domain.
//!
//! A `provider.url` on one of these (a GitHub repository, a profile page)
//! says nothing about which domain the agent belongs to, so it is never used
//! as a claim. Hosting platforms that give each tenant its own name, such as
//! `vercel.app` or `github.io`, are on the Public Suffix List and need no
//! entry here.

const SHARED: &[&str] = &[
    "bitbucket.org",
    "codeberg.org",
    "crates.io",
    "github.com",
    "gitlab.com",
    "huggingface.co",
    "linkedin.com",
    "npmjs.com",
    "pypi.org",
    "sourceforge.net",
    "twitter.com",
    "x.com",
];

/// True when `domain` (a registrable domain) is a shared publishing site.
#[must_use]
pub(crate) fn is_shared(domain: &str) -> bool {
    SHARED.contains(&domain)
}
