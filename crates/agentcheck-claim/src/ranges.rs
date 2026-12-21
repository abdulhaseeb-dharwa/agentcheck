//! A vendor's published IP prefixes, in the shape Google, Bing, Apple,
//! OpenAI, Perplexity and Anthropic all use:
//! `{"creationTime": "...", "prefixes": [{"ipv4Prefix": "..."}, {"ipv6Prefix": "..."}]}`.

use crate::RangeListError;
use ipnet::IpNet;
use serde::Deserialize;
use std::net::IpAddr;

/// Largest range list read.
pub const MAX_LIST_BYTES: usize = 256 * 1024;
/// Most prefixes in one list.
pub const MAX_PREFIXES: usize = 20_000;
/// Shortest prefixes accepted: anything broader is no single vendor's.
const MIN_V4: u8 = 8;
const MIN_V6: u8 = 16;

#[derive(Deserialize)]
struct ListFile {
    #[serde(rename = "creationTime", default)]
    creation_time: Option<String>,
    prefixes: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "ipv4Prefix")]
    v4: Option<String>,
    #[serde(rename = "ipv6Prefix")]
    v6: Option<String>,
}

/// A parsed range list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeList {
    prefixes: Vec<IpNet>,
    creation_time: Option<String>,
}

impl RangeList {
    /// Parse a list from its JSON bytes. Unknown fields are ignored.
    ///
    /// # Errors
    ///
    /// [`RangeListError`] when the list is too big, not in the expected
    /// shape, empty, has too many prefixes, or an entry is not one valid
    /// CIDR prefix of at least /8 (IPv4) or /16 (IPv6).
    pub fn parse(bytes: &[u8]) -> Result<Self, RangeListError> {
        if bytes.len() > MAX_LIST_BYTES {
            return Err(RangeListError::TooBig(bytes.len()));
        }
        let file: ListFile = serde_json::from_slice(bytes)
            .map_err(|e| RangeListError::Json(clip(&e.to_string())))?;
        if file.prefixes.len() > MAX_PREFIXES {
            return Err(RangeListError::TooManyPrefixes(file.prefixes.len()));
        }
        if file.prefixes.is_empty() {
            return Err(RangeListError::Empty);
        }
        let prefixes = file
            .prefixes
            .iter()
            .enumerate()
            .map(|(i, e)| prefix(i + 1, e));
        Ok(Self {
            prefixes: prefixes.collect::<Result<_, _>>()?,
            creation_time: file.creation_time.map(|t| clip(&t)),
        })
    }

    /// Whether `ip` is inside a listed prefix. An IPv4-mapped IPv6 address
    /// is checked as the IPv4 address it carries.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.prefixes.iter().any(|net| net.contains(&ip))
    }

    /// How many prefixes the list has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.prefixes.len()
    }

    /// Always false: an empty list is refused when parsed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    /// The vendor's `creationTime`, as written (clipped to 200 chars).
    #[must_use]
    pub fn creation_time(&self) -> Option<&str> {
        self.creation_time.as_deref()
    }
}

fn prefix(index: usize, entry: &Entry) -> Result<IpNet, RangeListError> {
    let bad = |why: String| RangeListError::Prefix { index, why };
    let (text, v4) = match (&entry.v4, &entry.v6) {
        (Some(t), None) => (t, true),
        (None, Some(t)) => (t, false),
        _ => return Err(bad("give one of ipv4Prefix or ipv6Prefix".to_owned())),
    };
    let net: IpNet = text
        .trim()
        .parse()
        .map_err(|_| bad(format!("not a CIDR prefix: {}", clip(text))))?;
    let min = match net {
        IpNet::V4(_) if v4 => MIN_V4,
        IpNet::V6(_) if !v4 => MIN_V6,
        _ => return Err(bad(format!("{net} is in the wrong field"))),
    };
    if net.prefix_len() < min {
        return Err(bad(format!("{net} is broader than /{min}")));
    }
    Ok(net.trunc())
}

fn clip(text: &str) -> String {
    text.chars().take(200).collect()
}
