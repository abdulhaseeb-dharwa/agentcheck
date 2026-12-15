//! Proof for hosts outside the claimed domains: a well-known challenge file
//! or a DNS TXT record, as in AgentMesh v0.2. The caller fetches; this module
//! builds the locations and checks what came back.

use crate::error::OriginError;
use crate::host::HostName;
use std::str::FromStr;
use url::Url;

/// Path prefix of the challenge file, followed by the token.
pub const CHALLENGE_PATH: &str = "/.well-known/agentmesh-challenge/";
/// Label prepended to a host for its TXT record.
pub const TXT_LABEL: &str = "_agentmesh-challenge";

/// How a host was proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofMethod {
    /// `https://<host>/.well-known/agentmesh-challenge/<token>` served the value.
    OriginChallenge,
    /// `_agentmesh-challenge.<host>` has a TXT record with the value.
    DnsTxt,
}

impl ProofMethod {
    /// The evidence `method` string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ProofMethod::OriginChallenge => "origin_challenge",
            ProofMethod::DnsTxt => "dns_txt",
        }
    }
}

/// A proof the caller checked and found to hold, for exactly one host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostProof {
    /// The host proved.
    pub host: HostName,
    /// How.
    pub method: ProofMethod,
}

/// A challenge issued by a verifier: a token naming the file and the value
/// the file or TXT record must hold. Written `TOKEN:VALUE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// File name under [`CHALLENGE_PATH`].
    pub token: String,
    /// Expected content.
    pub value: String,
}

impl FromStr for Challenge {
    type Err = OriginError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (token, value) = s
            .split_once(':')
            .ok_or_else(|| OriginError::BadChallenge("expected TOKEN:VALUE".to_owned()))?;
        for part in [token, value] {
            if !(8..=128).contains(&part.len()) || !part.bytes().all(safe_byte) {
                let msg = "token and value need 8 to 128 of A-Z a-z 0-9 - _ .";
                return Err(OriginError::BadChallenge(msg.to_owned()));
            }
        }
        Ok(Self {
            token: token.to_owned(),
            value: value.to_owned(),
        })
    }
}

fn safe_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

impl Challenge {
    /// Where the challenge file for `host` lives.
    #[must_use]
    pub fn url(&self, host: &HostName) -> Option<Url> {
        Url::parse(&format!("https://{host}{CHALLENGE_PATH}{}", self.token)).ok()
    }

    /// The TXT record name for `host`.
    #[must_use]
    pub fn txt_name(&self, host: &HostName) -> String {
        format!("{TXT_LABEL}.{host}")
    }

    /// True when a fetched challenge file holds the value (whitespace trimmed).
    #[must_use]
    pub fn file_holds(&self, body: &[u8]) -> bool {
        std::str::from_utf8(body).is_ok_and(|s| s.trim() == self.value)
    }

    /// True when one of the TXT records is the value.
    #[must_use]
    pub fn txt_holds(&self, records: &[String]) -> bool {
        records.iter().any(|r| r.trim() == self.value)
    }
}
