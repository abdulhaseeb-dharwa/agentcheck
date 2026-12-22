//! The JWS protected header and the signature check for one algorithm.

use crate::jwk::Jwk;
use crate::reason;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use url::Url;

/// Algorithms accepted for card signatures. Everything else is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    /// Ed25519 (RFC 8037).
    EdDsa,
    /// ECDSA P-256 with SHA-256 (RFC 7518).
    Es256,
}

impl Alg {
    /// The JOSE name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Alg::EdDsa => "EdDSA",
            Alg::Es256 => "ES256",
        }
    }

    fn parse(name: &str) -> Result<Self, &'static str> {
        match name {
            "EdDSA" => Ok(Alg::EdDsa),
            "ES256" => Ok(Alg::Es256),
            n if n.eq_ignore_ascii_case("none") => Err(reason::ALG_NONE),
            _ => Err(reason::UNSUPPORTED_ALG),
        }
    }
}

/// The members of a protected header agentvetted reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Signing algorithm, from the allowlist.
    pub alg: Alg,
    /// Key id.
    pub kid: String,
    /// Where the key set is published, if the signer says.
    pub jku: Option<Url>,
    /// Optional expiry (seconds since the epoch), an agentvetted extension.
    pub exp: Option<i64>,
}

#[derive(Deserialize)]
struct RawHeader {
    alg: Option<String>,
    kid: Option<String>,
    jku: Option<String>,
    exp: Option<i64>,
    crit: Option<serde_json::Value>,
}

impl Header {
    /// Decode and check a base64url protected header. Only the protected
    /// header is ever read: `alg`, `kid` and `jku` in an unprotected header
    /// are not signed and are ignored.
    ///
    /// # Errors
    /// A reason from [`crate::reason`] when the header is unusable.
    pub fn decode(protected: &str) -> Result<Self, &'static str> {
        let bytes = URL_SAFE_NO_PAD
            .decode(protected)
            .map_err(|_| reason::MALFORMED)?;
        let raw: RawHeader = serde_json::from_slice(&bytes).map_err(|_| reason::MALFORMED)?;
        if raw.crit.is_some() {
            return Err(reason::UNSUPPORTED_CRIT);
        }
        let alg = Alg::parse(raw.alg.as_deref().ok_or(reason::MALFORMED)?)?;
        let kid = raw
            .kid
            .filter(|k| !k.is_empty())
            .ok_or(reason::MISSING_KID)?;
        let jku = match raw.jku {
            None => None,
            Some(u) => Some(
                Url::parse(&u)
                    .ok()
                    .filter(|u| u.scheme() == "https")
                    .ok_or(reason::BAD_JKU)?,
            ),
        };
        Ok(Self {
            alg,
            kid,
            jku,
            exp: raw.exp,
        })
    }
}

/// The `alg` a protected header names, even one outside the allowlist, so a
/// refusal can say which algorithm it was.
#[must_use]
pub fn alg_name(protected: &str) -> Option<String> {
    let bytes = URL_SAFE_NO_PAD.decode(protected).ok()?;
    let raw: RawHeader = serde_json::from_slice(&bytes).ok()?;
    raw.alg.map(|a| a.chars().take(32).collect())
}

/// Check `sig` over `input` with `key` under `alg`.
///
/// # Errors
/// [`reason::KEY_MISMATCH`] when the key's type, curve or `alg` does not fit
/// `alg`, so a key meant for one algorithm is never used for another.
pub fn verify(alg: Alg, key: &Jwk, input: &[u8], sig: &[u8]) -> Result<bool, &'static str> {
    if key.alg.as_deref().is_some_and(|a| a != alg.as_str()) {
        return Err(reason::KEY_MISMATCH);
    }
    let fits = match alg {
        Alg::EdDsa => key.kty == "OKP" && key.crv.as_deref() == Some("Ed25519"),
        Alg::Es256 => key.kty == "EC" && key.crv.as_deref() == Some("P-256"),
    };
    if !fits {
        return Err(reason::KEY_MISMATCH);
    }
    let coord = |c: &Option<String>| c.as_deref().and_then(|v| URL_SAFE_NO_PAD.decode(v).ok());
    Ok(match alg {
        Alg::EdDsa => coord(&key.x).is_some_and(|x| crate::curve::ed25519(&x, input, sig)),
        Alg::Es256 => match (coord(&key.x), coord(&key.y)) {
            (Some(x), Some(y)) => crate::curve::p256(&x, &y, input, sig),
            _ => false,
        },
    })
}
