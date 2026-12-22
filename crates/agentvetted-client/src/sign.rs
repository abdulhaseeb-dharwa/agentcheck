//! Sign an outgoing request with Web Bot Auth (RFC 9421).

use crate::{ClientError, Signer};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::{HeaderValue, Request};
use indexmap::IndexMap;
use web_bot_auth::components::{
    CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParameters, HTTPFieldParametersSet,
};
use web_bot_auth::keyring::Algorithm;
use web_bot_auth::message_signatures::{MessageSigner, UnsignedMessage};

/// The signature label, also the `Signature-Agent` member name.
pub const LABEL: &str = "sig1";

/// Sign `req` for its host with `signer`: sets `Signature-Agent`,
/// `Signature-Input` and `Signature`, covering `@authority`, `@method`,
/// `@path` and `Signature-Agent`, with a fresh nonce and the
/// `web-bot-auth` tag. Existing signature headers are replaced.
///
/// # Errors
///
/// When the request has no host, or a nonce or signature can't be made.
pub fn sign<B>(req: &mut Request<B>, signer: &Signer) -> Result<(), ClientError> {
    let authority = agentvetted_sig::request::authority(req).ok_or(ClientError::NoAuthority)?;
    let agent = format!("\"{}\"", signer.agent());
    let mut message = Message {
        components: components(req, authority, agent.clone()),
        headers: None,
    };
    let params = MessageSigner {
        keyid: signer.keyid().to_owned(),
        nonce: nonce()?,
        tag: "web-bot-auth".to_owned(),
    };
    params
        .generate_signature_headers_content(
            &mut message,
            signer.validity(),
            Algorithm::Ed25519,
            signer.seed(),
        )
        .map_err(|e| ClientError::Sign(format!("{e:?}")))?;
    let (input, signature) = message
        .headers
        .ok_or(ClientError::Sign("no headers".into()))?;
    let headers = req.headers_mut();
    headers.insert("signature-agent", value(&agent)?);
    headers.insert("signature-input", value(&input)?);
    headers.insert("signature", value(&signature)?);
    Ok(())
}

fn components<B>(
    req: &Request<B>,
    authority: String,
    agent: String,
) -> IndexMap<CoveredComponent, String> {
    let path = match req.uri().path() {
        "" => "/".to_owned(),
        p => p.to_owned(),
    };
    let field = HTTPField {
        name: "signature-agent".to_owned(),
        parameters: HTTPFieldParametersSet(vec![HTTPFieldParameters::Key(LABEL.to_owned())]),
    };
    IndexMap::from([
        (
            derived(DerivedComponent::Authority { req: false }),
            authority,
        ),
        (
            derived(DerivedComponent::Method { req: false }),
            req.method().to_string(),
        ),
        (derived(DerivedComponent::Path { req: false }), path),
        (CoveredComponent::HTTP(field), agent),
    ])
}

fn derived(component: DerivedComponent) -> CoveredComponent {
    CoveredComponent::Derived(component)
}

fn nonce() -> Result<String, ClientError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| ClientError::Random(e.to_string()))?;
    Ok(STANDARD.encode(bytes))
}

fn value(raw: &str) -> Result<HeaderValue, ClientError> {
    Ok(HeaderValue::from_str(&format!("{LABEL}={raw}"))?)
}

/// The message as the signing library sees it.
struct Message {
    components: IndexMap<CoveredComponent, String>,
    headers: Option<(String, String)>,
}

impl UnsignedMessage for Message {
    fn fetch_components_to_cover(&self) -> IndexMap<CoveredComponent, String> {
        self.components.clone()
    }

    fn register_header_contents(&mut self, signature_input: String, signature_header: String) {
        self.headers = Some((signature_input, signature_header));
    }
}
