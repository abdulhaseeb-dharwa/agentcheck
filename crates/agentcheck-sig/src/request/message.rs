//! RFC 9421 component values for an `http::Request`, as the verifier asks
//! for them. Requests are assumed to have arrived over HTTPS.

use http::Request;
use sfv::FieldType as _;
use web_bot_auth::components::{
    CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParameters,
};
use web_bot_auth::message_signatures::SignedMessage;

/// A request seen through RFC 9421 eyes.
pub struct Message<'a, B>(pub &'a Request<B>);

impl<B> SignedMessage for Message<'_, B> {
    fn lookup_component(&self, component: &CoveredComponent) -> Vec<String> {
        match component {
            CoveredComponent::HTTP(field) => self.field(field),
            CoveredComponent::Derived(derived) => self.derived(derived).into_iter().collect(),
        }
    }
}

impl<B> Message<'_, B> {
    fn field(&self, field: &HTTPField) -> Vec<String> {
        let values = self.0.headers().get_all(field.name.as_str()).iter();
        let values: Vec<String> = values
            .filter_map(|v| v.to_str().ok())
            .map(|v| v.trim().to_owned())
            .collect();
        match field.parameters.0.as_slice() {
            [] => values,
            [HTTPFieldParameters::Key(key)] => dictionary_member(&values.join(", "), key),
            _ => Vec::new(),
        }
    }

    fn derived(&self, derived: &DerivedComponent) -> Option<String> {
        let uri = self.0.uri();
        match derived {
            DerivedComponent::Authority { req: false } => authority(self.0),
            DerivedComponent::Method { req: false } => Some(self.0.method().as_str().to_owned()),
            DerivedComponent::Path { req: false } => Some(path(uri.path())),
            DerivedComponent::Query { req: false } => {
                Some(format!("?{}", uri.query().unwrap_or("")))
            }
            DerivedComponent::Scheme { req: false } => Some("https".to_owned()),
            DerivedComponent::RequestTarget { req: false } => {
                uri.path_and_query().map(|p| p.as_str().to_owned())
            }
            DerivedComponent::TargetUri { req: false } => {
                let target = uri.path_and_query().map_or("/", |p| p.as_str());
                authority(self.0).map(|a| format!("https://{a}{target}"))
            }
            _ => None,
        }
    }
}

/// `@authority`: the lowercased host, with the port unless it is 443.
pub fn authority<B>(req: &Request<B>) -> Option<String> {
    let raw = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_owned())
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)?
                .to_str()
                .ok()
                .map(str::to_owned)
        })?;
    let raw = raw.trim().to_ascii_lowercase();
    Some(raw.strip_suffix(":443").map_or(raw.clone(), str::to_owned))
}

fn path(p: &str) -> String {
    if p.is_empty() {
        "/".to_owned()
    } else {
        p.to_owned()
    }
}

/// The serialized value of dictionary member `key` (RFC 9421 section 2.1.2).
fn dictionary_member(raw: &str, key: &str) -> Vec<String> {
    let Ok(dict) = sfv::Parser::new(raw).parse_dictionary::<sfv::Dictionary>() else {
        return Vec::new();
    };
    dict.get(key)
        .and_then(|entry| sfv::List::from(vec![entry.clone()]).serialize())
        .into_iter()
        .collect()
}
