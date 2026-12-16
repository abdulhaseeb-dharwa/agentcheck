//! Whether any signature on a request is tagged for Web Bot Auth.

use http::Request;

/// True when some `Signature-Input` member has `tag="web-bot-auth"`.
pub fn has_web_bot_auth<B>(req: &Request<B>) -> bool {
    let joined: Vec<&str> = req
        .headers()
        .get_all("signature-input")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let Ok(dict) = sfv::Parser::new(&joined.join(", ")).parse_dictionary::<sfv::Dictionary>()
    else {
        return true;
    };
    dict.values().any(|entry| match entry {
        sfv::ListEntry::InnerList(inner) => {
            let tag = inner.params.get("tag").and_then(|t| t.as_string());
            tag.is_some_and(|t| t.as_str() == "web-bot-auth")
        }
        sfv::ListEntry::Item(_) => false,
    })
}
