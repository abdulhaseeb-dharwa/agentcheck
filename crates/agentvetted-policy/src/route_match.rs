//! Finding the route for a request's method and path.

use crate::route::Route;

/// Which settings apply to a request.
pub(crate) enum Found<'a> {
    /// The longest route whose path and methods match.
    Route(&'a Route),
    /// No route matched: the top-level settings apply.
    TopLevel,
    /// The path could be read more than one way (`..`, `//`, `%2F` and
    /// the like), so no route can be trusted to apply.
    NotCanonical,
}

/// Percent-encodings of `.`, `/` and `\`, which servers may decode
/// before routing, so a route could not tell what path they meant.
const ENCODED: [&str; 3] = ["%2e", "%2f", "%5c"];

/// Find the route for `method` and `path`. The query and fragment are
/// ignored; one trailing `/` is too.
pub(crate) fn find<'a>(routes: &'a [Route], method: &str, path: &str) -> Found<'a> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let Some(asked) = segments(path) else {
        return Found::NotCanonical;
    };
    let fits = |r: &&Route| {
        let method_ok = r
            .methods
            .as_ref()
            .is_none_or(|m| m.iter().any(|m| m == method));
        method_ok && starts_with(&asked, &r.path)
    };
    let best = routes.iter().filter(fits).max_by_key(|r| depth(&r.path));
    best.map_or(Found::TopLevel, Found::Route)
}

/// The segments of a request path, or `None` when it is not canonical.
fn segments(path: &str) -> Option<Vec<&str>> {
    let rest = path.strip_prefix('/')?;
    let lower = rest.to_ascii_lowercase();
    if ENCODED.iter().any(|e| lower.contains(e)) || rest.contains('\\') {
        return None;
    }
    if rest.chars().any(char::is_control) {
        return None;
    }
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let parts: Vec<&str> = rest.split('/').collect();
    let odd = |s: &&str| matches!(*s, "" | "." | "..");
    (!parts.iter().any(odd)).then_some(parts)
}

/// Whether the request's segments start with every segment of `route`,
/// so `/book` covers `/book` and `/book/1` but not `/bookings`.
fn starts_with(asked: &[&str], route: &str) -> bool {
    let want = route.split('/').filter(|s| !s.is_empty());
    let mut asked = asked.iter();
    want.into_iter().all(|w| asked.next() == Some(&w))
}

fn depth(route: &str) -> usize {
    route.split('/').filter(|s| !s.is_empty()).count()
}
