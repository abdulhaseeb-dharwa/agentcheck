//! `[[route]]` blocks: reading and checking them.

use crate::{Decision, PolicyError, Require};
use serde::Deserialize;

/// Most `[[route]]` blocks in one policy.
pub const MAX_ROUTES: usize = 1000;
/// Longest `path` in a route.
const MAX_PATH: usize = 1024;
/// Longest method name in a route's `methods`.
const MAX_METHOD: usize = 32;

/// A route as written in the file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RouteFile {
    path: String,
    methods: Option<Vec<String>>,
    default: Option<Decision>,
    #[serde(default)]
    require: RequireFile,
}

/// A route's `[route.require]`: a key left out keeps the top-level value.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequireFile {
    signed_request: Option<bool>,
    signed_card: Option<bool>,
}

/// A checked route.
#[derive(Debug, Clone)]
pub(crate) struct Route {
    /// Starts with `/`, no trailing `/` except the root itself.
    pub(crate) path: String,
    /// `None` matches every method.
    pub(crate) methods: Option<Vec<String>>,
    pub(crate) default: Decision,
    pub(crate) require: Require,
}

/// Check every route, filling what a route leaves out from the top level.
pub(crate) fn routes(
    raw: Vec<RouteFile>,
    default: Decision,
    require: Require,
) -> Result<Vec<Route>, PolicyError> {
    if raw.len() > MAX_ROUTES {
        return Err(PolicyError::TooManyRoutes(raw.len()));
    }
    let mut out: Vec<Route> = Vec::with_capacity(raw.len());
    for (i, r) in raw.into_iter().enumerate() {
        let bad = |why: &str| PolicyError::Route {
            index: i + 1,
            why: why.to_owned(),
        };
        let route = route(r, default, require).map_err(|why| bad(&why))?;
        if out.iter().any(|o| overlaps(o, &route)) {
            return Err(bad("another route already covers this path and method"));
        }
        out.push(route);
    }
    Ok(out)
}

fn route(raw: RouteFile, default: Decision, require: Require) -> Result<Route, String> {
    let methods = raw.methods.map(methods).transpose()?;
    Ok(Route {
        path: path(&raw.path)?,
        methods,
        default: raw.default.unwrap_or(default),
        require: Require {
            signed_request: raw.require.signed_request.unwrap_or(require.signed_request),
            signed_card: raw.require.signed_card.unwrap_or(require.signed_card),
        },
    })
}

/// A route path: `/` then segments with no `.`, `..`, empty segment, `%`,
/// `\`, `?` or `#`. A trailing `/` is dropped.
fn path(raw: &str) -> Result<String, String> {
    let Some(rest) = raw.strip_prefix('/') else {
        return Err("path must start with /".to_owned());
    };
    if raw.len() > MAX_PATH {
        return Err(format!("path is longer than {MAX_PATH} bytes"));
    }
    if raw.contains(['%', '\\', '?', '#']) || raw.chars().any(char::is_control) {
        return Err("path must not hold %, \\, ?, # or control characters".to_owned());
    }
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() {
        return Ok("/".to_owned());
    }
    if rest.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err("path must not hold empty, . or .. segments".to_owned());
    }
    Ok(format!("/{rest}"))
}

/// Methods: a non-empty list of uppercase names, each listed once.
fn methods(list: Vec<String>) -> Result<Vec<String>, String> {
    if list.is_empty() {
        return Err("methods must list at least one method".to_owned());
    }
    let ok = |m: &String| {
        let chars = |c: char| c.is_ascii_uppercase() || c == '-';
        !m.is_empty() && m.len() <= MAX_METHOD && m.chars().all(chars)
    };
    if let Some(m) = list.iter().find(|m| !ok(m)) {
        return Err(format!("method {m:?} must be uppercase, like GET"));
    }
    if list.iter().enumerate().any(|(i, m)| list[..i].contains(m)) {
        return Err("methods must list each method once".to_owned());
    }
    Ok(list)
}

/// Two routes on the same path that would both match one method.
fn overlaps(a: &Route, b: &Route) -> bool {
    a.path == b.path
        && match (&a.methods, &b.methods) {
            (Some(x), Some(y)) => x.iter().any(|m| y.contains(m)),
            _ => true,
        }
}
