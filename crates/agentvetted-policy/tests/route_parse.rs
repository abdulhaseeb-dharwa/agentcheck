//! Reading `[[route]]` blocks: bad routes and limits.
#![allow(clippy::panic)]

use agentvetted_policy::{MAX_ROUTES, Policy, PolicyError};

fn route_error(text: &str) -> (usize, String) {
    match Policy::parse(text) {
        Err(PolicyError::Route { index, why }) => (index, why),
        other => panic!("expected a route error for {text:?}, got {other:?}"),
    }
}

#[test]
fn unknown_route_field_is_refused() {
    let text = "[[route]]\npath = \"/a\"\nmethod = [\"GET\"]";
    assert!(matches!(Policy::parse(text), Err(PolicyError::Toml(_))));
    let nested = "[[route]]\npath = \"/a\"\n[route.require]\nsigned = true";
    assert!(matches!(Policy::parse(nested), Err(PolicyError::Toml(_))));
}

#[test]
fn route_needs_a_path() {
    let text = "[[route]]\ndefault = \"allow\"";
    assert!(matches!(Policy::parse(text), Err(PolicyError::Toml(_))));
}

#[test]
fn bad_paths_are_refused() {
    let bad = [
        "rooms", "", "/a//b", "/a/../b", "/a/./b", "/a%2Fb", "/a?x=1", "/a#top", "/a\\\\b",
    ];
    for path in bad {
        let text = format!("[[route]]\npath = \"{path}\"");
        assert_eq!(route_error(&text).0, 1, "{path}");
    }
}

#[test]
fn bad_methods_are_refused() {
    for methods in ["[]", "[\"get\"]", "[\"GET\", \"GET\"]", "[\"\"]"] {
        let text = format!("[[route]]\npath = \"/a\"\nmethods = {methods}");
        assert_eq!(route_error(&text).0, 1, "{methods}");
    }
}

#[test]
fn two_routes_for_the_same_path_and_method_are_refused() {
    let same = "[[route]]\npath = \"/a\"\n[[route]]\npath = \"/a/\"";
    assert_eq!(route_error(same).0, 2);
    let shared = "[[route]]\npath = \"/a\"\nmethods = [\"GET\", \"POST\"]\n\
                  [[route]]\npath = \"/a\"\nmethods = [\"POST\"]";
    assert_eq!(route_error(shared).0, 2);
    let any = "[[route]]\npath = \"/a\"\nmethods = [\"GET\"]\n[[route]]\npath = \"/a\"";
    assert_eq!(route_error(any).0, 2);
}

#[test]
fn routes_on_one_path_with_different_methods_are_fine() {
    let text = "[[route]]\npath = \"/a\"\nmethods = [\"GET\"]\n\
                [[route]]\npath = \"/a\"\nmethods = [\"POST\"]";
    assert!(Policy::parse(text).is_ok());
}

#[test]
fn too_many_routes_are_refused() {
    let text = "[[route]]\npath = \"/r\"\n".repeat(MAX_ROUTES + 1);
    let err = Policy::parse(&text).unwrap_err();
    assert!(matches!(err, PolicyError::TooManyRoutes(n) if n == MAX_ROUTES + 1));
}

#[test]
fn errors_name_the_route() {
    let text = "[[route]]\npath = \"/a\"\n[[route]]\npath = \"b\"";
    let err = Policy::parse(text).unwrap_err().to_string();
    assert_eq!(err, "route 2: path must start with /");
}
