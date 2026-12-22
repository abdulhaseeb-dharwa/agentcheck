//! Visiting every string in a card with its JSON Pointer.

use serde_json::Value;

/// One string in the card.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Text<'a> {
    /// JSON Pointer (RFC 6901) to the string.
    pub pointer: &'a str,
    /// The object key it sits under; for array items, the array's key.
    pub key: &'a str,
    /// The string itself.
    pub value: &'a str,
}

/// Call `visit` for every string value in `card`, in document order.
pub(crate) fn strings(card: &Value, visit: &mut impl FnMut(Text<'_>)) {
    walk(card, &mut String::new(), "", visit);
}

fn walk(value: &Value, pointer: &mut String, key: &str, visit: &mut impl FnMut(Text<'_>)) {
    match value {
        Value::String(s) => visit(Text {
            pointer,
            key,
            value: s,
        }),
        Value::Array(items) => {
            for (n, item) in items.iter().enumerate() {
                descend(pointer, &n.to_string(), |p| walk(item, p, key, visit));
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                descend(pointer, k, |p| walk(v, p, k, visit));
            }
        }
        _ => {}
    }
}

fn descend(pointer: &mut String, segment: &str, f: impl FnOnce(&mut String)) {
    let len = pointer.len();
    pointer.push('/');
    pointer.push_str(&segment.replace('~', "~0").replace('/', "~1"));
    f(pointer);
    pointer.truncate(len);
}
