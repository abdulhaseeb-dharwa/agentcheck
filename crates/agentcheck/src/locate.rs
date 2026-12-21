//! Find the line a JSON Pointer points at in the card's text, for SARIF.

/// The 1-based line where the value at `pointer` starts in `text`, or line 1
/// when the pointer is empty, malformed or points at nothing.
pub fn line(text: &[u8], pointer: &str) -> usize {
    let start = find(text, pointer).unwrap_or(0);
    text[..start].split(|&b| b == b'\n').count()
}

fn find(text: &[u8], pointer: &str) -> Option<usize> {
    let mut at = skip_ws(text, 0);
    for segment in pointer.split('/').skip(1) {
        let segment = segment.replace("~1", "/").replace("~0", "~");
        at = match text.get(at)? {
            b'{' => member(text, at + 1, &segment)?,
            b'[' => element(text, at + 1, segment.parse().ok()?)?,
            _ => return None,
        };
    }
    Some(at)
}

/// Start of the value under `key` in the object whose body starts at `at`.
fn member(text: &[u8], mut at: usize, key: &str) -> Option<usize> {
    loop {
        at = skip_ws(text, at);
        if text.get(at)? != &b'"' {
            return None;
        }
        let end = string_end(text, at)?;
        let name = text.get(at + 1..end - 1)?;
        at = skip_ws(text, end);
        if text.get(at)? != &b':' {
            return None;
        }
        let value = skip_ws(text, at + 1);
        if name == key.as_bytes() {
            return Some(value);
        }
        at = skip_ws(text, value_end(text, value)?);
        if text.get(at)? != &b',' {
            return None;
        }
        at += 1;
    }
}

/// Start of element `index` in the array whose body starts at `at`.
fn element(text: &[u8], at: usize, index: usize) -> Option<usize> {
    let mut at = skip_ws(text, at);
    for _ in 0..index {
        at = skip_ws(text, value_end(text, at)?);
        if text.get(at)? != &b',' {
            return None;
        }
        at = skip_ws(text, at + 1);
    }
    (text.get(at)? != &b']').then_some(at)
}

/// Index just past the value starting at `at`.
fn value_end(text: &[u8], at: usize) -> Option<usize> {
    match text.get(at)? {
        b'"' => string_end(text, at),
        b'{' | b'[' => container_end(text, at),
        _ => {
            let rest = text.get(at..)?;
            let len = rest.iter().position(|b| b",}] \t\r\n".contains(b));
            Some(at + len.unwrap_or(rest.len()))
        }
    }
}

/// Index just past the string whose opening quote is at `at`.
fn string_end(text: &[u8], at: usize) -> Option<usize> {
    let mut i = at + 1;
    while let Some(&b) = text.get(i) {
        match b {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// Index just past the object or array opening at `at`.
fn container_end(text: &[u8], at: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = at;
    while let Some(&b) = text.get(i) {
        match b {
            b'"' => i = string_end(text, i)?,
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn skip_ws(text: &[u8], mut at: usize) -> usize {
    while text.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}

#[cfg(test)]
mod tests {
    use super::line;

    const CARD: &[u8] = b"{\n  \"name\": \"a\",\n  \"skills\": [\n    {\"id\": \"x\"},\n    {\n      \"description\": \"d\"\n    }\n  ],\n  \"a/b\": 1\n}\n";

    #[test]
    fn finds_keys_and_indexes() {
        assert_eq!(line(CARD, ""), 1);
        assert_eq!(line(CARD, "/name"), 2);
        assert_eq!(line(CARD, "/skills/0/id"), 4);
        assert_eq!(line(CARD, "/skills/1/description"), 6);
        assert_eq!(line(CARD, "/a~1b"), 9);
    }

    #[test]
    fn falls_back_to_line_one() {
        assert_eq!(line(CARD, "/missing"), 1);
        assert_eq!(line(CARD, "/skills/9"), 1);
        assert_eq!(line(b"{\"a\": [1,", "/a/3"), 1);
        assert_eq!(line(b"not json", "/a"), 1);
    }
}
