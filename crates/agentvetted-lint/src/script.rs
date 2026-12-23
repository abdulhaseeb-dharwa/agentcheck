//! Character-level flags: invisible or bidi control characters, words that
//! mix scripts, and names written in look-alike letters.

use agentvetted_core::Finding;
use unicode_security::{MixedScript, skeleton};

/// Zero-width, bidi control, tag and other format characters that hide text
/// from a reader but not from a model.
#[must_use]
pub(crate) fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
        | '\u{E0000}'..='\u{E007F}')
}

/// Findings for one string. `is_name` adds the whole-word look-alike check.
pub(crate) fn check(pointer: &str, text: &str, is_name: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(c) = text.chars().find(|c| is_invisible(*c)) {
        let msg = format!("hidden character U+{:04X}", u32::from(c));
        out.push(Finding::warning("invisible_characters", pointer, msg));
    }
    let words = || {
        text.split(is_separator)
            .filter(|w| w.chars().any(char::is_alphabetic))
    };
    if let Some(word) = words().find(|w| !w.is_single_script()) {
        let msg = format!("word `{}` mixes scripts", clip(word));
        out.push(Finding::warning("mixed_script", pointer, msg));
    }
    if is_name && let Some((word, plain)) = words().find_map(lookalike) {
        let msg = format!("`{}` looks like `{plain}` but is not Latin", clip(word));
        out.push(Finding::warning("confusable_name", pointer, msg));
    }
    out
}

/// Spaces, ASCII punctuation and dashes end a word, so a hyphenated
/// compound such as `AI-агента` is two single-script words.
fn is_separator(c: char) -> bool {
    c.is_whitespace() || c.is_ascii_punctuation() || matches!(c, '\u{2010}'..='\u{2015}')
}

/// A non-ASCII word whose confusable skeleton is plain ASCII letters.
fn lookalike(word: &str) -> Option<(&str, String)> {
    if word.is_ascii() {
        return None;
    }
    let plain: String = skeleton(word).collect();
    let ascii_letters = plain.chars().all(|c| c.is_ascii_alphanumeric());
    ascii_letters.then_some((word, plain))
}

pub(crate) fn clip(text: &str) -> String {
    text.chars().take(200).collect()
}
