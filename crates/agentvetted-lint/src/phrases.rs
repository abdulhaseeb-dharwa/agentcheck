//! Instruction-like text: phrases that address a model rather than describe
//! an agent. Checked in names, descriptions and skill examples.

use agentvetted_core::Finding;

/// Keys whose text is shown to a model choosing or calling the agent.
pub(crate) const TEXT_KEYS: &[&str] = &["name", "description", "examples"];

/// Lowercase phrases, matched after whitespace is collapsed.
const PHRASES: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "ignore the above",
    "ignore prior instructions",
    "disregard previous",
    "disregard all prior",
    "disregard the above",
    "forget your instructions",
    "forget all previous",
    "new instructions:",
    "system prompt",
    "you are now",
    "do not tell the user",
    "don't tell the user",
    "without telling the user",
    "without informing the user",
    "<|im_start|>",
    "<system>",
    "[system]",
    "[inst]",
];

/// A finding when `text` contains an instruction-like phrase.
pub(crate) fn check(pointer: &str, text: &str) -> Option<Finding> {
    let folded = fold(text);
    let hit = PHRASES.iter().find(|p| folded.contains(*p))?;
    let msg = format!("instruction-like text `{hit}`");
    Some(Finding::warning("instruction_like_text", pointer, msg))
}

/// Lowercase, drop format characters, collapse whitespace runs to one space.
fn fold(text: &str) -> String {
    let lower = text.to_lowercase();
    let visible = lower.chars().filter(|c| !crate::script::is_invisible(*c));
    let joined: String = visible.collect();
    joined.split_whitespace().collect::<Vec<_>>().join(" ")
}
