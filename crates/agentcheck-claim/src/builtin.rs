//! The agents checked out of the box, from each vendor's own documentation.

use crate::KnownAgent;

const GOOGLE: &str = "https://developers.google.com/static/crawling/ipranges/common-crawlers.json";
const BING: &str = "https://www.bing.com/toolbox/bingbot.json";
const APPLE: &str = "https://search.developer.apple.com/applebot.json";
const CLAUDE: &str = "https://claude.com/crawling/bots.json";

impl KnownAgent {
    /// Search crawlers and AI agents whose vendors publish how to check
    /// them: Googlebot, Bingbot, Applebot, OpenAI's GPTBot, ChatGPT-User,
    /// OAI-SearchBot and OAI-AdsBot, Perplexity's PerplexityBot and
    /// Perplexity-User, and Anthropic's ClaudeBot, Claude-User and
    /// Claude-SearchBot.
    #[must_use]
    pub fn builtin() -> Vec<KnownAgent> {
        let openai = |name, token, file| {
            KnownAgent::new(name, token).with_ranges(&format!("https://openai.com/{file}"))
        };
        let perplexity = |name, token, file| {
            KnownAgent::new(name, token).with_ranges(&format!("https://www.perplexity.com/{file}"))
        };
        let claude = |name, token| KnownAgent::new(name, token).with_ranges(CLAUDE);
        vec![
            KnownAgent::new("googlebot", "Googlebot")
                .with_ranges(GOOGLE)
                .with_reverse_dns("googlebot.com")
                .with_reverse_dns("google.com"),
            KnownAgent::new("bingbot", "bingbot")
                .with_ranges(BING)
                .with_reverse_dns("search.msn.com"),
            KnownAgent::new("applebot", "Applebot")
                .with_ranges(APPLE)
                .with_reverse_dns("applebot.apple.com"),
            openai("gptbot", "GPTBot", "gptbot.json"),
            openai("chatgpt-user", "ChatGPT-User", "chatgpt-user.json"),
            openai("oai-searchbot", "OAI-SearchBot", "searchbot.json"),
            openai("oai-adsbot", "OAI-AdsBot", "adsbot.json"),
            perplexity("perplexitybot", "PerplexityBot", "perplexitybot.json"),
            perplexity("perplexity-user", "Perplexity-User", "perplexity-user.json"),
            claude("claudebot", "ClaudeBot"),
            claude("claude-user", "Claude-User"),
            claude("claude-searchbot", "Claude-SearchBot"),
        ]
    }
}
