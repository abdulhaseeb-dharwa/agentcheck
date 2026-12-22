use agentvetted_claim::{KnownAgent, MAX_CLAIMS, claimed_agents};

fn names(ua: &str) -> Vec<String> {
    claimed_agents(ua, &KnownAgent::builtin())
        .iter()
        .map(|a| a.name().to_owned())
        .collect()
}

#[test]
fn real_user_agents_name_their_agent() {
    let google = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
    let bing = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)";
    let chatgpt = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot";
    let claude = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)";
    assert_eq!(names(google), ["googlebot"]);
    assert_eq!(names(bing), ["bingbot"]);
    assert_eq!(names(chatgpt), ["chatgpt-user"]);
    assert_eq!(names(claude), ["claudebot"]);
}

#[test]
fn case_is_ignored() {
    assert_eq!(names("GOOGLEBOT/2.1"), ["googlebot"]);
    assert_eq!(names("claude-user"), ["claude-user"]);
}

#[test]
fn tokens_inside_other_words_are_not_claims() {
    for ua in [
        "NotGooglebot/1.0",
        "Googlebot2/1.0",
        "Googlebot-Image/1.0",
        "my_GPTBot",
        "ClaudeBotX",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
        "",
    ] {
        assert_eq!(names(ua), Vec::<String>::new(), "{ua}");
    }
}

#[test]
fn similar_tokens_stay_apart() {
    assert_eq!(names("Claude-SearchBot/1.0"), ["claude-searchbot"]);
    assert_eq!(names("Perplexity-User/1.0"), ["perplexity-user"]);
    assert_eq!(names("OAI-SearchBot/1.0"), ["oai-searchbot"]);
}

#[test]
fn several_claims_are_kept_in_list_order_and_capped() {
    let ua = "ClaudeBot GPTBot bingbot Googlebot Applebot PerplexityBot";
    let got = names(ua);
    assert_eq!(got.len(), MAX_CLAIMS);
    assert_eq!(got[..2], ["googlebot", "bingbot"]);
}

#[test]
fn only_the_start_of_a_long_header_is_read() {
    let ua = format!("{}Googlebot/2.1", "x ".repeat(600));
    assert_eq!(names(&ua), Vec::<String>::new());
}
