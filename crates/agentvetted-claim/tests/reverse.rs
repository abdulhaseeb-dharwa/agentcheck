use agentvetted_claim::reverse_dns_matches;

fn google() -> Vec<String> {
    vec!["googlebot.com".to_owned(), "google.com".to_owned()]
}

#[test]
fn names_under_the_vendor_domain_match() {
    for host in [
        "crawl-66-249-66-1.googlebot.com",
        "crawl-66-249-66-1.geo.googlebot.com.",
        "rate-limited-proxy-1.GOOGLE.com",
        "googlebot.com",
    ] {
        assert!(reverse_dns_matches(host, &google()), "{host}");
    }
}

#[test]
fn look_alike_names_do_not_match() {
    for host in [
        "notgooglebot.com",
        "googlebot.com.evil.net",
        "crawl.googlebot.co",
        "xgoogle.com",
        ".googlebot.com",
        "",
    ] {
        assert!(!reverse_dns_matches(host, &google()), "{host}");
    }
}

#[test]
fn an_empty_domain_never_matches() {
    assert!(!reverse_dns_matches("anything.com", &[String::new()]));
}
