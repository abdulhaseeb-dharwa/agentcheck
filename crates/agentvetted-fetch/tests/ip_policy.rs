#![allow(clippy::unwrap_used)]

use agentvetted_fetch::forbidden_reason;
fn blocked(s: &str) -> bool {
    forbidden_reason(s.parse().unwrap()).is_some()
}

#[test]
fn public_addresses_pass() {
    for ip in [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.215.14",
        "2606:4700:4700::1111",
        "2a00:1450:4001:80b::200e",
    ] {
        assert!(!blocked(ip), "{ip} should be allowed");
    }
}

#[test]
fn special_v4_blocked() {
    for ip in [
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.1",
        "100.64.0.1",
        "100.100.100.200",
        "127.0.0.1",
        "127.255.255.254",
        "169.254.169.254",
        "169.254.170.2",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.192",
        "192.0.2.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.7",
        "203.0.113.9",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        assert!(blocked(ip), "{ip} should be blocked");
    }
}

#[test]
fn special_v6_blocked() {
    for ip in [
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:8.8.8.8",
        "::127.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b:1::1",
        "100::1",
        "fc00::1",
        "fd00:ec2::254",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "2001::1",
        "2001:db8::1",
        "2002:7f00:1::1",
        "3fff::1",
        "4000::1",
    ] {
        assert!(blocked(ip), "{ip} should be blocked");
    }
}

#[test]
fn metadata_named() {
    assert_eq!(
        forbidden_reason("169.254.169.254".parse().unwrap()),
        Some("cloud metadata service")
    );
    assert_eq!(
        forbidden_reason("fd00:ec2::254".parse().unwrap()),
        Some("cloud metadata service")
    );
}
