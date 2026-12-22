//! IP address policy: which addresses agentvetted refuses to connect to.

use crate::ip_ranges::{BLOCKED_V4, BLOCKED_V6_IN_GLOBAL, METADATA_V4, METADATA_V6, NAMED_V6, v6};
use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn in_v4(ip: Ipv4Addr, (net, len): (Ipv4Addr, u8)) -> bool {
    Ipv4Net::new(net, len).is_ok_and(|n| n.contains(&ip))
}

fn in_v6(ip: Ipv6Addr, (net, len): (Ipv6Addr, u8)) -> bool {
    Ipv6Net::new(net, len).is_ok_and(|n| n.contains(&ip))
}

/// Returns why `ip` must not be connected to, or `None` if it is a public
/// unicast address.
///
/// IPv6 is allow-listed: only global unicast (`2000::/3`) outside the ranges
/// that embed or tunnel to IPv4 is accepted. Every IPv4-mapped, -compatible,
/// NAT64, 6to4 or Teredo address is refused regardless of the IPv4 inside it.
#[must_use]
pub fn forbidden_reason(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => forbidden_v6(v6),
    }
}

fn forbidden_v4(ip: Ipv4Addr) -> Option<&'static str> {
    if METADATA_V4.contains(&ip) {
        return Some("cloud metadata service");
    }
    BLOCKED_V4
        .iter()
        .find(|(net, _)| in_v4(ip, *net))
        .map(|(_, why)| *why)
}

fn forbidden_v6(ip: Ipv6Addr) -> Option<&'static str> {
    if METADATA_V6.contains(&ip) {
        return Some("cloud metadata service");
    }
    if let Some((_, why)) = NAMED_V6.iter().find(|(net, _)| in_v6(ip, *net)) {
        return Some(why);
    }
    if !in_v6(ip, v6([0x2000, 0, 0, 0, 0, 0, 0, 0], 3)) {
        return Some("not IPv6 global unicast (`2000::/3`)");
    }
    BLOCKED_V6_IN_GLOBAL
        .iter()
        .find(|(net, _)| in_v6(ip, *net))
        .map(|(_, why)| *why)
}
