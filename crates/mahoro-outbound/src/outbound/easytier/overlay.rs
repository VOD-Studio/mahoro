//! MagicDNS name matching (`component/easytier/overlay.go`).

use std::net::Ipv4Addr;

const DEFAULT_TLD_DNS_ZONE: &str = "et.net.";

/// One overlay hostname and its virtual IPv4 address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Node {
    pub hostname: String,
    pub ipv4: Option<Ipv4Addr>,
}

/// Lowercases a name and strips one trailing dot.
fn normalize_dns_name(name: &str) -> String {
    let name = name.trim();
    name.strip_suffix('.').unwrap_or(name).to_lowercase()
}

/// Returns the MagicDNS zone without its trailing dot.
pub(super) fn normalize_zone(zone: &str) -> String {
    match normalize_dns_name(zone) {
        zone if zone.is_empty() => normalize_dns_name(DEFAULT_TLD_DNS_ZONE),
        zone => zone,
    }
}

fn overlay_names(hostname: &str, zone: &str) -> Vec<String> {
    let hostname = normalize_dns_name(hostname);
    if hostname.is_empty() {
        return Vec::new();
    }
    let zone = normalize_zone(zone);
    if hostname == zone || hostname.ends_with(&format!(".{zone}")) {
        return vec![hostname];
    }
    let qualified = format!("{hostname}.{zone}");
    vec![hostname, qualified]
}

/// Reports whether `host` belongs to the overlay zone and must not reach public DNS.
pub(super) fn is_magic_dns(host: &str, zone: &str) -> bool {
    let host = normalize_dns_name(host);
    if host.is_empty() {
        return false;
    }
    let zone = normalize_zone(zone);
    host == zone || host.ends_with(&format!(".{zone}"))
}

/// Finds the overlay IPv4 address of `host`.
pub(super) fn lookup_overlay_host(host: &str, zone: &str, nodes: &[Node]) -> Option<Ipv4Addr> {
    let host = normalize_dns_name(host);
    if host.is_empty() {
        return None;
    }
    nodes.iter().find_map(|node| {
        let ip = node.ipv4?;
        overlay_names(&node.hostname, zone)
            .contains(&host)
            .then_some(ip)
    })
}

/// Finds the fully qualified MagicDNS name of an overlay IPv4 address.
pub(super) fn lookup_overlay_ptr(ip: Ipv4Addr, zone: &str, nodes: &[Node]) -> Option<String> {
    nodes
        .iter()
        .filter(|node| node.ipv4 == Some(ip))
        .find_map(|node| {
            overlay_names(&node.hostname, zone)
                .pop()
                .map(|name| name + ".")
        })
}

pub(super) fn parse_ipv4_ptr(name: &str) -> Option<Ipv4Addr> {
    let name = normalize_dns_name(name);
    let mut labels = name.strip_suffix(".in-addr.arpa")?.rsplit('.');
    let mut octets = [0; 4];
    for octet in &mut octets {
        *octet = u8::try_from(labels.next()?.parse::<i32>().ok()?).ok()?;
    }
    labels.next().is_none().then(|| Ipv4Addr::from(octets))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> Vec<Node> {
        vec![Node {
            hostname: "peer".to_owned(),
            ipv4: Some(Ipv4Addr::new(10, 144, 0, 2)),
        }]
    }

    #[test]
    fn overlay_hosts_match_bare_and_qualified_names() {
        let nodes = peer();
        let ip = Some(Ipv4Addr::new(10, 144, 0, 2));
        assert_eq!(lookup_overlay_host("peer.et.net.", "et.net.", &nodes), ip);
        assert_eq!(lookup_overlay_host("PEER", "", &nodes), ip);
        assert_eq!(lookup_overlay_host("missing", "et.net.", &nodes), None);
    }

    #[test]
    fn magic_dns_needs_the_zone_suffix() {
        assert!(!is_magic_dns("peer", "et.net."));
        assert!(is_magic_dns("peer.et.net", ""));
        assert!(!is_magic_dns("example.com", "et.net."));
    }
}
