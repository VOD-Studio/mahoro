use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use mahoro_mitm::matcher::HostPortMatcher;

#[test]
fn empty_hostname_or_port_list_matches_nothing() {
    let no_hosts = HostPortMatcher::new(&[] as &[&str], &["443"]).unwrap();
    assert!(no_hosts.is_empty());
    assert!(!no_hosts.matches("example.com", 443));

    let no_ports = HostPortMatcher::new(&["*"], &[] as &[&str]).unwrap();
    assert!(no_ports.is_empty());
    assert!(!no_ports.matches("example.com", 443));
}

#[test]
fn exact_domains_are_case_insensitive_and_normalize_trailing_dots() {
    let matcher = HostPortMatcher::new(&["Example.COM.", "api.Test"], &["443"]).unwrap();
    assert!(matcher.matches("example.com", 443));
    assert!(matcher.matches("EXAMPLE.COM.", 443));
    assert!(matcher.matches("api.test.", 443));
    assert!(!matcher.matches("sub.example.com", 443));
    assert!(!matcher.matches("example.org", 443));
    assert!(!matcher.matches("example.com", 8443));
}

#[test]
fn wildcard_globs_match_subdomains_and_patterns() {
    let matcher = HostPortMatcher::new(&["*.example.com", "api-*.svc.local"], &["443"]).unwrap();
    assert!(matcher.matches("a.example.com", 443));
    assert!(matcher.matches("a.b.example.com.", 443));
    assert!(!matcher.matches("example.com", 443));
    assert!(matcher.matches("api-v1.svc.local", 443));
    assert!(matcher.matches("api-.svc.local", 443));
    assert!(!matcher.matches("web-v1.svc.local", 443));

    let star = HostPortMatcher::new(&["*"], &["443"]).unwrap();
    assert!(star.matches("anything.example", 443));
    assert!(star.matches("1.2.3.4", 443));
    assert!(star.matches_target("", Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), 443));
}

#[test]
fn ip_and_cidr_literals_match_ipv4_ipv6_and_mapped_addresses() {
    let matcher = HostPortMatcher::new(
        &["10.0.0.0/8", "192.0.2.10", "2001:db8::/32", "[::1]"],
        &["443"],
    )
    .unwrap();

    assert!(matcher.matches("10.23.45.67", 443));
    assert!(!matcher.matches("11.0.0.1", 443));
    assert!(matcher.matches("192.0.2.10", 443));
    assert!(!matcher.matches("192.0.2.11", 443));
    assert!(matcher.matches("2001:db8::1", 443));
    assert!(matcher.matches("[2001:DB8::42]", 443));
    assert!(!matcher.matches("2001:db9::1", 443));
    assert!(matcher.matches("::1", 443));

    let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001));
    assert!(matcher.matches_target("", Some(mapped), 443));
    assert!(matcher.matches("::ffff:10.0.0.1", 443));
}

#[test]
fn exclusions_always_win_regardless_of_order() {
    // Exclusion placed BEFORE inclusion
    let before =
        HostPortMatcher::new(&["-secret.example.com", "-*.apple.com", "*"], &["443"]).unwrap();
    assert!(!before.matches("secret.example.com", 443));
    assert!(!before.matches("SECRET.EXAMPLE.COM.", 443));
    assert!(!before.matches("icloud.apple.com", 443));
    assert!(before.matches("public.example.com", 443));

    // Exclusion placed AFTER inclusion
    let after =
        HostPortMatcher::new(&["*", "-secret.example.com", "-*.apple.com"], &["443"]).unwrap();
    assert!(!after.matches("secret.example.com", 443));
    assert!(!after.matches("icloud.apple.com", 443));
    assert!(after.matches("public.example.com", 443));

    // CIDR exclusion blocks matching dst_ip even when domain matches `*`
    let cidr_excl = HostPortMatcher::new(&["*", "-10.0.0.0/8"], &["443"]).unwrap();
    assert!(!cidr_excl.matches_target(
        "internal.corp",
        Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
        443
    ));
    assert!(cidr_excl.matches_target(
        "external.corp",
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        443
    ));

    // Exact exclusion still beats exact inclusion even when repeated after
    let exact = HostPortMatcher::new(&["-example.com", "example.com"], &["443"]).unwrap();
    assert!(!exact.matches("example.com", 443));

    // Exclusion-only list matches nothing
    let only_excl = HostPortMatcher::new(&["-example.com"], &["443"]).unwrap();
    assert!(only_excl.is_empty());
    assert!(!only_excl.matches("other.com", 443));
}

#[test]
fn ports_support_singles_ranges_and_wildcard() {
    let matcher = HostPortMatcher::new(&["example.com"], &["443", "8000-8002", "8443"]).unwrap();
    assert!(matcher.matches("example.com", 443));
    assert!(matcher.matches("example.com", 8000));
    assert!(matcher.matches("example.com", 8001));
    assert!(matcher.matches("example.com", 8002));
    assert!(!matcher.matches("example.com", 8003));
    assert!(matcher.matches("example.com", 8443));
    assert!(!matcher.matches("example.com", 0));

    let any_port = HostPortMatcher::new(&["example.com"], &["*"]).unwrap();
    assert!(any_port.matches("example.com", 1));
    assert!(any_port.matches("example.com", 443));
    assert!(any_port.matches("example.com", 65535));
    assert!(!any_port.matches("example.com", 0));
}

#[test]
fn invalid_hostnames_and_ports_are_rejected() {
    for bad_host in [
        "",
        "   ",
        "-",
        "-   ",
        ".",
        "10.0.0.0/99",
        "foo/bar",
        "a b.com",
    ] {
        assert!(
            HostPortMatcher::new(&[bad_host], &["443"]).is_err(),
            "expected error for hostname {bad_host:?}"
        );
    }

    for bad_port in [
        "",
        "   ",
        "0",
        "0-100",
        "9000-8000",
        "65536",
        "abc",
        "443-",
        "-443",
        "1-2-3",
    ] {
        assert!(
            HostPortMatcher::new(&["example.com"], &[bad_port]).is_err(),
            "expected error for port {bad_port:?}"
        );
    }
}

#[test]
fn hostname_specific_ports_match_and_exclude_while_preserving_ipv6() {
    let matcher = HostPortMatcher::new(
        &[
            "icbc1.wlphp.com:8444",
            "*.example.com",
            "-skip.example.com:8444",
            "[2001:db8::1]:9443",
            "2402:4e00:1200:ed00:0:9089:6dac:96b6",
        ],
        &["443", "8444"],
    )
    .unwrap();

    assert!(matcher.matches("icbc1.wlphp.com", 8444));
    assert!(!matcher.matches("icbc1.wlphp.com", 443));
    assert!(matcher.matches("skip.example.com", 443));
    assert!(!matcher.matches("skip.example.com", 8444));
    assert!(matcher.matches("2001:db8::1", 9443));
    assert!(!matcher.matches("2001:db8::1", 443));
    assert!(matcher.matches("2402:4e00:1200:ed00:0:9089:6dac:96b6", 443));

    // A hostname:port rule is active even when the global port list does not include that port.
    let explicit_only = HostPortMatcher::new(&["icbc1.wlphp.com:8444"], &["443"]).unwrap();
    assert!(!explicit_only.is_empty());
    assert!(explicit_only.matches("icbc1.wlphp.com", 8444));
    assert!(!explicit_only.matches("icbc1.wlphp.com", 443));
}
