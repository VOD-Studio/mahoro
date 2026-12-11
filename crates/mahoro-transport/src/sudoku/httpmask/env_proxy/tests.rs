use super::*;

const PROXY: &str = "proxy.fixture.test:8888";
const TARGET: &str = "cover.fixture.test";

#[test]
fn environment_uses_the_first_nonempty_setting_for_each_scheme() {
    let vars = [
        ("HTTP_PROXY", ""),
        ("http_proxy", PROXY),
        ("HTTPS_PROXY", "https://secure.fixture.test"),
        ("https_proxy", "ignored.fixture.test"),
        ("NO_PROXY", ""),
        ("no_proxy", "skip.fixture.test"),
        ("ALL_PROXY", "ignored.fixture.test"),
        ("REQUEST_METHOD", ""),
    ];
    let config = EnvProxyConfig::from_lookup(|name| {
        vars.iter()
            .find(|(key, _)| name == *key)
            .map(|(_, value)| (*value).to_owned())
    });
    let http = config.select(false, TARGET, None).unwrap().unwrap();
    assert_eq!(
        (http.host.as_str(), http.port.as_str()),
        ("proxy.fixture.test", "8888")
    );
    let https = config.select(true, TARGET, None).unwrap().unwrap();
    assert_eq!(
        (https.host.as_str(), https.port.as_str()),
        ("secure.fixture.test", "443")
    );
    assert!(
        config
            .select(false, "skip.fixture.test", None)
            .unwrap()
            .is_none()
    );

    let config = EnvProxyConfig::from_lookup(|name| match name {
        "ALL_PROXY" | "HTTP_PROXY" => Some(PROXY.to_owned()),
        "http_proxy" => Some("ignored.fixture.test".to_owned()),
        _ => None,
    });
    assert_eq!(
        config.select(false, TARGET, None).unwrap().unwrap().host,
        "proxy.fixture.test"
    );
    assert!(config.select(true, TARGET, None).unwrap().is_none());
    let only_all =
        EnvProxyConfig::from_lookup(|name| (name == "ALL_PROXY").then(|| PROXY.to_owned()));
    assert!(only_all.select(false, TARGET, None).unwrap().is_none());
}

#[test]
fn no_proxy_matches_the_logical_authority_without_resolving_it() {
    let config = EnvProxyConfig::from_values(
        PROXY,
        PROXY,
        "example.org,.subonly.example.com,*.wildonly.example.com,port.example.com:8080,\
         192.0.2.0/24,[2001:db8::1]:8080,bücher.example,default.example:80,\
         ::ffff:198.51.100.0/120,2001:db8:24::/48,203.0.113.7:00443",
        false,
    );
    let bypass = [
        ("localhost", None),
        ("127.2.3.4", None),
        ("[::1]", None),
        ("[::ffff:127.0.0.1]", None),
        ("example.org", None),
        ("X.Example.ORG", None),
        ("x.subonly.example.com", None),
        ("x.wildonly.example.com", None),
        ("port.example.com", Some("8080")),
        ("192.0.2.20", None),
        ("[2001:db8::1]", Some("8080")),
        ("xn--bcher-kva.example", None),
        ("bücher.example", None),
        ("default.example", None),
        ("198.51.100.120", None),
        ("[::ffff:198.51.100.120]", None),
        ("[2001:db8:24::7]", None),
        ("203.0.113.7", Some("00443")),
    ];
    for (host, port) in bypass {
        assert!(
            config.select(false, host, port).unwrap().is_none(),
            "{host} {port:?}"
        );
    }

    let proxied = [
        ("LOCALHOST", None),
        ("localhost.", None),
        ("notexample.org", None),
        ("example.org.", None),
        ("subonly.example.com", None),
        ("wildonly.example.com", None),
        ("port.example.com", Some("08080")),
        ("port.example.com", None),
        ("192.0.3.20", None),
        ("[2001:db8::1]", None),
        ("[2001:db8:25::7]", None),
        ("203.0.113.7", Some("443")),
    ];
    for (host, port) in proxied {
        assert!(
            config.select(false, host, port).unwrap().is_some(),
            "{host} {port:?}"
        );
    }
    assert!(
        config
            .select(true, "default.example", None)
            .unwrap()
            .is_some()
    );
    let wildcard = EnvProxyConfig::from_values(PROXY, PROXY, "irrelevant,*,also-irrelevant", false);
    assert!(wildcard.select(false, TARGET, None).unwrap().is_none());
    assert!(wildcard.select(true, "192.0.2.20", None).unwrap().is_none());
}

#[test]
fn cgi_refusal_precedes_exclusions_and_applies_only_to_configured_http_proxy() {
    let config = EnvProxyConfig::from_values(PROXY, PROXY, "*", true);
    assert_eq!(
        config
            .select(false, "localhost", None)
            .unwrap_err()
            .to_string(),
        CGI_ERROR
    );
    assert!(config.select(true, TARGET, None).unwrap().is_none());
    let config = EnvProxyConfig::from_values("%zz", PROXY, "", true);
    assert!(config.select(false, TARGET, None).unwrap().is_none());
    assert!(config.select(true, TARGET, None).unwrap().is_some());
}

#[test]
fn endpoint_preserves_go_scheme_host_port_and_bare_reference_fallback() {
    let cases = [
        (
            "127.0.0.1:3128",
            "http",
            "127.0.0.1",
            "3128",
            ProxyKind::Http,
        ),
        (
            "HTTP://User:p%40ss@proxy.test:0080/path?query#fragment",
            "http",
            "proxy.test",
            "0080",
            ProxyKind::Http,
        ),
        (
            "https://proxy.test",
            "https",
            "proxy.test",
            "443",
            ProxyKind::Https,
        ),
        (
            "socks5://proxy.test",
            "socks5",
            "proxy.test",
            "1080",
            ProxyKind::Socks5,
        ),
        (
            "socks5h://proxy.test",
            "socks5h",
            "proxy.test",
            "1080",
            ProxyKind::Socks5,
        ),
        (
            "ftp://proxy.test:3128",
            "ftp",
            "proxy.test",
            "3128",
            ProxyKind::Http,
        ),
        (
            "https://[2001:db8::4]:0443",
            "https",
            "2001:db8::4",
            "0443",
            ProxyKind::Https,
        ),
        (
            "http://[fe80::1%25eth0]:80",
            "http",
            "fe80::1%eth0",
            "80",
            ProxyKind::Http,
        ),
        ("http://%78:80", "http", "http", "80", ProxyKind::Http),
        ("http://[bad:80", "http", "http", "80", ProxyKind::Http),
        ("proxy with space", "", "", "", ProxyKind::Http),
        (
            "http://bücher.example",
            "http",
            "xn--bcher-kva.example",
            "80",
            ProxyKind::Http,
        ),
        ("//proxy.test:3128", "http", "", "80", ProxyKind::Http),
        (
            "http://proxy.test:99999",
            "http",
            "proxy.test",
            "99999",
            ProxyKind::Http,
        ),
        ("ftp://proxy.test", "ftp", "proxy.test", "", ProxyKind::Http),
        ("::1", "http", ":", "1", ProxyKind::Http),
        (
            "http://proxy:test:4567",
            "http",
            "proxy:test",
            "4567",
            ProxyKind::Http,
        ),
    ];
    for (input, scheme, host, port, kind) in cases {
        let endpoint = parse_proxy(input).unwrap();
        assert_eq!(
            (
                &*endpoint.scheme,
                &*endpoint.host,
                &*endpoint.port,
                endpoint.kind()
            ),
            (scheme, host, port, kind),
            "{input}"
        );
    }
    for input in ["", "%zz", "\t"] {
        assert!(parse_proxy(input).is_none(), "{input:?}");
    }
}

#[test]
fn proxy_credentials_preserve_escaped_bytes_and_do_not_appear_in_debug() {
    let endpoint = parse_proxy("https://User%3AName:p%40ss%ff@proxy.test").unwrap();
    let diagnostic = format!("{endpoint:?}");
    assert!(!diagnostic.contains("User"));
    assert!(!diagnostic.contains("p@ss"));
    let credentials = endpoint.credentials.unwrap();
    assert_eq!(credentials.username, b"User:Name");
    assert_eq!(credentials.password, b"p@ss\xff");
    assert_eq!(
        parse_proxy("http://user@proxy.test")
            .unwrap()
            .credentials
            .unwrap()
            .password,
        b""
    );
}
