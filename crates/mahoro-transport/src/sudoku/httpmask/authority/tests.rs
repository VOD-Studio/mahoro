use super::*;

#[test]
fn lookup_and_wire_names_match_the_pinned_idna_profiles() {
    for (raw, lookup, wire) in [
        (
            "Bücher.Fixture.test",
            "xn--bcher-kva.fixture.test",
            "xn--Bcher-kva.Fixture.test",
        ),
        (
            "bücher。fixture.test",
            "xn--bcher-kva.fixture.test",
            "xn--bcherfixture-dlb0569n.test",
        ),
        (
            "ASCII.Fixture.test",
            "ASCII.Fixture.test",
            "ASCII.Fixture.test",
        ),
        (
            "bücher_fixture.test",
            "bücher_fixture.test",
            "xn--bcher_fixture-wob.test",
        ),
    ] {
        assert_eq!(lookup_host(raw), lookup, "{raw}");
        assert_eq!(wire_host(raw).unwrap(), wire, "{raw}");
    }
    assert_eq!(
        wire_host("Bücher.Fixture.test:0080").unwrap(),
        "xn--Bcher-kva.Fixture.test:0080"
    );
}

#[test]
fn scopes_are_url_escaped_and_removed_from_http1_host() {
    assert_eq!(
        url_authority("fe80::1%fixture", "080").unwrap(),
        "[fe80::1%25fixture]:080"
    );
    assert_eq!(wire_host("[fe80::1%fixture]:080").unwrap(), "[fe80::1]:080");
    assert_eq!(wire_host("[fe80::1%fixture]").unwrap(), "[fe80::1]");
    assert_eq!(
        url_authority("Bücher.Fixture.test", "80").unwrap(),
        "B%C3%BCcher.Fixture.test:80"
    );
    assert!(url_authority("[fe80::1]", "80").is_err());
    assert!(url_authority("bad host", "80").is_err());
    assert!(url_authority("cover.fixture.test", "+80").is_err());
    assert_eq!(tls_host("fe80::1%fixture"), "fe80::1");
    assert_eq!(tls_host("::ffff:127.0.0.1"), "127.0.0.1");
    assert_eq!(tls_host("::ffff:7f00:1%fixture"), "127.0.0.1");
    assert_eq!(tls_host("2001:db8::5"), "2001:db8::5");
    assert_eq!(tls_host("127.0.0.1"), "127.0.0.1");
    assert_eq!(tls_host("cover.fixture.test"), "cover.fixture.test");
    assert_eq!(tls_host("Bücher.Fixture.test"), "Bücher.Fixture.test");
}
