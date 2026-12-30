mod dual_stack;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::ControlFlow::Continue;
use std::sync::Arc;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use mahoro_common::constant::DnsMode;
use mahoro_common::metadata::ScopedIpv6;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::types::build_query_message;
use crate::fakeip::{DEFAULT_FAKEIP_RANGE_V4, FakeIpFilter, FakeIpFilterMode, FakeIpPool};
use crate::hosts::{HostValue, HostsTable};
use crate::resolver::{
    DnsResolver, IpFamily, NameServer, NameServerProtocol, ResolveResult, ResolverConfig,
};
use crate::upstream::{DnsIo, DnsStream, UpstreamRouter};

#[test]
fn socket_addresses_keep_each_zone_for_repeated_ipv6_bytes() {
    let address = "fe80::1234".parse().unwrap();
    let v4 = Ipv4Addr::LOCALHOST.into();
    let resolved = ResolveResult {
        ips: vec![address, v4, address],
        ttl: 60,
        from_fakeip: false,
        from_cache: false,
        scopes: vec![
            (
                0,
                ScopedIpv6 {
                    address: "fe80::1234".parse().unwrap(),
                    zone: "40001".to_owned(),
                },
            ),
            (
                2,
                ScopedIpv6 {
                    address: "fe80::1234".parse().unwrap(),
                    zone: "40002".to_owned(),
                },
            ),
        ],
    };
    let expected = [
        "[fe80::1234%40001]:443".parse().unwrap(),
        "127.0.0.1:443".parse().unwrap(),
        "[fe80::1234%40002]:443".parse().unwrap(),
    ];
    assert_eq!(resolved.socket_addrs(443).collect::<Vec<_>>(), expected);
    assert_eq!(
        resolved.choose_socket_addr(IpFamily::V4, 443),
        Some(expected[1])
    );
    let preferred_v6 = resolved.choose_socket_addr(IpFamily::V6, 443);
    assert!(
        matches!(preferred_v6, Some(address) if address == expected[0] || address == expected[2])
    );
}

#[derive(Debug)]
struct LoopbackUpstreamRouter(SocketAddr);

impl UpstreamRouter for LoopbackUpstreamRouter {
    fn connect<'a>(
        &'a self,
        route: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            assert_eq!(route, "relay");
            assert_eq!(host, "localhost");
            assert_eq!(port, 1);
            assert_eq!(ip, None);
            Ok(Box::new(TcpStream::connect(self.0).await?) as Box<dyn DnsStream>)
        })
    }

    fn exchange_datagram<'a>(
        &'a self,
        _route: &'a str,
        _host: &'a str,
        _addr: SocketAddr,
        _query: &'a [u8],
    ) -> DnsIo<'a, Vec<u8>> {
        Box::pin(async { Err(io::Error::other("unexpected UDP query")) })
    }
}

#[test]
fn parses_mihomo_nameserver_urls() {
    let udp = NameServer::parse("8.8.8.8").unwrap();
    assert_eq!(udp.protocol, NameServerProtocol::Udp);
    assert_eq!(udp.host, "8.8.8.8");
    assert_eq!(udp.port, 53);

    let tcp = NameServer::parse("tcp://1.1.1.1:5353#PROXY").unwrap();
    assert_eq!(tcp.protocol, NameServerProtocol::Tcp);
    assert_eq!(tcp.port, 5353);
    assert_eq!(tcp.tag.as_deref(), Some("PROXY"));

    let doh = NameServer::parse("https://dns.google/dns-query#eth0").unwrap();
    assert_eq!(doh.protocol, NameServerProtocol::Https);
    assert_eq!(doh.host, "dns.google");
    assert_eq!(doh.port, 443);
    assert_eq!(doh.path.as_deref(), Some("/dns-query"));
    assert_eq!(doh.tag.as_deref(), Some("eth0"));

    let sys = NameServer::parse("system").unwrap();
    assert_eq!(sys.protocol, NameServerProtocol::System);
}

#[test]
fn nameserver_scheme_case_preserves_the_authority_and_parameters() {
    for (alternate, canonical) in [
        ("UDP://192.0.2.1:5353#Link", "udp://192.0.2.1:5353#Link"),
        ("TcP://[2001:db8::1]", "tcp://[2001:db8::1]"),
        (
            "TLS://Resolver.Local#name-cert-verify=DNS.Local",
            "tls://Resolver.Local#name-cert-verify=DNS.Local",
        ),
        (
            "HTTP://User:Pass@Resolver.Local/Query",
            "http://User:Pass@Resolver.Local/Query",
        ),
        (
            "HTTPS://Resolver.Local/Query",
            "https://Resolver.Local/Query",
        ),
        (
            "HTTPS://Resolver.Local/Query#h3=true",
            "https://Resolver.Local/Query#h3=true",
        ),
        ("QUIC://Resolver.Local#Link", "quic://Resolver.Local#Link"),
        ("DHCP://PrivateLink", "dhcp://PrivateLink"),
        ("DHCP://system", "dhcp://system"),
        ("Et://MiXeD", "et://MiXeD"),
        ("RCODE://name_error", "rcode://name_error"),
    ] {
        assert_eq!(
            NameServer::parse(alternate).unwrap(),
            NameServer::parse(canonical).unwrap(),
            "{alternate}",
        );
    }
}

#[test]
fn ignores_query_annotations_on_non_http_nameserver_urls() {
    for endpoint in [
        "192.0.2.1:5353",
        "udp://192.0.2.1:5353",
        "tcp://192.0.2.1:5353",
        "tls://DNS.Local:8853",
        "quic://DNS.Local:8853",
    ] {
        assert_eq!(
            NameServer::parse(&format!("{endpoint}?profile=local/fallback#Link")).unwrap(),
            NameServer::parse(&format!("{endpoint}#Link")).unwrap(),
            "{endpoint}",
        );
    }
}

#[test]
fn doh_paths_reescape_decoded_bytes() {
    for (url, path) in [
        ("http://dns.local/private/dns%2Dquery", "/private/dns-query"),
        (
            "https://dns.local/private%2Fdns%2dquery?ignored=yes",
            "/private/dns-query",
        ),
        (
            "https://dns.local/private/dns%252Fquery#h3=true",
            "/private/dns%252Fquery",
        ),
        (
            "http://dns.local/private/dns%3fquery%23v2",
            "/private/dns%3Fquery%23v2",
        ),
    ] {
        assert_eq!(NameServer::parse(url).unwrap().path.as_deref(), Some(path));
    }
}

#[test]
fn system_urls_ignore_the_authority_path_and_query() {
    let annotated = NameServer::parse(
        "SyStEm://ignored.local:5353/lookup?profile=local#DIRECT&disable-ipv6=true",
    )
    .unwrap();
    let canonical = NameServer::parse("system://#DIRECT&disable-ipv6=true").unwrap();
    assert_eq!(annotated, canonical);
}

#[test]
fn the_bare_system_alias_matches_the_complete_lowercase_token() {
    assert_eq!(
        NameServer::parse("system").unwrap().protocol,
        NameServerProtocol::System,
    );
    for value in ["SYSTEM", "system#DIRECT", "system#"] {
        let server = NameServer::parse(value).unwrap();
        assert_eq!(server.protocol, NameServerProtocol::Udp);
        assert!(server.host.eq_ignore_ascii_case("system"));
        assert_eq!(server.port, 53);
    }
}

async fn spawn_mock_udp_dns(reply_ip: Ipv4Addr) -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let req = Message::from_bytes(&buf[..n]).unwrap();
            let q = req.queries[0].clone();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.message_type = MessageType::Response;
            resp.metadata.response_code = ResponseCode::NoError;
            resp.add_query(q.clone());
            resp.add_answer(Record::from_rdata(
                q.name().clone(),
                120,
                RData::A(reply_ip.into()),
            ));
            let out = resp.to_bytes().unwrap();
            let _ = sock.send_to(&out, peer).await;
        }
    });
    addr
}

async fn spawn_mock_tcp_dns(reply_ip: Ipv4Addr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut hdr = [0u8; 2];
            if stream.read_exact(&mut hdr).await.is_err() {
                continue;
            }
            let len = usize::from(u16::from_be_bytes(hdr));
            let mut buf = vec![0u8; len];
            if stream.read_exact(&mut buf).await.is_err() {
                continue;
            }
            let req = Message::from_bytes(&buf).unwrap();
            let q = req.queries[0].clone();
            let mut resp = Message::response(req.metadata.id, OpCode::Query);
            resp.metadata.message_type = MessageType::Response;
            resp.metadata.response_code = ResponseCode::NoError;
            resp.add_query(q.clone());
            resp.add_answer(Record::from_rdata(
                q.name().clone(),
                300,
                RData::A(reply_ip.into()),
            ));
            let out = resp.to_bytes().unwrap();
            let out_len = (out.len() as u16).to_be_bytes();
            let _ = stream.write_all(&out_len).await;
            let _ = stream.write_all(&out).await;
        }
    });
    addr
}

#[tokio::test]
async fn pending_alias_keeps_its_target_across_hosts_updates() {
    let ip = Ipv4Addr::new(192, 0, 2, 17);
    let upstream = spawn_mock_udp_dns(ip).await;
    let mut hosts = HostsTable::new(false);
    hosts.insert_str("alias.test", "target.test").unwrap();
    let resolver = DnsResolver::new(ResolverConfig {
        mode: DnsMode::Mapping,
        hosts: Arc::new(hosts),
        use_hosts: true,
        nameservers: vec![NameServer::parse(&format!("udp://{upstream}")).unwrap()],
        ..Default::default()
    });
    let req = build_query_message("alias.test", RecordType::A).unwrap();
    let Continue(pending) = resolver.start_service(&req) else {
        panic!("unresolved alias must continue upstream")
    };
    resolver.set_module_hosts([(
        "alias.test".to_owned(),
        vec![HostValue::Ip(Ipv4Addr::LOCALHOST.into())],
    )]);
    let reply = resolver.finish_service(&req, pending, None).await.unwrap();
    assert_eq!(reply.queries, req.queries);
    assert!(matches!(&reply.answers[0].data, RData::CNAME(_)));
    assert_eq!(reply.answers[1].data, RData::A(ip.into()));
    assert_eq!(
        resolver.mapped_host(ip.into()).as_deref(),
        Some("target.test")
    );
    let next = resolver.exchange(&req).await.unwrap();
    assert_eq!(next.answers[0].data, RData::A(Ipv4Addr::LOCALHOST.into()));
}

#[tokio::test]
async fn response_rules_override_cached_answers_but_not_proxy_or_bootstrap_lookups() {
    use crate::policy::{ResponseAction, ResponseRule};
    use mahoro_rules::geodata::router::{Domain, DomainType, SuccinctDomainMatcher};

    let host = "upstream.test";
    let real = Ipv4Addr::new(192, 0, 2, 1);
    let local = Ipv4Addr::new(192, 0, 2, 2);
    let upstream = spawn_mock_udp_dns(real).await;
    let server = NameServer::parse(&upstream.to_string()).unwrap();
    let matcher = SuccinctDomainMatcher::from_domains(&[Domain {
        r#type: DomainType::Full as i32,
        value: host.into(),
        attribute: vec![],
    }])
    .unwrap();
    let resolver = DnsResolver::new(ResolverConfig {
        nameservers: vec![server.clone()],
        default_nameservers: vec![server],
        ..Default::default()
    })
    .with_response_rules(Box::new([ResponseRule {
        matcher: Arc::new(matcher),
        types: Arc::default(),
        action: ResponseAction::Fixed(local.into(), 42),
    }]));
    let proxy = resolver.resolve_proxy_host(host, None).await.unwrap();
    assert_eq!(proxy.ips, [IpAddr::V4(real)]);
    let query = build_query_message(host, RecordType::A).unwrap();
    let answer = resolver.exchange(&query).await.unwrap();
    assert_eq!(answer.answers[0].data, RData::A(local.into()));
    let dial = resolver.resolve_real_ip(host).await.unwrap();
    assert!(dial.from_cache);
    assert_eq!(dial.ips, [IpAddr::V4(real)]);
    let bootstrap = resolver.bootstrap_addr(host, 53).await.unwrap();
    assert_eq!(bootstrap.ip(), IpAddr::V4(real));
    let control = resolver.exchange_upstream(&query).await.unwrap();
    assert_eq!(control.answers[0].data, RData::A(real.into()));
}

#[tokio::test]
async fn resolves_via_udp_tcp_policy_hosts_cache_and_fakeip() {
    let udp_addr = spawn_mock_udp_dns(Ipv4Addr::new(93, 184, 216, 34)).await;
    let tcp_addr = spawn_mock_tcp_dns(Ipv4Addr::new(114, 114, 114, 114)).await;

    let mut hosts = HostsTable::new(false);
    hosts.insert_str("static.local", "10.1.2.3").unwrap();

    let mut config = ResolverConfig {
        mode: DnsMode::Normal,
        ipv6: false,
        nameservers: vec![NameServer::parse(&format!("udp://{udp_addr}")).unwrap()],
        hosts: Arc::new(hosts),
        ..Default::default()
    };
    config
        .add_policy(
            "+.cn.example",
            vec![NameServer::parse(&format!("tcp://{tcp_addr}")).unwrap()],
        )
        .unwrap();

    let resolver = DnsResolver::new(config);

    // Hosts match
    let h = resolver.resolve_ip("static.local").await.unwrap();
    assert_eq!(h.ips, vec![IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))]);

    // Default UDP upstream + cache hit on second call
    let r1 = resolver.resolve_ip("example.com").await.unwrap();
    assert_eq!(r1.ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    assert!(!r1.from_cache);
    let r2 = resolver.resolve_ip("example.com").await.unwrap();
    assert!(r2.from_cache);
    assert_eq!(r2.ips, r1.ips);

    // nameserver-policy routes +.cn.example over TCP upstream
    let r_cn = resolver.resolve_ip("api.cn.example").await.unwrap();
    assert_eq!(
        r_cn.ips,
        vec![IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114))]
    );

    // FakeIP mode with skip-filter
    let mut filter = FakeIpFilter::new(FakeIpFilterMode::Blacklist);
    filter.insert("*.bypass.test").unwrap();
    let fake_resolver = DnsResolver::new(ResolverConfig {
        mode: DnsMode::FakeIp,
        ipv6: false,
        nameservers: vec![NameServer::parse(&format!("udp://{udp_addr}")).unwrap()],
        hosts: Arc::new(HostsTable::new(false)),
        fakeip_v4: Some(Arc::new(
            FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 64).unwrap(),
        )),
        fakeip_filter: filter,
        ..Default::default()
    });

    let fake = fake_resolver.resolve_ip("proxied.example").await.unwrap();
    assert!(fake.from_fakeip);
    assert!(fake_resolver.is_fakeip(fake.ips[0]));
    assert_eq!(
        fake_resolver.lookup_fakeip_host(fake.ips[0]).as_deref(),
        Some("proxied.example")
    );

    let bypassed = fake_resolver
        .resolve_ip("direct.bypass.test")
        .await
        .unwrap();
    assert!(!bypassed.from_fakeip);
    assert_eq!(
        bypassed.ips,
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
    );

    // Raw wire exchange returns A record with FakeIP
    let query_msg = build_query_message("wire.example", RecordType::A).unwrap();
    let resp = fake_resolver.exchange(&query_msg).await.unwrap();
    assert_eq!(resp.answers.len(), 1);
}

#[tokio::test]
async fn resolves_over_dot_and_doh_loopback_tls() {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();

    // 1. Mock DoT server (RFC 7858)
    let dot_cfg = mahoro_tls::ca::build_server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        vec![b"dot".to_vec()],
    )
    .unwrap();
    let dot_acceptor = tokio_rustls::TlsAcceptor::from(dot_cfg);
    let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_addr = dot_listener.local_addr().unwrap();
    tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((tcp, _)) = dot_listener.accept().await
                && let Ok(mut tls) = dot_acceptor.accept(tcp).await
            {
                let mut hdr = [0u8; 2];
                tls.read_exact(&mut hdr).await.unwrap();
                let len = usize::from(u16::from_be_bytes(hdr));
                let mut buf = vec![0u8; len];
                tls.read_exact(&mut buf).await.unwrap();
                let req = Message::from_bytes(&buf).unwrap();
                let q = req.queries[0].clone();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.message_type = MessageType::Response;
                resp.metadata.response_code = ResponseCode::NoError;
                resp.add_query(q.clone());
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::A(Ipv4Addr::new(1, 1, 1, 1).into()),
                ));
                let out = resp.to_bytes().unwrap();
                tls.write_all(&(out.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                tls.write_all(&out).await.unwrap();
                let _ = tls.shutdown().await;
            }
        }
    });

    // 2. Mock DoH server (RFC 8484 GET /dns-query)
    let doh_cfg = mahoro_tls::ca::build_server_config(
        cert_pem.as_bytes(),
        key_pem.as_bytes(),
        vec![b"http/1.1".to_vec()],
    )
    .unwrap();
    let doh_acceptor = tokio_rustls::TlsAcceptor::from(doh_cfg);
    let doh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_addr = doh_listener.local_addr().unwrap();
    tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((tcp, _)) = doh_listener.accept().await
                && let Ok(mut tls) = doh_acceptor.accept(tcp).await
            {
                let mut req_buf = vec![0u8; 4096];
                let mut total = 0usize;
                let header_end = loop {
                    let n = tls.read(&mut req_buf[total..]).await.unwrap();
                    total += n;
                    if let Some(pos) = req_buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let headers = std::str::from_utf8(&req_buf[..header_end]).unwrap();
                let target = headers.split_ascii_whitespace().nth(1).unwrap();
                let encoded = target.strip_prefix("/dns-query?dns=").unwrap();
                let wire = base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    encoded,
                )
                .unwrap();
                let req = Message::from_bytes(&wire).unwrap();
                assert_eq!(req.metadata.id, 0);
                let q = req.queries[0].clone();
                let mut resp = Message::response(req.metadata.id, OpCode::Query);
                resp.metadata.message_type = MessageType::Response;
                resp.metadata.response_code = ResponseCode::NoError;
                resp.add_query(q.clone());
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::A(Ipv4Addr::new(8, 8, 8, 8).into()),
                ));
                let out = resp.to_bytes().unwrap();
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    out.len()
                );
                tls.write_all(http_resp.as_bytes()).await.unwrap();
                tls.write_all(&out).await.unwrap();
                let _ = tls.shutdown().await;
            }
        }
    });

    let tls_options = mahoro_tls::client::TlsClientOptions {
        custom_ca_pems: vec![cert_pem],
        disable_embed_ca: true,
        ..Default::default()
    };

    let dot_resolver = DnsResolver::new(ResolverConfig {
        nameservers: vec![
            NameServer::parse(&format!("tls://127.0.0.1:{}", dot_addr.port())).unwrap(),
        ],
        hosts: Arc::new(HostsTable::new(false)),
        tls_options: tls_options.clone(),
        ..Default::default()
    });
    let r_dot = dot_resolver.resolve_ip("dot.example").await.unwrap();
    assert_eq!(r_dot.ips, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);

    let doh_resolver = DnsResolver::new(ResolverConfig {
        nameservers: vec![
            NameServer::parse(&format!("https://127.0.0.1:{}/dns-query", doh_addr.port())).unwrap(),
        ],
        hosts: Arc::new(HostsTable::new(false)),
        tls_options: tls_options.clone(),
        ..Default::default()
    });
    let r_doh = doh_resolver.resolve_ip("doh.example").await.unwrap();
    assert_eq!(r_doh.ips, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]);

    for (url, endpoint, expected) in [
        ("tls://localhost:1#relay", dot_addr, r_dot.ips),
        ("https://localhost:1/dns-query#relay", doh_addr, r_doh.ips),
    ] {
        let routed = DnsResolver::new(ResolverConfig {
            nameservers: vec![NameServer::parse(url).unwrap()],
            tls_options: tls_options.clone(),
            ..Default::default()
        });
        routed.set_upstream_router(Arc::new(LoopbackUpstreamRouter(endpoint)));
        assert_eq!(
            routed.resolve_ip("routed.example").await.unwrap().ips,
            expected
        );
    }
}

#[tokio::test]
async fn fakeip_disable_mapping_skips_upstream_reverse_mapping_but_keeps_hosts_and_fakeip() {
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;

    let addr = spawn_mock_udp_dns(Ipv4Addr::new(93, 184, 216, 34)).await;
    let mut hosts = HostsTable::new(false);
    hosts.insert_str("host.example", "93.184.216.35").unwrap();
    let hosts = Arc::new(hosts);

    let make_resolver = |disable_mapping: bool| {
        let mut filter = FakeIpFilter::new(FakeIpFilterMode::Blacklist);
        filter.insert("bypass.example").unwrap();
        let pool = Arc::new(FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 64).unwrap());
        DnsResolver::new(ResolverConfig {
            mode: DnsMode::FakeIp,
            nameservers: vec![NameServer::parse(&format!("udp://{addr}")).unwrap()],
            hosts: hosts.clone(),
            use_hosts: true,
            fakeip_v4: Some(pool),
            fakeip_filter: filter,
            fakeip_disable_mapping: disable_mapping,
            ..Default::default()
        })
    };

    let make_query = |name: &str| {
        let mut msg = Message::query();
        msg.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        msg
    };

    let enabled = make_resolver(false);
    enabled
        .exchange(&make_query("bypass.example."))
        .await
        .unwrap();
    assert_eq!(
        enabled.mapped_host(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        Some("bypass.example".to_owned())
    );

    let disabled = make_resolver(true);
    disabled
        .exchange(&make_query("bypass.example."))
        .await
        .unwrap();
    assert_eq!(
        disabled.mapped_host(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        None
    );

    // Hosts mapping and FakeIP leases still resolve as expected.
    disabled
        .exchange(&make_query("host.example."))
        .await
        .unwrap();
    assert_eq!(
        disabled.mapped_host(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))),
        Some("host.example".to_owned())
    );

    let fake_resp = disabled
        .exchange(&make_query("fake.example."))
        .await
        .unwrap();
    let RData::A(fake_ip) = fake_resp.answers[0].data else {
        panic!("expected fake-ip A record");
    };
    assert_eq!(
        disabled.mapped_host(IpAddr::V4(fake_ip.0)),
        Some("fake.example".to_owned())
    );
}
