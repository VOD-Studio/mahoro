//! End-to-end integration tests for NaiveProxy inbound and outbound (HTTP/1.1, HTTPS/H2, QUIC/H3, UoT).

#[cfg(feature = "proto-naive")]
mod enabled {
    use std::net::{SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
    use std::sync::Arc;

    use mahoro_common::metadata::Metadata;
    use mahoro_core::config::parse_and_validate_at;
    use mahoro_core::stats::ConnectionManager;
    use mahoro_core::tunnel::Tunnel;
    use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
    use mahoro_inbound::runtime::named_proxy::ProxyListeners;
    use mahoro_inbound::runtime::{Access, Logs, NamedInbounds, Snapshot};
    use mahoro_inbound::socks::SocksUdpSessions;
    use mahoro_net::dialer::Dialer;
    use mahoro_outbound::adapter::DialContext;
    use mahoro_outbound::outbound::parse_proxy_at;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::mpsc;

    fn free_tcp_udp_port() -> u16 {
        for _ in 0..64 {
            let tcp = StdTcpListener::bind("127.0.0.1:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            if StdUdpSocket::bind(("127.0.0.1", port)).is_ok() {
                return port;
            }
        }
        panic!("could not find a free TCP+UDP port on 127.0.0.1");
    }

    fn make_self_signed_localhost() -> (String, String) {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap()));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[tokio::test]
    async fn naive_https_h2_and_quic_h3_round_trip_tcp_and_uot_through_named_listener() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_pem, key_pem) = make_self_signed_localhost();
        std::fs::write(dir.path().join("cert.pem"), &cert_pem).unwrap();
        std::fs::write(dir.path().join("key.pem"), &key_pem).unwrap();

        // Local TCP echo target
        let echo_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_tcp_addr = echo_tcp.local_addr().unwrap();
        let tcp_server = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_tcp.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // Local UDP echo target
        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_udp_addr = echo_udp.local_addr().unwrap();
        let udp_server = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, peer)) = echo_udp.recv_from(&mut buf).await else {
                    break;
                };
                let _ = echo_udp.send_to(&buf[..n], peer).await;
            }
        });

        let port = free_tcp_udp_port();
        let yaml = format!(
            r#"
listeners:
  - name: naive-in
    type: naive
    listen: 127.0.0.1
    port: {port}
    users:
      - username: alice
        password: "pass:word"
    certificate: cert.pem
    private-key: key.pem
    network:
      - tcp
      - udp
rules:
  - MATCH,DIRECT
"#
        );
        let validated = parse_and_validate_at(yaml.as_bytes(), dir.path()).unwrap();
        let tunnel =
            Tunnel::from_validated_config(&validated, None, ConnectionManager::new()).unwrap();
        let access = Arc::new(Access::new(&validated.raw).unwrap());
        let live = Arc::new(move || Snapshot {
            access: access.clone(),
            tunnel: tunnel.clone(),
        });
        let udp_sessions = SocksUdpSessions::default();
        let (log_tx, _log_rx) = mpsc::channel(16);
        let logs = Logs {
            sender: &log_tx,
            fallback: |_, _| {},
        };
        let mut listeners = ProxyListeners::default();
        listeners
            .update(
                NamedInbounds {
                    proxies: validated.named_proxy.clone(),
                    tunnels: Vec::new(),
                    redirects: Vec::new(),
                },
                &validated.raw,
                live.clone(),
                dir.path(),
                &udp_sessions,
                logs,
            )
            .await;

        let ctx = DialContext::new(
            Arc::new(Dialer::default()),
            Arc::new(DnsResolver::new(ResolverConfig::default())),
        );
        let tcp_meta = Metadata {
            dst_ip: Some(echo_tcp_addr.ip()),
            dst_port: echo_tcp_addr.port(),
            ..Default::default()
        };
        let udp_meta = Metadata {
            dst_ip: Some(echo_udp_addr.ip()),
            dst_port: echo_udp_addr.port(),
            ..Default::default()
        };

        for (protocol, uot_ver, msg) in [
            ("https", 1, b"naive-https-h2-payload".as_slice()),
            ("quic", 2, b"naive-quic-h3-payload".as_slice()),
        ] {
            let proxy_yaml = format!(
                "proxies:\n  - name: n-{protocol}\n    type: naive\n    server: 127.0.0.1\n    port: {port}\n    protocol: {protocol}\n    sni: localhost\n    username: alice\n    password: \"pass:word\"\n    udp: true\n    udp-over-tcp: true\n    udp-over-tcp-version: {uot_ver}\n    ca: |\n{}\nrules:\n  - MATCH,DIRECT\n",
                cert_pem
                    .lines()
                    .map(|line| format!("      {line}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            let parsed = parse_and_validate_at(proxy_yaml.as_bytes(), dir.path()).unwrap();
            let adapter = parse_proxy_at(&parsed.raw.proxies[0], dir.path()).unwrap();
            assert!(adapter.support_udp());
            assert!(adapter.support_uot());

            // TCP echo
            let mut stream = adapter.dial_tcp(&tcp_meta, &ctx).await.unwrap();
            stream.write_all(msg).await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = vec![0u8; msg.len()];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, msg);
            drop(stream);

            // UDP-over-TCP echo
            let dgram = adapter.dial_datagram(&udp_meta, &ctx).await.unwrap();
            let udp_msg = format!("udp-{protocol}-v{uot_ver}");
            dgram
                .socket
                .send_to(udp_msg.as_bytes(), echo_udp_addr)
                .await
                .unwrap();
            let mut pkt = [0u8; 128];
            let (n, src): (usize, SocketAddr) = dgram.socket.recv_from(&mut pkt).await.unwrap();
            assert_eq!((&pkt[..n], src), (udp_msg.as_bytes(), echo_udp_addr));
        }

        // Cleanly tear down listeners
        listeners
            .update(
                NamedInbounds {
                    proxies: Vec::new(),
                    tunnels: Vec::new(),
                    redirects: Vec::new(),
                },
                &validated.raw,
                live,
                dir.path(),
                &udp_sessions,
                logs,
            )
            .await;
        tcp_server.abort();
        udp_server.abort();
    }
}

#[cfg(not(feature = "proto-naive"))]
mod disabled {
    use mahoro_core::config::parse_and_validate_at;
    use std::path::Path;

    #[test]
    fn no_naive_build_tag_rejects_naive_outbound_with_reference_message() {
        assert!(mahoro_outbound::feature_tags().contains(&"no_naive"));
        let yaml = br#"
proxies:
  - name: n
    type: naive
    server: example.com
    port: 443
rules:
  - MATCH,DIRECT
"#;
        let err = parse_and_validate_at(yaml, Path::new(".")).unwrap_err();
        assert!(
            err.to_string()
                .contains("Naive support is disabled by the no_naive build tag"),
            "{err}"
        );
    }
}
