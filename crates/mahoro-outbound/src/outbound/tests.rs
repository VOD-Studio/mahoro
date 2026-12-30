use std::sync::Arc;
use std::time::Duration;

use indexmap::IndexMap;
use mahoro_common::metadata::{Metadata, Network};
use mahoro_common::structure::DynValue;
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_transport::socks5::{SocksAddr, server_handshake};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::adapter::{DialContext, ProxyAdapter, ProxyType, url_test_delay};
use crate::outbound::{DirectAdapter, RejectAdapter, Socks5Adapter, parse_proxy, parse_proxy_at};

#[test]
fn zerotier_selection_controls_availability_without_starting_the_node() {
    let map: IndexMap<String, DynValue> = [
        ("name".to_owned(), DynValue::String("vpn".to_owned())),
        ("type".to_owned(), DynValue::String("zerotier".to_owned())),
        (
            "network".to_owned(),
            DynValue::String("ff0050ffff000000".to_owned()),
        ),
        ("udp".to_owned(), DynValue::Bool(true)),
    ]
    .into_iter()
    .collect();
    let result = parse_proxy_at(&map, std::path::Path::new("."));
    if crate::ZEROTIER_ENABLED {
        let adapter = result.unwrap();
        assert_eq!(adapter.proxy_type(), ProxyType::ZeroTier);
        assert_eq!(adapter.proxy_type().as_str(), "ZeroTier");
        assert!(adapter.support_udp());
        assert!(adapter.is_l3_protocol(&Metadata::default()));
    } else {
        assert_eq!(result.err().unwrap(), "zerotier outbound is unavailable");
    }
}

#[test]
fn vless_security_layers_are_selected_for_supported_carriers() {
    let text = |value: &str| DynValue::String(value.to_owned());
    let map = |extra: &[(&str, DynValue)]| -> IndexMap<String, DynValue> {
        let mut map: IndexMap<String, DynValue> = [
            ("name", text("vless")),
            ("type", text("vless")),
            ("server", text("127.0.0.1")),
            ("port", DynValue::Int(443)),
            ("uuid", text("b831381d-6324-4d53-ad4f-8cda48b30811")),
            ("tls", DynValue::Bool(true)),
            ("servername", text("example.com")),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
        map.extend(
            extra
                .iter()
                .map(|(key, value)| ((*key).to_owned(), value.clone())),
        );
        map
    };
    let options = |pairs: &[(&str, DynValue)]| {
        DynValue::Map(
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), value.clone()))
                .collect(),
        )
    };
    let shadow_tls = options(&[
        ("password", DynValue::String("secret".to_owned())),
        ("version", DynValue::Int(3)),
    ]);
    let restls = options(&[
        ("password", DynValue::String("secret".to_owned())),
        ("version-hint", DynValue::String("tls13".to_owned())),
    ]);
    let xhttp = DynValue::String("xhttp".to_owned());
    let websocket = DynValue::String("ws".to_owned());
    let upgrade = options(&[("v2ray-http-upgrade", DynValue::Bool(true))]);
    for extra in [
        vec![("restls-opts", restls.clone())],
        vec![("network", text("tcp")), ("restls-opts", restls.clone())],
        vec![("network", text("http")), ("restls-opts", restls.clone())],
        vec![("network", text("h2")), ("restls-opts", restls.clone())],
        vec![("network", xhttp.clone()), ("restls-opts", restls.clone())],
        vec![
            ("network", xhttp.clone()),
            ("shadow-tls-opts", shadow_tls.clone()),
        ],
        vec![
            ("network", xhttp.clone()),
            ("shadow-tls-opts", shadow_tls.clone()),
            (
                "xhttp-opts",
                options(&[("download-settings", options(&[]))]),
            ),
        ],
        vec![
            ("flow", text("xtls-rprx-vision")),
            ("restls-opts", restls.clone()),
        ],
        vec![
            ("network", xhttp.clone()),
            ("restls-opts", options(&[("version-hint", text("tls13"))])),
            (
                "xhttp-opts",
                options(&[("download-settings", options(&[]))]),
            ),
        ],
        vec![
            ("network", websocket.clone()),
            ("restls-opts", restls.clone()),
        ],
        vec![
            ("network", websocket),
            ("restls-opts", restls.clone()),
            ("ws-opts", upgrade),
        ],
    ] {
        assert!(parse_proxy_at(&map(&extra), std::path::Path::new(".")).is_ok());
    }
    for (config, expected) in [
        (
            map(&[
                ("network", xhttp.clone()),
                ("shadow-tls-opts", options(&[("version", DynValue::Int(1))])),
                (
                    "xhttp-opts",
                    options(&[(
                        "download-settings",
                        options(&[("tls", DynValue::Bool(false))]),
                    )]),
                ),
            ]),
            "xhttp download-settings: ShadowTLS requires TLS",
        ),
        (
            map(&[
                ("tls", DynValue::Bool(false)),
                ("restls-opts", restls.clone()),
            ]),
            "Restls requires TLS",
        ),
        (
            map(&[
                ("network", xhttp),
                ("restls-opts", restls),
                (
                    "xhttp-opts",
                    options(&[(
                        "download-settings",
                        options(&[("tls", DynValue::Bool(false))]),
                    )]),
                ),
            ]),
            "xhttp download-settings: Restls requires TLS",
        ),
    ] {
        let error = parse_proxy_at(&config, std::path::Path::new("."))
            .err()
            .expect("Go fallback");
        assert_eq!(error, expected);
    }
}

fn test_ctx() -> DialContext {
    DialContext::new(
        Arc::new(Dialer::new(DialOptions::default())),
        Arc::new(DnsResolver::new(ResolverConfig::default())),
    )
}

#[tokio::test]
async fn vless_raw_tcp_close_survives_outbound_wrappers() {
    use mahoro_tls::record_tls::ProxyClose;
    use mahoro_transport::vless::read_request_header;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let adapter = super::VlessAdapter::new(
        "test".to_owned(),
        addr.ip().to_string(),
        addr.port(),
        "b831381d-6324-4d53-ad4f-8cda48b30811",
        None,
        None,
        None,
        super::StreamNetwork::Tcp,
        false,
    )
    .unwrap();
    let meta = Metadata {
        network: Network::Tcp,
        dst_ip: Some(addr.ip()),
        dst_port: 443,
        ..Default::default()
    };
    let ctx = test_ctx();
    for response in [&[][..], &[0], &[0, 1], &[0, 0]] {
        let mut client = adapter.dial_tcp(&meta, &ctx).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        client.write_all(b"x").await.unwrap();
        client.flush().await.unwrap();
        read_request_header(&mut server).await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'x');
        server.write_all(response).await.unwrap();
        server.shutdown().await.unwrap();
        let mut buf = [0];
        let result = client.read(&mut buf).await;
        if response == [0, 0] {
            assert_eq!(result.unwrap(), 0);
        } else {
            let err = result.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
            assert_eq!(
                ProxyClose::from_error(&err),
                response.is_empty().then_some(ProxyClose::Eof)
            );
        }
    }
}

#[tokio::test]
async fn direct_reject_socks5_and_url_test_work_end_to_end() {
    let ctx = test_ctx();

    // Start a loopback HTTP/echo server
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    if buf[..n].starts_with(b"HEAD ") {
                        let _ = s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                    } else {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                }
            });
        }
    });

    // Direct dial + url_test_delay
    let direct = DirectAdapter::new();
    let meta = Metadata {
        network: Network::Tcp,
        dst_ip: Some(echo_addr.ip()),
        dst_port: echo_addr.port(),
        ..Default::default()
    };
    let mut st = direct.dial_tcp(&meta, &ctx).await.unwrap();
    st.write_all(b"hello").await.unwrap();
    let mut resp = [0u8; 5];
    st.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"hello");

    let delay = url_test_delay(
        &direct,
        &ctx,
        &format!("http://127.0.0.1:{}/generate_204", echo_addr.port()),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(delay >= 1);
    assert_eq!(direct.delay_history().len(), 1);

    let reject = RejectAdapter::reject();
    let mut rejected = reject.dial_tcp(&meta, &ctx).await.unwrap();
    assert_eq!(rejected.read(&mut resp).await.unwrap(), 0);
    assert!(rejected.write_all(b"blocked").await.is_err());

    // SOCKS5 proxy adapter through a loopback SOCKS5 server
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = socks_listener.accept().await.unwrap();
        let (target, _cmd, _) = server_handshake(&mut s, socks_addr, None).await.unwrap();
        if let SocksAddr::Ipv4(ip, port) = target {
            let mut upstream = tokio::net::TcpStream::connect((ip, port)).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
        }
    });

    let socks = Socks5Adapter::new(
        "local-socks".to_string(),
        "127.0.0.1".to_string(),
        socks_addr.port(),
        None,
        None,
        true,
    );
    let mut s2 = socks.dial_tcp(&meta, &ctx).await.unwrap();
    s2.write_all(b"via5!").await.unwrap();
    let mut out2 = [0u8; 5];
    s2.read_exact(&mut out2).await.unwrap();
    assert_eq!(&out2, b"via5!");
}

#[test]
fn socks5_udp_uses_the_typed_option_even_without_static_validation() {
    let mut map: IndexMap<String, DynValue> = mahoro_common::yaml::from_str(
        "{name: local, type: socks5, server: 127.0.0.1, port: 1080, UDP: true}",
    )
    .unwrap();
    assert!(parse_proxy(&map).unwrap().support_udp());
    for (value, enabled) in [
        (DynValue::Int(-1), true),
        (DynValue::Uint(u64::MAX), true),
        (DynValue::Int(0), false),
        (DynValue::Null, false),
    ] {
        map.insert("udp".into(), value);
        assert_eq!(parse_proxy(&map).unwrap().support_udp(), enabled);
    }
    for (value, kind) in [
        (DynValue::String("true".into()), "string"),
        (DynValue::Float(1.0), "float64"),
        (DynValue::Seq(vec![]), "[]interface {}"),
        (DynValue::Map(IndexMap::new()), "map[string]interface {}"),
    ] {
        map.insert("udp".into(), value);
        assert_eq!(
            parse_proxy(&map).err().unwrap(),
            format!("'udp' expected type 'bool', got unconvertible type '{kind}'")
        );
    }
    map.insert("type".into(), DynValue::String("http".into()));
    assert!(!parse_proxy(&map).unwrap().support_udp());
}

#[test]
fn parses_yaml_proxy_mappings() {
    let mut map = IndexMap::new();
    map.insert("name".into(), DynValue::String("hk-ss".into()));
    map.insert("type".into(), DynValue::String("ss".into()));
    map.insert("server".into(), DynValue::String("1.2.3.4".into()));
    map.insert("port".into(), DynValue::Uint(8388));
    map.insert("cipher".into(), DynValue::String("aes-256-gcm".into()));
    map.insert("password".into(), DynValue::String("pw".into()));
    map.insert("udp".into(), DynValue::Bool(true));

    let proxy = parse_proxy(&map).unwrap();
    assert_eq!(proxy.name(), "hk-ss");
    assert_eq!(proxy.proxy_type(), ProxyType::Shadowsocks);
    assert!(proxy.support_udp());
}
