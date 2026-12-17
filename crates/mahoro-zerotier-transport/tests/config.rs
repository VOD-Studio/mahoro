// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use mahoro_zerotier_transport::{
    Config, DEFAULT_TCP_FALLBACK_RELAY, Dialer, LogLevel, NetDialer, TcpFallbackMode,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn validate_transport_options_in_go_order() {
    for line in include_str!("config.jsonl").lines() {
        let v: Value = serde_json::from_str(line).unwrap();
        match v[0].as_str().unwrap() {
            "parse" => {
                let input = v[1].as_str().unwrap();
                let mode = input.parse::<TcpFallbackMode>();
                let level = input.parse::<LogLevel>();
                assert_eq!(
                    mode.as_ref()
                        .err()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                    v[3],
                    "{line}"
                );
                assert_eq!(mode.unwrap_or_default().to_string(), v[2], "{line}");
                assert_eq!(
                    level
                        .as_ref()
                        .err()
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                    v[5],
                    "{line}"
                );
                assert_eq!(level.unwrap_or_default().to_string(), v[4], "{line}");
            }
            "format" => {
                let id = v[1].as_u64().unwrap() as u8;
                assert_eq!(TcpFallbackMode::from(id).to_string(), v[2], "{line}");
                assert_eq!(LogLevel::from(id).to_string(), v[3], "{line}");
            }
            "config" => {
                let c = Config {
                    dialer: if v[1] == true {
                        Some(Arc::new(NetDialer))
                    } else {
                        None
                    },
                    shared_udp: v[2].as_bool().unwrap(),
                    require_shared_udp: v[3].as_bool().unwrap(),
                    primary_port: v[4].as_i64().unwrap(),
                    secondary_port: v[5].as_i64().unwrap(),
                    tcp_fallback_mode: TcpFallbackMode::from(v[6].as_u64().unwrap() as u8),
                    tcp_fallback_relay: v[7].as_str().unwrap().to_owned(),
                    ..Default::default()
                };
                let err = c
                    .validate()
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                assert_eq!(err, v[8], "{line}");
                if c.tcp_fallback_relay.is_empty() {
                    assert_eq!(c.relay(), DEFAULT_TCP_FALLBACK_RELAY);
                } else {
                    assert_eq!(c.relay(), v[7]);
                }
            }
            _ => panic!("unexpected sample {line}"),
        }
    }
}

#[tokio::test]
async fn dialer_uses_separate_ip_families_and_private_connected_peers() -> std::io::Result<()> {
    let v4 = NetDialer
        .listen_packet(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
        .await?;
    let port = v4.local_addr()?.port();
    let v6 = NetDialer
        .listen_packet(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))
        .await?;
    for (ip, socket) in [
        (IpAddr::V4(Ipv4Addr::LOCALHOST), v4),
        (IpAddr::V6(Ipv6Addr::LOCALHOST), v6),
    ] {
        let receiver = SocketAddr::new(ip, port);
        let peer = NetDialer.connect_udp(receiver).await?;
        for conn in [&socket, &peer] {
            conn.set_read_buffer(1 << 20)?;
            conn.set_write_buffer(1 << 20)?;
        }
        let mut buffer = [0; 8];
        peer.send_to(b"hello", receiver).await?;
        let (n, remote) = socket.recv_from(&mut buffer).await?;
        assert_eq!(&buffer[..n], b"hello");
        assert_eq!(remote, peer.local_addr()?);
        socket.send_to(b"ok", remote).await?;
        let (n, source) = peer.recv_from(&mut buffer).await?;
        assert_eq!(&buffer[..n], b"ok");
        assert_eq!(source, receiver);
    }
    Ok(())
}

#[tokio::test]
async fn relay_dialer_can_connect_to_a_bracketed_host() -> std::io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let mut client = NetDialer
        .dial_tcp(&format!("[127.0.0.1]:{}", listener.local_addr()?.port()))
        .await?;
    let (mut server, _) = listener.accept().await?;
    client.write_all(b"test").await?;
    let mut data = [0; 4];
    server.read_exact(&mut data).await?;
    assert_eq!(&data, b"test");
    Ok(())
}

#[test]
fn expose_the_same_relay_address_to_the_embedding_dialer() {
    use mahoro_zerotier_transport::relay_address;
    assert_eq!(relay_address("[::1%lo]:0443").unwrap(), ("::1%lo", 443));
    assert_eq!(
        relay_address("[proxy.local]:65535").unwrap(),
        ("proxy.local", 65535)
    );
    assert_eq!(
        relay_address("no-port").unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}
