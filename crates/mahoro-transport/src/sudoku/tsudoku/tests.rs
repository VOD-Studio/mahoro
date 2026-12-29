use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::socks5::SocksAddr;

use super::codec::{Ascii, Dir, Keys, Layout, PackedDecoder, PackedEncoder, layout_of};
use super::grid::ALL as GRIDS;
use super::httpht::token::{KIND_PULL, KIND_PUSH, Token, derive_key, path_base};
use super::httpht::{Dialer as HttphtDialer, HttpDialFn, Server as HttphtServer};
use super::probe::{fallback_address, is_http, parse_fallback};
use super::session;
use super::{
    AcceptedConn, Client, KIND_DATAGRAM, KIND_STREAM, QuicAccepted, Server, StreamDialFn,
    UdpDialFn, User, decode_datagram, encode_datagram,
};

#[test]
fn grid_enumeration_produces_288_unique_valid_grids() {
    assert_eq!(GRIDS.len(), 288);
    let set: HashSet<[u8; 16]> = GRIDS.iter().copied().collect();
    assert_eq!(set.len(), 288);
    for grid in GRIDS.iter() {
        for r in 0..4 {
            let mut row_mask = 0u8;
            let mut col_mask = 0u8;
            let mut box_mask = 0u8;
            let br = (r / 2) * 2;
            let bc = (r % 2) * 2;
            for c in 0..4 {
                row_mask |= 1 << grid[r * 4 + c];
                col_mask |= 1 << grid[c * 4 + r];
                box_mask |= 1 << grid[(br + c / 2) * 4 + (bc + c % 2)];
            }
            assert_eq!(row_mask, 0b1111);
            assert_eq!(col_mask, 0b1111);
            assert_eq!(box_mask, 0b1111);
        }
    }
}

#[test]
fn ascii_and_packed_codecs_round_trip_across_epochs_and_layouts() {
    let key = [0x42u8; 32];
    let ascii = Ascii::new(&key, "tsudoku ascii up");
    let sample: Vec<u8> = (0..512).map(|i| (i * 37 + 13) as u8).collect();
    for layout in [Layout::Dense, Layout::LowEntropy] {
        for rate in [0.0, 0.25, 1.0] {
            let mut wire = Vec::new();
            ascii.encoder(layout, rate).append(&mut wire, &sample);
            assert_eq!(layout_of(wire[0]), layout);
            let mut decoded = vec![0u8; sample.len()];
            let (n, used) = ascii.decoder(layout).decode(&mut decoded, &wire).unwrap();
            assert_eq!(n, sample.len());
            assert_eq!(used, wire.len());
            assert_eq!(decoded, sample);
        }
    }

    let keys = Keys {
        up: [0x11; 32],
        down: [0x22; 32],
    };
    let bulk: Vec<u8> = (0..40_000).map(|i| (i * 19 + 7) as u8).collect();
    for layout in [Layout::Dense, Layout::LowEntropy] {
        for dir in [Dir::Up, Dir::Down] {
            for rate in [0.0, 0.3] {
                let mut enc = PackedEncoder::new(keys, dir, layout, rate);
                let mut dec = PackedDecoder::new(keys, dir, layout);
                let mut wire = Vec::new();
                enc.append(&mut wire, &bulk[..30_000]);
                enc.append_blurred(&mut wire, &bulk[30_000..]);
                assert_eq!(wire.len() % 5, 0);
                let n = dec.decode_in_place(&mut wire).unwrap();
                assert_eq!(&wire[..n], &bulk[..]);
            }
        }
    }
}

#[test]
fn packets_fragment_and_reassemble_out_of_order() {
    let (srv_priv, srv_pub) = session::generate_key().unwrap();
    let (usr_priv, _) = session::generate_key().unwrap();
    let cred = session::credential(&usr_priv).unwrap();
    for layout in [Layout::Dense, Layout::LowEntropy] {
        let client_hs = session::Client::new(&srv_pub, &usr_priv, 0.2)
            .unwrap()
            .with_layout(layout);
        let server_hs = session::Server::new(&srv_priv, std::slice::from_ref(&cred), 0.2).unwrap();
        let (hello, client_packets, finish) = client_hs.packet_hello().unwrap();
        let (reply, server_packets, _uid) = server_hs.accept_packet(&hello).unwrap();
        finish.finish(&reply).unwrap();
        assert_eq!(client_packets.secret(), server_packets.secret());
        assert!(client_packets.secret().is_some());

        // Replay of the same client hello must fail.
        assert!(server_hs.accept_packet(&hello).is_err());

        // Test multi-fragment reassembly delivered in reverse order.
        let large: Vec<u8> = (0..3200).map(|i| (i * 23) as u8).collect();
        let mut frags: Vec<Vec<u8>> = Vec::new();
        client_packets
            .encode(&large, |pkt| {
                assert!(pkt.len() <= super::MAX_PACKET);
                frags.push(pkt.to_vec());
                Ok(())
            })
            .unwrap();
        assert!(frags.len() >= 3);
        frags.reverse();
        let mut reassembled = None;
        for mut frag in frags {
            if let Some(msg) = server_packets.decode(&mut frag) {
                reassembled = Some(msg);
            }
        }
        assert_eq!(reassembled.as_deref(), Some(large.as_slice()));

        // Server -> client small datagram.
        let small = b"hello from server";
        let mut out = Vec::new();
        server_packets
            .encode(small, |pkt| {
                out.push(pkt.to_vec());
                Ok(())
            })
            .unwrap();
        assert_eq!(out.len(), 1);
        let decoded = client_packets.decode(&mut out[0]).unwrap();
        assert_eq!(decoded, small);
    }
}

#[test]
fn httpht_token_and_fallback_parsing() {
    let key = derive_key("server-pub-key");
    let tok = Token {
        sid: [0xAB; 16],
        kind: KIND_PUSH,
        seq: 42,
    };
    let encoded = tok.encode(&key);
    assert_eq!(Token::parse(&key, &encoded), Some(tok));

    let tok_pull = Token {
        sid: [0xCD; 16],
        kind: KIND_PULL,
        seq: 7,
    };
    let encoded_pull = tok_pull.encode(&key);
    assert_eq!(Token::parse(&key, &encoded_pull), Some(tok_pull));
    assert_eq!(Token::parse(&derive_key("other-key"), &encoded), None);
    assert_eq!(path_base("/prefix/sub/abc123/"), "abc123");
    assert_eq!(path_base("/abc123"), "abc123");

    assert_eq!(
        fallback_address("127.0.0.1:8080").unwrap(),
        "127.0.0.1:8080"
    );
    assert_eq!(
        fallback_address("https://example.com/path").unwrap(),
        "example.com:443"
    );
    assert_eq!(
        fallback_address("http://example.com").unwrap(),
        "example.com:80"
    );
    assert_eq!(parse_fallback("example.com:443").unwrap().scheme, "https");
    assert_eq!(
        parse_fallback("example.com:443").unwrap().host_header,
        "example.com"
    );
    assert!(fallback_address("ftp://example.com").is_err());
    assert!(is_http(b"GET / HTTP/1.1\r\n"));
    assert!(!is_http(b"\x16\x03\x01"));
}

#[tokio::test]
async fn tcp_and_udp_over_mux_round_trip_for_both_layouts() {
    for layout in [Layout::Dense, Layout::LowEntropy] {
        let (srv_priv, srv_pub) = session::generate_key().unwrap();
        let (usr_priv, _) = session::generate_key().unwrap();
        let cred = session::credential(&usr_priv).unwrap();

        let server = Arc::new(
            Server::new(
                &srv_priv,
                &[User {
                    credential: cred,
                    name: "alice".to_owned(),
                }],
                0.2,
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = server.clone();
        let server_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let srv = srv.clone();
                tokio::spawn(async move {
                    let AcceptedConn::Session { mut acceptor, user } = srv.accept_stream(tcp).await
                    else {
                        panic!("expected valid Sudoku v2 session");
                    };
                    assert_eq!(user, "alice");
                    while let Ok(mut stream) = acceptor.accept().await {
                        tokio::spawn(async move {
                            match stream.kind() {
                                KIND_STREAM => {
                                    let mut buf = vec![0u8; 4096];
                                    while let Ok(n) = stream.read(&mut buf).await {
                                        if n == 0 {
                                            break;
                                        }
                                        stream.write_all(&buf[..n]).await.unwrap();
                                    }
                                    let _ = stream.shutdown().await;
                                }
                                KIND_DATAGRAM => {
                                    while let Ok(msg) = stream.read_datagram().await {
                                        stream.write_datagram(&msg).unwrap();
                                    }
                                }
                                _ => {}
                            }
                        });
                    }
                });
            }
        });

        let client_hs = session::Client::new(&srv_pub, &usr_priv, 0.3)
            .unwrap()
            .with_layout(layout);
        let client = Client::new(client_hs, 2);
        let dial: StreamDialFn = Arc::new(move || {
            Box::pin(async move {
                let s = TcpStream::connect(addr).await?;
                Ok(Box::new(s) as Box<dyn crate::sing_mux::MuxStream>)
            })
        });

        let target = SocksAddr::Ipv4(Ipv4Addr::LOCALHOST, 8080);
        let mut stream = client.dial_tcp(&target, &dial).await.unwrap();
        let payload: Vec<u8> = (0..65_536).map(|i| (i * 31) as u8).collect();
        tokio::time::timeout(Duration::from_secs(5), async {
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
        })
        .await
        .expect("TCP over mux timed out");

        let dgrams = client.listen_udp(&dial).await.unwrap();
        let dgram_target = SocksAddr::Ipv4(Ipv4Addr::LOCALHOST, 53);
        let wire = encode_datagram(&dgram_target, b"ping-udp-over-tcp").unwrap();
        dgrams.write_datagram(&wire).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), dgrams.read_datagram())
            .await
            .unwrap()
            .unwrap();
        let (from, body) = decode_datagram(&reply).unwrap();
        assert_eq!(from, dgram_target);
        assert_eq!(body, b"ping-udp-over-tcp");

        client.close().await;
        server_task.abort();
    }
}

#[tokio::test]
async fn native_udp_quic_carries_tcp_and_udp_round_trip() {
    let (srv_priv, srv_pub) = session::generate_key().unwrap();
    let (usr_priv, _) = session::generate_key().unwrap();
    let cred = session::credential(&usr_priv).unwrap();

    let server = Arc::new(
        Server::new(
            &srv_priv,
            &[User {
                credential: cred,
                name: "bob".to_owned(),
            }],
            0.15,
        )
        .unwrap(),
    );
    let server_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();

    let srv = server.clone();
    let server_task = tokio::spawn(async move {
        let _ = srv
            .serve_udp(server_udp, |accepted| async move {
                match accepted {
                    QuicAccepted::Tcp {
                        mut stream,
                        target,
                        user,
                    } => {
                        assert_eq!(user, "bob");
                        assert_eq!(target, SocksAddr::Ipv4(Ipv4Addr::LOCALHOST, 443));
                        let mut buf = vec![0u8; 4096];
                        while let Ok(n) = stream.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            stream.write_all(&buf[..n]).await.unwrap();
                        }
                        let _ = stream.shutdown().await;
                    }
                    QuicAccepted::Udp { datagrams, user } => {
                        assert_eq!(user, "bob");
                        while let Ok(msg) = datagrams.read_datagram().await {
                            datagrams.write_datagram(&msg).unwrap();
                        }
                    }
                }
            })
            .await;
    });

    let client_hs = session::Client::new(&srv_pub, &usr_priv, 0.2).unwrap();
    let client = Client::new(client_hs, 1);
    let dial_udp: UdpDialFn = Arc::new(move || {
        Box::pin(async move {
            let sock = UdpSocket::bind("127.0.0.1:0").await?;
            Ok(super::UdpCarrier::Direct(sock, server_addr))
        })
    });

    let target = SocksAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
    let mut tcp = client.dial_quic_tcp(&target, &dial_udp).await.unwrap();
    let payload: Vec<u8> = (0..32_768).map(|i| (i * 17) as u8).collect();
    tcp.write_all(&payload).await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    tcp.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);

    let udp = client.listen_quic_udp(&dial_udp).await.unwrap();
    let udp_target = SocksAddr::Ipv4(Ipv4Addr::LOCALHOST, 5353);
    for round in 0..5u8 {
        let body = vec![round; 1200];
        let wire = encode_datagram(&udp_target, &body).unwrap();
        udp.write_datagram(&wire).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), udp.read_datagram())
            .await
            .unwrap()
            .unwrap();
        let (from, payload) = decode_datagram(&reply).unwrap();
        assert_eq!(from, udp_target);
        assert_eq!(payload, body.as_slice());
    }

    client.close().await;
    server_task.abort();
}

#[tokio::test]
async fn httpht_carries_tsudoku_session_and_preserves_non_httpht_probes() {
    let (srv_priv, srv_pub) = session::generate_key().unwrap();
    let (usr_priv, _) = session::generate_key().unwrap();
    let cred = session::credential(&usr_priv).unwrap();

    let server = Arc::new(
        Server::new(
            &srv_priv,
            &[User {
                credential: cred,
                name: "http-user".to_owned(),
            }],
            0.1,
        )
        .unwrap(),
    );
    let httpht_srv = Arc::new(HttphtServer::new(server.server_public_key(), None));
    let httpht_handle = httpht_srv.handle();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    // Accept TCP connections: fail handshake -> HTTP -> serve httpht.
    let srv_tcp = server.clone();
    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, remote)) = listener.accept().await else {
                break;
            };
            let srv = srv_tcp.clone();
            let handle = httpht_handle.clone();
            tokio::spawn(async move {
                match srv.accept_stream(tcp).await {
                    AcceptedConn::Session { .. } => {}
                    AcceptedConn::Rejected { io, sent, .. } => {
                        if is_http(&sent) {
                            let replayed = crate::sudoku::raw::PrefixedIo::new(io, sent);
                            handle.serve_io(replayed, Some(remote)).await;
                        }
                    }
                }
            });
        }
    });

    // Accept virtual streams yielded by httpht.
    let srv_http = server.clone();
    let http_accept_task = tokio::spawn(async move {
        while let Ok((stream, _)) = httpht_srv.accept().await {
            let srv = srv_http.clone();
            tokio::spawn(async move {
                if let AcceptedConn::Session { mut acceptor, user } =
                    srv.accept_stream(stream).await
                {
                    assert_eq!(user, "http-user");
                    while let Ok(mut st) = acceptor.accept().await {
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 4096];
                            while let Ok(n) = st.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                st.write_all(&buf[..n]).await.unwrap();
                            }
                            let _ = st.shutdown().await;
                        });
                    }
                }
            });
        }
    });

    let http_dial: HttpDialFn = Arc::new(move || {
        Box::pin(async move {
            let tcp = TcpStream::connect(addr).await?;
            Ok((Box::new(tcp) as Box<dyn crate::sing_mux::MuxStream>, false))
        })
    });
    let dialer = Arc::new(HttphtDialer::new_http(
        &format!("http://{addr}/"),
        &srv_pub,
        http_dial,
    ));
    let client_hs = session::Client::new(&srv_pub, &usr_priv, 0.1).unwrap();
    let client = Client::new(client_hs, 1);
    let stream_dial: StreamDialFn = Arc::new(move || {
        let dialer = dialer.clone();
        Box::pin(async move { Ok(Box::new(dialer.dial()) as Box<dyn crate::sing_mux::MuxStream>) })
    });

    let target = SocksAddr::Ipv4(Ipv4Addr::LOCALHOST, 80);
    let mut st = client.dial_tcp(&target, &stream_dial).await.unwrap();
    let msg = b"hello over httpht sudoku v2";
    tokio::time::timeout(Duration::from_secs(5), async {
        st.write_all(msg).await.unwrap();
        st.shutdown().await.unwrap();
        let mut reply = Vec::new();
        st.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, msg);
    })
    .await
    .expect("httpht TCP timed out");

    // Non-httpht HTTP GET request must receive 404.
    let mut probe = TcpStream::connect(addr).await.unwrap();
    probe
        .write_all(b"GET /not-httpht HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    probe.read_to_end(&mut resp).await.unwrap();
    let resp_text = String::from_utf8_lossy(&resp);
    assert!(resp_text.starts_with("HTTP/1.1 404"), "{resp_text}");

    client.close().await;
    tcp_task.abort();
    http_accept_task.abort();
}
