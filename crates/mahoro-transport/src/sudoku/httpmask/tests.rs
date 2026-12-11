use super::*;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncReadExt, ReadBuf};

const TEST_SEED: &str = " fixture seed \t";
const FIXED_TIMESTAMP: i64 = 1_765_400_000;
const PINNED_TOKEN: &str = "AAAAAGk53cAF0Ld_H48_u3if_MdWiTFy";
const VALID_UPGRADE: &str = concat!(
    "Host: [2001:db8::1]:8443\r\n",
    "Upgrade: websocket\r\n",
    "Connection: keep-alive, Upgrade\r\n",
    "Sec-WebSocket-Version: 13\r\n",
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
);
const SWITCH: &str = concat!(
    "HTTP/1.1 101 Switching Protocols\r\n",
    "Upgrade: websocket\r\n",
    "Connection: Upgrade\r\n",
    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
);
const NOT_FOUND: &str = concat!(
    "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n",
    "Content-Length: 9\r\nConnection: close\r\n\r\nnot found"
);
const BAD_REQUEST: &str = concat!(
    "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n",
    "Content-Length: 11\r\nConnection: close\r\n\r\nbad request"
);

#[test]
fn request_targets_match_pinned_absolute_and_origin_form() {
    let valid: &[(&[u8], &[u8], &[u8])] = &[
        (b"*", b"*", b""),
        (b"/mask/\xff?token=first", b"/mask/\xff", b"token=first"),
        (b"//x/mask/session", b"//x/mask/session", b""),
        (b"https:other", b"", b""),
        (b"http:/mask/session", b"/mask/session", b""),
        (b"http:///mask/session", b"/mask/session", b""),
        (
            b"http://proxy:test:4567/mask/session",
            b"/mask/session",
            b"",
        ),
        (
            b"https://proxy:test:4567/mask/session",
            b"/mask/session",
            b"",
        ),
        (b"http://::1/mask/session", b"/mask/session", b""),
        (
            b"http://x/mask/session#suffix",
            b"/mask/session#suffix",
            b"",
        ),
        (
            b"http://x/mask/session?ed=x#suffix",
            b"/mask/session",
            b"ed=x#suffix",
        ),
        (b"https://u@x/mask/%73ession", b"/mask/session", b""),
        (
            b"http://[fe80::1%25en0]:80/mask/session",
            b"/mask/session",
            b"",
        ),
    ];
    for &(target, path, query) in valid {
        let parsed = target_parts(target).unwrap();
        assert_eq!(parsed, (path.to_vec(), query));
    }
    for target in [
        &b"http://host:bad/mask/session"[..],
        b"http://[::1/mask/session",
        b"http://%78/mask/session",
        b"http://u%o@x/mask/session",
        b"/mask/%XX",
        b"relative/path",
        b"*?x",
    ] {
        assert!(target_parts(target).is_none(), "{target:?}");
    }
}

#[tokio::test]
async fn tunnel_dispatch_replays_wrong_modes_and_plain_carriers() {
    for (request, fallback, rejected) in [
        (
            "GET /mask/session HTTP/1.1\r\nX-Sudoku-Tunnel: poll\r\n\r\nbody",
            true,
            true,
        ),
        (
            "GET /mask/ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nframe",
            true,
            true,
        ),
        (
            "GET /mask/session HTTP/1.1\r\nX-Sudoku-Tunnel: custom\r\n\r\nbody",
            false,
            true,
        ),
        (
            "GET /mask/session HTTP/1.1\r\nHost: cover.test\r\n\r\nbody",
            true,
            false,
        ),
        ("raw carrier payload", true, false),
    ] {
        let server = TunnelServer::new(TunnelMode::Stream, "mask", fallback).unwrap();
        let (mut client, io) = tokio::io::duplex(4096);
        client.write_all(request.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        match server.accept(io, "", unused_early).await.unwrap() {
            TunnelAccept::PassThrough {
                mut stream,
                rejected: flagged,
            } => {
                assert_eq!(flagged, rejected);
                let mut replay = Vec::new();
                stream.read_to_end(&mut replay).await.unwrap();
                assert_eq!(replay, request.as_bytes());
            }
            TunnelAccept::Done if !fallback && rejected => {
                let mut response = String::new();
                client.read_to_string(&mut response).await.unwrap();
                assert_eq!(response, NOT_FOUND);
            }
            _ => panic!("unexpected tunnel route for {request:?}"),
        }
    }
}

async fn unused_early(_: Vec<u8>) -> io::Result<(Vec<u8>, ())> {
    panic!("unexpected early request")
}

#[tokio::test]
async fn invalid_utf8_in_the_mode_is_routed_as_an_explicit_rejection() {
    const REQUEST: &[u8] = b"GET /mask/session HTTP/1.1\r\nX-Sudoku-Tunnel: \xff\r\n\r\nbody";
    let server = TunnelServer::new(TunnelMode::Auto, "mask", true).unwrap();
    let (mut client, io) = tokio::io::duplex(4096);
    client.write_all(REQUEST).await.unwrap();
    client.shutdown().await.unwrap();
    let TunnelAccept::PassThrough {
        mut stream,
        rejected: true,
    } = server.accept(io, "", unused_early).await.unwrap()
    else {
        panic!("invalid mode was not rejected")
    };
    let mut replay = Vec::new();
    stream.read_to_end(&mut replay).await.unwrap();
    assert_eq!(replay, REQUEST);
}

#[tokio::test]
async fn auto_upgrades_websocket_over_an_explicit_split_header() {
    let server = TunnelServer::new(TunnelMode::Auto, "/mask/", true).unwrap();
    let (mut client, io) = tokio::io::duplex(4096);
    client
        .write_all(
            format!("GET /mask/ws HTTP/1.1\r\nX-Sudoku-Tunnel: poll\r\n{VALID_UPGRADE}\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let accepted = server.accept(io, "", unused_early).await.unwrap();
    assert!(matches!(
        accepted,
        TunnelAccept::Upgraded { early: None, .. }
    ));
    drop(accepted);
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert_eq!(response, format!("{SWITCH}\r\n"));
}

#[tokio::test]
async fn split_client_and_auto_server_transfer_early_data_and_half_close() {
    use std::sync::Arc;

    use super::split_client::{SplitClient, SplitDial, SplitDialed};

    let server = Arc::new(TunnelServer::new(TunnelMode::Auto, "/mask/", true).unwrap());
    let (finished, mut finished_rx) = tokio::sync::mpsc::unbounded_channel();
    let dial: SplitDial = Arc::new(move || {
        let server = server.clone();
        let finished = finished.clone();
        Box::pin(async move {
            let (client, io) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let accepted = server
                    .accept(io, "", |early| async move {
                        assert_eq!(early, b"client early");
                        Ok((b"server early".to_vec(), ()))
                    })
                    .await
                    .unwrap();
                if let TunnelAccept::Upgraded { mut stream, early } = accepted {
                    assert_eq!(early, Some(()));
                    let mut payload = [0u8; 12_000];
                    stream.read_exact(&mut payload).await.unwrap();
                    assert_eq!(payload, [0x55; 12_000]);
                    stream.write_all(b"response").await.unwrap();
                    stream.shutdown().await.unwrap();
                    assert_eq!(stream.read(&mut [0u8; 1]).await.unwrap(), 0);
                    finished.send(()).unwrap();
                }
            });
            Ok(SplitDialed {
                stream: Box::new(client),
                peer: None,
                http2: false,
            })
        })
    });
    let client = SplitClient::new("example.test:80", false, dial).unwrap();
    for mode in [SplitMode::Stream, SplitMode::Poll] {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut session = client
                .connect(mode, "/mask/", b"client early")
                .await
                .unwrap();
            assert_eq!(session.early, b"server early");
            session.stream.write_all(&[0x55; 12_000]).await.unwrap();
            session.ready.wait().await.unwrap();
            session.stream.shutdown().await.unwrap();
            let mut response = Vec::new();
            session.stream.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"response");
            assert_eq!(finished_rx.recv().await, Some(()));
        })
        .await
        .unwrap();
    }
}

#[test]
fn matches_the_pinned_websocket_auth_vector() {
    assert_eq!(
        auth::token(TEST_SEED, FIXED_TIMESTAMP).as_deref(),
        Some(PINNED_TOKEN)
    );
    assert!(auth::token("   ", FIXED_TIMESTAMP).is_none());
    assert!(auth::verify("", "bad token", FIXED_TIMESTAMP));
    assert!(!auth::verify("another key", PINNED_TOKEN, FIXED_TIMESTAMP));
    for (offset, valid) in [(-61, false), (-60, true), (60, true), (61, false)] {
        assert_eq!(
            auth::verify(TEST_SEED, PINNED_TOKEN, FIXED_TIMESTAMP + offset),
            valid
        );
    }
    assert!(auth::verify(
        TEST_SEED,
        &format!(" bEaReR   {PINNED_TOKEN}"),
        FIXED_TIMESTAMP
    ));
    assert!(!auth::verify(
        TEST_SEED,
        &format!("Bearer\t{PINNED_TOKEN}"),
        FIXED_TIMESTAMP
    ));
    assert_eq!(auth::decode_base64("eB").unwrap(), b"x");
}

struct Tape<'a> {
    read: &'a [u8],
    written: &'a mut Vec<u8>,
}

impl AsyncRead for Tape<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = self.read.len().min(buf.remaining());
        buf.put_slice(&self.read[..count]);
        self.read = &self.read[count..];
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tape<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn replays_the_pinned_non_tunnel_and_rejected_requests() {
    let bad_auth =
        format!("GET /mask/ws HTTP/1.1\r\n{VALID_UPGRADE}Authorization: bad\r\n\r\nframe-raw");
    for (request, fallback, rejected) in [
        ("raw carrier payload", true, false),
        ("GE", true, false),
        ("GET /invalid\r\nHost: example\r\n\r\nbody", false, false),
        (
            "GET /website HTTP/1.1\r\nHost: example\r\n\r\nbody",
            false,
            false,
        ),
        (
            "GET /website HTTP/1.1\r\nX-Sudoku-Tunnel: future\r\n\r\nbody",
            true,
            true,
        ),
        (&bad_auth, true, true),
    ] {
        let mut written = Vec::new();
        let tape = Tape {
            read: request.as_bytes(),
            written: &mut written,
        };
        let result = accept_websocket(tape, "mask", TEST_SEED, fallback, |_| async {
            panic!("pass-through cannot prepare early data");
            #[allow(unreachable_code)]
            Ok((Vec::new(), ()))
        })
        .await
        .unwrap();
        let WebSocketAccept::PassThrough {
            mut stream,
            rejected: flag,
        } = result
        else {
            panic!("expected pass-through for {request:?}");
        };
        assert_eq!(flag, rejected);
        let mut replay = Vec::new();
        stream.read_to_end(&mut replay).await.unwrap();
        assert_eq!(replay, request.as_bytes());
        drop(stream);
        assert!(written.is_empty());
    }
}

async fn check_upgrade(request: &str, fallback: bool, wanted: &str, startup: Option<&[u8]>) {
    let mut written = Vec::new();
    let tape = Tape {
        read: request.as_bytes(),
        written: &mut written,
    };
    let result = accept_websocket(tape, " /mask/ ", TEST_SEED, fallback, |payload| async {
        if payload == b"client setup" {
            Ok((b"server setup".to_vec(), payload))
        } else {
            Err(invalid_http("early setup rejected"))
        }
    })
    .await
    .unwrap();
    match result {
        WebSocketAccept::Upgraded { early, .. } => {
            assert!(
                wanted.starts_with("HTTP/1.1 101 "),
                "unexpected upgrade for {request:?}"
            );
            assert_eq!(early.as_deref(), startup);
        }
        WebSocketAccept::Done => assert!(
            !wanted.starts_with("HTTP/1.1 101 "),
            "unexpected rejection for {request:?}"
        ),
        WebSocketAccept::PassThrough { .. } => panic!("unexpected replay for {request:?}"),
    }
    assert_eq!(written, wanted.as_bytes(), "{request:?}");
}

#[tokio::test]
async fn matches_pinned_upgrade_auth_early_data_and_http_statuses() {
    let token = auth::token(TEST_SEED, auth::now()).unwrap();
    let bearer = format!("Authorization: Bearer {token}\r\n");
    let accepted = format!("{SWITCH}\r\n");
    let prepared = format!("{SWITCH}X-Sudoku-Early: c2VydmVyIHNldHVw\r\n\r\n");
    let valid = format!("{VALID_UPGRADE}{bearer}");
    for (first, headers, expected, startup) in [
        (
            "GET /mask/ws?auth=bad&ed=Y2xpZW50IHNldHVw HTTP/1.1".to_owned(),
            valid.clone(),
            prepared.as_str(),
            Some(b"client setup".as_slice()),
        ),
        (
            format!("GET /mask/ws?auth={token} HTTP/1.1"),
            VALID_UPGRADE.to_owned(),
            accepted.as_str(),
            None,
        ),
        (
            format!("GET /mask/ws?auth={token} HTTP/1.1"),
            format!("{VALID_UPGRADE}Authorization: bad\r\n"),
            NOT_FOUND,
            None,
        ),
        (
            "GET /mask/ws HTTP/1.1".to_owned(),
            format!("{valid}AUTHORIZATION: bad\r\n"),
            accepted.as_str(),
            None,
        ),
        (
            format!("GET /mask/ws?ed=%XX&auth={token} HTTP/1.1"),
            VALID_UPGRADE.to_owned(),
            accepted.as_str(),
            None,
        ),
        (
            "GET /mask/ws?ed=x! HTTP/1.1".to_owned(),
            valid.clone(),
            BAD_REQUEST,
            None,
        ),
        (
            "GET /mask/ws?ed=cmVqZWN0 HTTP/1.1".to_owned(),
            valid.clone(),
            NOT_FOUND,
            None,
        ),
        (
            "GET /mask/ws/ HTTP/1.1".to_owned(),
            valid.clone(),
            NOT_FOUND,
            None,
        ),
        (
            "GET /mask/%77s HTTP/1.1".to_owned(),
            valid.clone(),
            accepted.as_str(),
            None,
        ),
        (
            "GET http://example.test/mask/ws HTTP/1.1".to_owned(),
            valid.clone(),
            accepted.as_str(),
            None,
        ),
        (
            "GET /mask/%XX HTTP/1.1".to_owned(),
            valid.clone(),
            BAD_REQUEST,
            None,
        ),
        (
            "POST /mask/ws HTTP/1.1".to_owned(),
            valid.clone(),
            BAD_REQUEST,
            None,
        ),
        (
            "GET /mask/ws HTTP/1.1".to_owned(),
            format!("X-Sudoku-Tunnel: ws\r\n{bearer}"),
            BAD_REQUEST,
            None,
        ),
        (
            "GET /website HTTP/1.1".to_owned(),
            "X-Sudoku-Tunnel: future\r\n".to_owned(),
            NOT_FOUND,
            None,
        ),
    ] {
        check_upgrade(
            &format!("{first}\r\n{headers}\r\n"),
            false,
            expected,
            startup,
        )
        .await;
    }
}

#[tokio::test]
async fn matches_the_pinned_rfc_upgrade_replies_even_with_fallback() {
    let token = auth::token(TEST_SEED, auth::now()).unwrap();
    let headers = format!("{VALID_UPGRADE}Authorization: Bearer {token}\r\n");
    for (protocol, headers, expected) in [
        (
            "HTTP/1.1",
            headers.replace("Version: 13", "Version: 12"),
            concat!(
                "HTTP/1.1 426 Upgrade Required\r\nContent-Type: text/plain; charset=utf-8\r\n",
                "Sec-WebSocket-Version: 13\r\nContent-Length: 51\r\n\r\n",
                "handshake error: bad \"Sec-WebSocket-Version\" header"
            ),
        ),
        (
            "HTTP/1.1",
            headers.replace("Sec-WebSocket-Version: 13\r\n", ""),
            concat!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 51\r\n\r\n",
                "handshake error: bad \"Sec-WebSocket-Version\" header"
            ),
        ),
        (
            "HTTP/1.1",
            headers.replace("Host: [2001:db8::1]:8443\r\n", ""),
            concat!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 34\r\n\r\n",
                "handshake error: bad \"Host\" header"
            ),
        ),
        (
            "HTTP/1.1",
            headers.replace("dGhlIHNhbXBsZSBub25jZQ==", "!!!!!!!!!!!!!!!!!!!!!!!!"),
            concat!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n",
                "Sec-WebSocket-Accept: Ek+DIhBdl2dzD4vZ/hh8z7+W+/E=\r\n\r\n"
            ),
        ),
        (
            "HTTP/1.0",
            headers.clone(),
            concat!(
                "HTTP/1.1 505 HTTP Version Not Supported\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 42\r\n\r\n",
                "handshake error: bad HTTP protocol version"
            ),
        ),
        (
            "HTTP/1.1",
            format!("{headers}unparseable\r\n"),
            concat!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 22\r\n\r\n",
                "malformed HTTP request"
            ),
        ),
    ] {
        check_upgrade(
            &format!("GET /mask/ws {protocol}\r\n{headers}\r\n"),
            true,
            expected,
            None,
        )
        .await;
    }
}

#[tokio::test]
async fn websocket_client_sends_verified_early_data_and_keeps_immediate_frames() {
    let (client, mut server) = tokio::io::duplex(2048);
    let client = async {
        let (mut stream, early) = connect_websocket(
            client,
            "[2001:db8::1]:8443",
            " //mask// ",
            TEST_SEED,
            b"client setup",
        )
        .await
        .unwrap();
        assert_eq!(early.as_deref(), Some(b"server setup".as_slice()));
        stream.shutdown().await.unwrap();
        let mut data = [0u8; 8];
        stream.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"response");
    };
    let server = async {
        let mut head = Head::default();
        let end = head.request(&mut server).await.unwrap().unwrap();
        let request = Request::parse(&head.bytes[..end]).unwrap();
        assert_eq!(request.method, b"GET");
        assert_eq!(request.protocol, b"HTTP/1.1");
        for (field, value) in [
            ("Host", "[2001:db8::1]:8443"),
            ("X-Sudoku-Tunnel", "ws"),
            ("X-Sudoku-Version", "1"),
            ("Cache-Control", "no-cache"),
            ("Pragma", "no-cache"),
        ] {
            assert_eq!(request.field(field), value);
        }
        assert!(!request.field("Accept-Language").is_empty());
        assert!(!request.field("User-Agent").is_empty());
        assert_eq!(
            STANDARD
                .decode(request.field("Sec-WebSocket-Key").as_bytes())
                .unwrap()
                .len(),
            16
        );
        let (path, query) = target_parts(request.target).unwrap();
        assert_eq!(path, b"/mask/ws");
        assert!(query.starts_with(b"auth="));
        let token = query_value(query, "auth");
        assert_eq!(request.field("Authorization"), format!("Bearer {token}"));
        assert!(auth::verify(TEST_SEED, &token, auth::now()));
        assert_eq!(
            auth::decode_base64(&query_value(query, "ed")).unwrap(),
            b"client setup"
        );

        let accept = compute_ws_accept(&request.field("Sec-WebSocket-Key"));
        let mut response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\nX-Sudoku-Early: c2VydmVyIHNldHVw\r\n\r\n"
        )
        .into_bytes();
        response.extend_from_slice(b"\x82\x08response");
        server.write_all(&response).await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_discards_the_pre_101_frame_already_read_by_the_go_upgrader() {
    let request = format!("GET /mask/ws HTTP/1.1\r\n{VALID_UPGRADE}\r\n");
    let mut wire = request.into_bytes();
    let mask = [1u8, 2, 3, 4];
    wire.extend([0x82, 0x8a]);
    wire.extend(mask);
    wire.extend(
        b"prefetched"
            .iter()
            .enumerate()
            .map(|(i, byte)| byte ^ mask[i % 4]),
    );
    let mut written = Vec::new();
    let result = accept_websocket(
        Tape {
            read: &wire,
            written: &mut written,
        },
        "mask",
        "",
        false,
        |_| async { Err::<(Vec<u8>, ()), _>(invalid_http("unexpected early request")) },
    )
    .await
    .unwrap();
    let WebSocketAccept::Upgraded {
        mut stream,
        early: None,
    } = result
    else {
        panic!("expected upgraded stream");
    };
    let mut data = Vec::new();
    stream.read_to_end(&mut data).await.unwrap();
    assert!(data.is_empty());
    drop(stream);
    assert_eq!(written, format!("{SWITCH}\r\n").as_bytes());
}

#[tokio::test]
async fn malformed_http_replays_line_overflow_and_partial_eof() {
    let overlong = format!(
        "GET /website HTTP/1.1\r\nX: {}\r\n\r\nbody",
        "z".repeat(4096)
    );
    for wire in [overlong.as_bytes(), b"GET /website HTTP/1.1\r\nX: partial"] {
        let mut written = Vec::new();
        let result = accept_websocket(
            Tape {
                read: wire,
                written: &mut written,
            },
            "mask",
            TEST_SEED,
            true,
            |_| async { Err::<(Vec<u8>, ()), _>(invalid_http("unexpected early request")) },
        )
        .await
        .unwrap();
        let WebSocketAccept::PassThrough {
            mut stream,
            rejected: false,
        } = result
        else {
            panic!("expected malformed HTTP replay");
        };
        let mut replay = Vec::new();
        stream.read_to_end(&mut replay).await.unwrap();
        assert_eq!(replay, wire);
        drop(stream);
        assert!(written.is_empty());
    }
}

#[tokio::test]
async fn client_rejects_malformed_upgrades_and_accepts_absent_early_readiness() {
    let nonce = "dGhlIHNhbXBsZSBub25jZQ==";
    for (wire, expect_early, error) in [
        (format!("{SWITCH}\r\n"), true, None),
        (format!("{SWITCH}X-Sudoku-Early: bad!\r\n\r\n"), false, None),
        (
            format!("{SWITCH}X-Sudoku-Early: bad!\r\n\r\n"),
            true,
            Some("illegal base64 data at input byte 3"),
        ),
        (
            SWITCH.replace("Upgrade: websocket\r\n", "") + "\r\n",
            false,
            Some("handshake error: bad \"Upgrade\" header"),
        ),
        (
            SWITCH.replace("Connection: Upgrade", "Connection: keep-alive, Upgrade") + "\r\n",
            false,
            Some("handshake error: bad \"Connection\" header"),
        ),
        (
            SWITCH.replace("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "bad") + "\r\n",
            false,
            Some("handshake error: bad \"Sec-WebSocket-Accept\" header"),
        ),
        (
            format!("{SWITCH}Sec-WebSocket-Protocol: unexpected\r\n\r\n"),
            false,
            Some("unexpected protocol in \"Sec-WebSocket-Protocol\" header"),
        ),
        (
            format!("{SWITCH}Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"),
            false,
            Some("unexpected extensions in \"Sec-WebSocket-Protocol\" header"),
        ),
        (
            format!("{SWITCH}no-colon\r\n\r\n"),
            false,
            Some("malformed HTTP response"),
        ),
        (
            SWITCH.replace("HTTP/1.1", "HTTP/1.0") + "\r\n",
            false,
            Some("handshake error: bad HTTP protocol version"),
        ),
        (
            "HTTP/1.1 404 Not Found\r\n".to_owned(),
            false,
            Some("unexpected HTTP response status: 404"),
        ),
    ] {
        let mut head = Head::default();
        let result =
            read_upgrade_response(&mut wire.as_bytes(), &mut head, nonce, expect_early).await;
        if let Some(error) = error {
            assert_eq!(result.unwrap_err().to_string(), error, "{wire:?}");
        } else {
            assert_eq!(result.unwrap(), None, "{wire:?}");
        }
    }
}
