use std::sync::Arc;

use http::Method;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

#[test]
fn ranges_parse_like_the_reference() {
    assert_eq!(
        Range::parse("", "100-1000"),
        Ok(Range {
            min: 100,
            max: 1000
        })
    );
    assert_eq!(Range::parse(" 7 ", "0"), Ok(Range::fixed(7)));
    assert_eq!(Range::parse("3 - 9", "0"), Ok(Range { min: 3, max: 9 }));
    assert_eq!(
        Range::parse("abc", "0"),
        Err("strconv.Atoi: parsing \"abc\": invalid syntax".to_owned())
    );
    assert_eq!(
        Range::parse("9-3", "0"),
        Err("invalid range: 9-3".to_owned())
    );
    assert_eq!(
        Range::parse("1-2-3", "0"),
        Err("invalid range: 1-2-3".to_owned())
    );
    assert_eq!(
        Range::parse("-5", "0"),
        Err("strconv.Atoi: parsing \"\": invalid syntax".to_owned())
    );
    let config = Config {
        sc_max_each_post_bytes: "0".to_owned(),
        ..Config::default()
    };
    assert_eq!(
        config.sc_max_each_post_bytes(),
        Err("invalid sc-max-each-post-bytes: must be greater than zero".to_owned())
    );
}

#[test]
fn modes_resolve_auto_from_reality_and_download_settings() {
    let mut config = Config::default();
    assert_eq!(config.effective_mode(false), "packet-up");
    assert_eq!(config.effective_mode(true), "stream-one");
    config.download = Some(Box::default());
    assert_eq!(config.effective_mode(true), "stream-up");
    config.mode = "stream-one".to_owned();
    assert_eq!(config.effective_mode(false), "stream-one");
    config.mode = "bogus".to_owned();
    assert_eq!(
        Client::new(config, false).err(),
        Some("xhttp mode bogus is not implemented yet".to_owned())
    );
}

#[test]
fn session_tables_need_enough_room() {
    let table = |table: &str, length: &str| Config {
        session_table: table.to_owned(),
        session_length: length.to_owned(),
        ..Config::default()
    };
    assert!(matches!(table("", "").session_ids(), Ok(SessionIds::Hex)));
    assert_eq!(table("", "").session_ids().unwrap().generate().len(), 32);
    assert_eq!(
        table("uuid", "").session_ids().unwrap().generate().len(),
        36
    );
    let id = table("number", "12").session_ids().unwrap().generate();
    assert_eq!(id.len(), 12);
    assert!(id.bytes().all(|byte| byte.is_ascii_digit()));
    assert_eq!(
        table("hex", "1-3").session_ids().err(),
        Some("session-table or session-length is too small".to_owned())
    );
    assert_eq!(
        table("ab", "0-40").session_ids().err(),
        Some("session-length must be greater than 0".to_owned())
    );
    assert_eq!(
        table("äöüabcdefghijklmnop", "16").session_ids().err(),
        Some("session-table must contain only ASCII characters".to_owned())
    );
}

#[test]
fn stream_requests_carry_referer_padding_and_session_path() {
    let config = Config {
        host: "example.com".to_owned(),
        path: "vless".to_owned(),
        ..Config::default()
    };
    assert_eq!(config.normalized_path(), "/vless/");
    let request = config.stream_request(Method::POST, "abc", true).unwrap();
    assert_eq!(request.path, "/vless/abc");
    assert_eq!(request.headers["content-type"], "application/grpc");
    let referer = request.headers["referer"].to_str().unwrap();
    let padding = referer
        .strip_prefix("https://example.com/vless/?x_padding=")
        .unwrap();
    assert!((100..=1000).contains(&padding.len()));
    assert!(padding.bytes().all(|byte| byte == b'X'));
    assert_eq!(request.headers["sec-fetch-mode"], "cors");

    let (packet, body) = config.packet_request("abc", 7, b"data").unwrap();
    assert_eq!(packet.path, "/vless/abc/7");
    assert_eq!(body.as_deref(), Some(&b"data"[..]));
    assert!(!packet.headers.contains_key("content-type"));
}

#[test]
fn requests_ask_for_gzip_unless_they_chose_an_encoding() {
    let config = Config {
        host: "example.com".to_owned(),
        ..Config::default()
    };
    let template = config.stream_request(Method::GET, "s", false).unwrap();
    let request = client::build_request(template, client::RequestBody::Empty).unwrap();
    assert_eq!(request.headers()["accept-encoding"], "gzip");

    let mut config = config;
    config
        .headers
        .push(("Accept-Encoding".to_owned(), "br".to_owned()));
    let template = config.stream_request(Method::GET, "s", false).unwrap();
    let request = client::build_request(template, client::RequestBody::Empty).unwrap();
    assert_eq!(request.headers()["accept-encoding"], "br");
}

#[test]
fn meta_and_payload_can_ride_in_queries_headers_and_cookies() {
    let config = Config {
        host: "example.com".to_owned(),
        path: "/x".to_owned(),
        session_placement: PLACEMENT_QUERY.to_owned(),
        seq_placement: PLACEMENT_HEADER.to_owned(),
        uplink_data_placement: PLACEMENT_COOKIE.to_owned(),
        uplink_data_key: "d".to_owned(),
        x_padding_obfs_mode: true,
        x_padding_placement: PLACEMENT_COOKIE.to_owned(),
        x_padding_key: "pad".to_owned(),
        x_padding_bytes: "8".to_owned(),
        ..Config::default()
    };
    assert_eq!(config.normalized_path(), "/x");
    let (request, body) = config.packet_request("sid", 3, b"\xff\xfe").unwrap();
    assert!(body.is_none());
    assert_eq!(request.path_and_query(), "/x?x_session=sid");
    assert_eq!(request.headers["x-seq"], "3");
    assert_eq!(request.headers["cookie"], "d_0=__4; pad=XXXXXXXX");
}

#[test]
fn tokenish_padding_stays_within_tolerance() {
    for target in [1, 16, 100, 500, 1000] {
        let value = generate_padding("tokenish", target);
        let length = huffman_encoded_len(&value) as i64;
        assert!((length - target).abs() <= 2, "{target}: {length}");
        assert!(padding::padding_is_valid(
            &value, target, target, "tokenish"
        ));
    }
    assert_eq!(huffman_encoded_len("XXXX"), 4);
    assert!(!padding::padding_is_valid("", 0, 10, ""));
}

#[tokio::test(start_paused = true)]
async fn http1_idle_deadline_ends_after_four_bytes_of_the_next_request() {
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use std::time::Duration;

    let (mut client, server) = tokio::io::duplex(4096);
    let http = Server::new(Config::default()).unwrap().http1_builder();
    let task = tokio::spawn(http.serve_connection(
        TokioIo::new(server),
        service_fn(|_| async {
            Ok::<_, Infallible>(http::Response::new(
                http_body_util::Empty::<bytes::Bytes>::new(),
            ))
        }),
    ));
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    for cut in [18, 4] {
        client.write_all(&request[..cut]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(32)).await;
        client.write_all(&request[cut..]).await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(client.read_u8().await.unwrap());
        }
        assert!(header.starts_with(b"HTTP/1.1 200 "));
    }
    client.write_all(&request[..3]).await.unwrap();
    let start = tokio::time::Instant::now();
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert!(task.await.unwrap().unwrap_err().is_timeout());
}

async fn echo_server(config: Config) -> (std::net::SocketAddr, Server) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = Server::new(config).unwrap();
    let serving = server.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let server = serving.clone();
            tokio::spawn(async move {
                let _ = server
                    .serve(stream, |stream| async move {
                        let (mut reader, mut writer) = tokio::io::split(stream);
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                        let _ = writer.shutdown().await;
                    })
                    .await;
            });
        }
    });
    (address, server)
}

fn tcp_dial(address: std::net::SocketAddr) -> DialFn {
    Arc::new(move || {
        Box::pin(async move {
            let stream = TcpStream::connect(address).await?;
            stream.set_nodelay(true)?;
            Ok(Dialed {
                io: Box::new(stream),
                peer: Some(address.ip()),
            })
        })
    })
}

async fn roundtrip(
    client: &Client,
    reuse: &ReuseSet,
    version: HttpVersion,
    address: std::net::SocketAddr,
    size: usize,
) {
    let make = || Transport::new(version, 0, tcp_dial(address));
    let mut stream = client.dial(reuse, &make, None).await.unwrap();
    assert_eq!(stream.peer(), Some(address.ip()));
    let payload: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let sent = payload.clone();
    let writing = tokio::spawn(async move {
        writer.write_all(&sent).await.unwrap();
        writer
    });
    let mut received = vec![0; size];
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        reader.read_exact(&mut received),
    )
    .await
    .expect("echo timed out")
    .unwrap();
    assert_eq!(received, payload);
    let writer = writing.await.unwrap();
    stream = reader.unsplit(writer);
    drop(stream);
}

#[tokio::test]
async fn every_mode_echoes_over_http1_and_http2() {
    for mode in ["stream-one", "stream-up", "packet-up"] {
        for version in [HttpVersion::Http2, HttpVersion::Http1] {
            let server_config = Config {
                path: "/echo".to_owned(),
                host: "example.com".to_owned(),
                ..Config::default()
            };
            let (address, _server) = echo_server(server_config).await;
            let client = Client::new(
                Config {
                    path: "/echo".to_owned(),
                    host: "example.com".to_owned(),
                    mode: mode.to_owned(),
                    ..Config::default()
                },
                false,
            )
            .unwrap();
            let reuse = client.reuse_set();
            roundtrip(&client, &reuse, version, address, 16).await;
            roundtrip(&client, &reuse, version, address, 3 * 1024 * 1024 + 17).await;
        }
    }
}

#[tokio::test]
async fn stream_up_first_write_reports_a_pending_upload_dial_failure() {
    let config = Config {
        mode: "stream-up".to_owned(),
        host: "localhost".to_owned(),
        ..Config::default()
    };
    let (address, _server) = echo_server(config.clone()).await;
    let client = Client::new(config, false).unwrap();
    let fail_upload = Arc::new(tokio::sync::Notify::new());
    let rejected = fail_upload.clone();
    let upload_dial: DialQuicFn = Arc::new(move || {
        let rejected = rejected.clone();
        Box::pin(async move {
            rejected.notified().await;
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "upload refused",
            ))
        })
    });
    let upload = || Transport::http3(upload_dial.clone());
    let download = || Transport::new(HttpVersion::Http2, 0, tcp_dial(address));
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut stream = client
            .dial(&client.reuse_set(), &upload, Some(&download))
            .await
            .unwrap();
        let mut writing = std::pin::pin!(stream.write_all(b"first upload"));
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(writing.as_mut().poll(cx).is_pending())
            })
            .await
        );
        fail_upload.notify_one();
        let error = writing.await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_eq!(error.to_string(), "upload refused");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dial_waits_for_current_request_and_cancels_a_pending_connection() {
    let config = Config {
        path: "/cancel".to_owned(),
        host: "localhost".to_owned(),
        mode: "stream-one".to_owned(),
        ..Config::default()
    };
    let (address, _server) = echo_server(config.clone()).await;
    let dial = tcp_dial(address);
    let attempts = std::sync::atomic::AtomicUsize::new(0);
    let (pending_started, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (pending_dropped, mut dropped) = tokio::sync::mpsc::channel(1);
    let transport = Transport::new(
        HttpVersion::Http1,
        0,
        Arc::new(move || {
            if attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                return dial();
            }
            let pending_started = pending_started.clone();
            let pending_dropped = pending_dropped.clone();
            Box::pin(async move {
                struct NotifyDrop(tokio::sync::mpsc::Sender<()>);

                impl Drop for NotifyDrop {
                    fn drop(&mut self) {
                        let _ = self.0.try_send(());
                    }
                }

                let _pending = NotifyDrop(pending_dropped);
                pending_started.send(()).unwrap();
                std::future::pending().await
            })
        }),
    );
    let client = Client::new(config, false).unwrap();
    let reuse = client.reuse_set();
    let make = || transport.clone();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut first = client.dial(&reuse, &make, None).await.unwrap();
        assert_eq!(first.peer(), Some(address.ip()));
        first.write_all(b"before").await.unwrap();
        let mut echo = [0; 6];
        first.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"before");

        {
            let mut second = std::pin::pin!(client.dial(&reuse, &make, None));
            tokio::select! {
                () = async { assert_eq!(started.recv().await, Some(())); } => {}
                _ = &mut second => panic!("new request returned before its connection"),
            }
            std::future::poll_fn(|cx| {
                use std::future::Future as _;
                assert!(second.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        assert_eq!(dropped.recv().await, Some(()));
        first.write_all(b"after!").await.unwrap();
        first.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"after!");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reused_transports_share_connections() {
    let (address, _server) = echo_server(Config {
        path: "/r".to_owned(),
        ..Config::default()
    })
    .await;
    let client = Client::new(
        Config {
            path: "/r".to_owned(),
            host: "localhost".to_owned(),
            mode: "stream-up".to_owned(),
            reuse: Some(ReuseConfig {
                max_concurrency: "16-32".to_owned(),
                h_max_request_times: "600-900".to_owned(),
                h_max_reusable_secs: "1800-3000".to_owned(),
                ..ReuseConfig::default()
            }),
            ..Config::default()
        },
        false,
    )
    .unwrap();
    let reuse = client.reuse_set();
    for _ in 0..3 {
        roundtrip(&client, &reuse, HttpVersion::Http2, address, 1024).await;
    }
    assert_eq!(reuse.upload.as_ref().unwrap().entry_count(), 1);
}

#[tokio::test]
async fn wrong_paths_and_missing_padding_are_rejected() {
    let (address, _server) = echo_server(Config {
        path: "/ok".to_owned(),
        host: "example.com".to_owned(),
        ..Config::default()
    })
    .await;
    let client = Client::new(
        Config {
            path: "/wrong".to_owned(),
            host: "example.com".to_owned(),
            mode: "stream-one".to_owned(),
            ..Config::default()
        },
        false,
    )
    .unwrap();
    let make = || Transport::new(HttpVersion::Http2, 0, tcp_dial(address));
    let mut stream = client.dial(&client.reuse_set(), &make, None).await.unwrap();
    let mut buffer = [0; 1];
    let error = stream.read(&mut buffer).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "xhttp stream-one bad status: 404 Not Found"
    );

    let mut raw = TcpStream::connect(address).await.unwrap();
    raw.write_all(
        b"POST /ok/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    raw.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 400 Bad Request"),
        "{response}"
    );
    assert!(response.ends_with("invalid xpadding\n"), "{response}");
}

fn obfuscated(path: &str, mode: &str) -> Config {
    Config {
        path: path.to_owned(),
        mode: mode.to_owned(),
        x_padding_obfs_mode: true,
        x_padding_key: "pad".to_owned(),
        x_padding_header: "X-Pad".to_owned(),
        x_padding_placement: PLACEMENT_COOKIE.to_owned(),
        x_padding_method: "tokenish".to_owned(),
        x_padding_bytes: "16-64".to_owned(),
        session_placement: PLACEMENT_HEADER.to_owned(),
        session_key: "X-Sid".to_owned(),
        seq_placement: PLACEMENT_QUERY.to_owned(),
        seq_key: "n".to_owned(),
        uplink_data_placement: PLACEMENT_HEADER.to_owned(),
        uplink_data_key: "X-Data".to_owned(),
        uplink_chunk_size: "64-128".to_owned(),
        ..Config::default()
    }
}

#[tokio::test]
async fn obfuscated_placements_echo() {
    let (address, _server) = echo_server(obfuscated("/xo", "")).await;
    for mode in ["packet-up", "stream-up"] {
        let mut config = obfuscated("/xo", mode);
        config.host = "localhost".to_owned();
        let client = Client::new(config, false).unwrap();
        let reuse = client.reuse_set();
        roundtrip(&client, &reuse, HttpVersion::Http2, address, 20).await;
        roundtrip(&client, &reuse, HttpVersion::Http1, address, 70_000).await;
    }
}

/// An HTTP/3 server that answers every request with 200 and echoes its body.
async fn http3_echo_server() -> (std::net::SocketAddr, Vec<u8>, tokio::task::JoinHandle<()>) {
    use quinn_jls::crypto::rustls::{QuicServerConfig, mihomo_quic_provider};
    use quinn_jls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    use crate::hysteria2::http3::Http3Connection;

    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        generated.signing_key.serialize_der(),
    ));
    let mut tls = quinn_jls::rustls::ServerConfig::builder_with_provider(mihomo_quic_provider())
        .with_protocol_versions(&[&quinn_jls::rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config =
        quinn_jls::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let endpoint = quinn_jls::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                let mut connection = h3::server::Connection::<_, bytes::Bytes>::new(
                    Http3Connection::new(connection),
                )
                .await
                .unwrap();
                while let Ok(Some(resolver)) = connection.accept().await {
                    tokio::spawn(async move {
                        let Ok((request, stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let (mut send, mut receive) = stream.split();
                        if request.method() == Method::CONNECT
                            && request.extensions().get::<h3::ext::Protocol>().is_none()
                            && (request.uri().scheme().is_some()
                                || request.uri().path_and_query().is_some())
                        {
                            let response = http::Response::builder()
                                .status(http::StatusCode::BAD_REQUEST)
                                .body(())
                                .unwrap();
                            send.send_response(response).await.unwrap();
                            let _ = send.finish().await;
                            return;
                        }
                        send.send_response(http::Response::new(())).await.unwrap();
                        while let Ok(Some(mut data)) = receive.recv_data().await {
                            use bytes::Buf as _;
                            let data = data.copy_to_bytes(data.remaining());
                            if send.send_data(data).await.is_err() {
                                return;
                            }
                        }
                        let _ = send.finish().await;
                    });
                }
            });
        }
    });
    (address, certificate.to_vec(), task)
}

fn quic_dial(
    address: std::net::SocketAddr,
    certificate: Vec<u8>,
    dials: Arc<std::sync::atomic::AtomicUsize>,
) -> DialQuicFn {
    use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};

    let mut roots = quinn_jls::rustls::RootCertStore::empty();
    roots.add(certificate.into()).unwrap();
    let mut tls = quinn_jls::rustls::ClientConfig::builder_with_provider(mihomo_quic_provider())
        .with_protocol_versions(&[&quinn_jls::rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config =
        quinn_jls::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    config.transport_config(Arc::new(quic_transport_config(0)));
    Arc::new(move || {
        let config = config.clone();
        dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            let endpoint = quinn_jls::Endpoint::client("127.0.0.1:0".parse().unwrap())?;
            let connection = endpoint
                .connect_with(config, address, "localhost")
                .map_err(std::io::Error::other)?
                .await
                .map_err(std::io::Error::other)?;
            Ok(QuicDialed {
                connection,
                endpoint,
                peer: Some(address.ip()),
            })
        })
    })
}

#[tokio::test]
async fn http3_standard_connect_tunnels_to_an_authority() {
    use bytes::{Buf, Bytes};

    use crate::hysteria2::http3::Http3Connection;

    let (address, certificate, server) = http3_echo_server().await;
    let dialed = quic_dial(address, certificate, Arc::default())()
        .await
        .unwrap();
    let (mut connection, mut client) =
        h3::client::new(Http3Connection::new(dialed.connection.clone()))
            .await
            .unwrap();
    let driver = tokio::spawn(async move { connection.wait_idle().await });
    let request = http::Request::builder()
        .method(Method::CONNECT)
        .uri("destination.test:443")
        .body(())
        .unwrap();
    let mut stream = client.send_request(request).await.unwrap();
    assert_eq!(stream.recv_response().await.unwrap().status(), 200);
    stream
        .send_data(Bytes::from_static(b"tunnel"))
        .await
        .unwrap();
    stream.finish().await.unwrap();
    let mut output = Vec::new();
    while let Some(mut data) = stream.recv_data().await.unwrap() {
        output.extend_from_slice(&data.copy_to_bytes(data.remaining()));
    }
    assert_eq!(output, b"tunnel");
    driver.abort();
    server.abort();
}

#[tokio::test]
async fn http3_streams_echo_and_reuse_one_quic_connection() {
    let (address, certificate, _server) = http3_echo_server().await;
    let dials = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let client = Client::new(
        Config {
            path: "/h3".to_owned(),
            host: "localhost".to_owned(),
            mode: "stream-one".to_owned(),
            reuse: Some(ReuseConfig {
                max_concurrency: "4".to_owned(),
                ..ReuseConfig::default()
            }),
            ..Config::default()
        },
        false,
    )
    .unwrap();
    let reuse = client.reuse_set();
    let make = || Transport::http3(quic_dial(address, certificate.clone(), dials.clone()));
    for size in [16, 3 * 1024 * 1024 + 17] {
        let stream = client.dial(&reuse, &make, None).await.unwrap();
        assert_eq!(stream.peer(), Some(address.ip()));
        let payload: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let sent = payload.clone();
        let writing = tokio::spawn(async move {
            writer.write_all(&sent).await.unwrap();
            writer
        });
        let mut received = vec![0; size];
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            reader.read_exact(&mut received),
        )
        .await
        .expect("echo timed out")
        .unwrap();
        assert_eq!(received, payload);
        drop(writing.await.unwrap());
    }
    assert_eq!(dials.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn retiring_the_http_transport_closes_active_http2_and_http3_carriers() {
    let config = Config {
        path: "/retire".to_owned(),
        host: "localhost".to_owned(),
        mode: "stream-one".to_owned(),
        ..Config::default()
    };
    let (tcp, _) = echo_server(config.clone()).await;
    let (quic, certificate, quic_server) = http3_echo_server().await;
    let client = Client::new(config, false).unwrap();
    for transport in [
        Transport::new(HttpVersion::Http1, 0, tcp_dial(tcp)),
        Transport::new(HttpVersion::Http2, 0, tcp_dial(tcp)),
        Transport::http3(quic_dial(quic, certificate, Arc::default())),
    ]
    .into_iter()
    .enumerate()
    {
        let (index, transport) = transport;
        let reuse = client.reuse_set();
        let mut stream = client
            .dial(&reuse, &|| transport.clone(), None)
            .await
            .unwrap();
        let mut echoed = [0; 1];
        stream.write_all(b"a").await.unwrap();
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"a");
        transport.close();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            if index == 0 {
                stream.write_all(b"b").await.unwrap();
                stream.read_exact(&mut echoed).await.unwrap();
                assert_eq!(&echoed, b"b");
            } else {
                assert!(!matches!(stream.read(&mut echoed).await, Ok(1)));
            }
        })
        .await
        .unwrap_or_else(|_| panic!("HTTP/{} carrier did not observe retirement", index + 1));
    }
    quic_server.abort();
}

#[tokio::test]
async fn closing_a_stream_ends_the_server_session_in_every_mode() {
    for mode in ["packet-up", "stream-up", "stream-one"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = Server::new(Config {
            path: "/close".to_owned(),
            ..Config::default()
        })
        .unwrap();
        let (ended, mut sessions_ended) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (server, ended) = (server.clone(), ended.clone());
                tokio::spawn(async move {
                    let _ = server
                        .serve(stream, move |stream| {
                            let ended = ended.clone();
                            async move {
                                let (mut reader, mut writer) = tokio::io::split(stream);
                                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                                let _ = ended.send(());
                            }
                        })
                        .await;
                });
            }
        });
        let client = Client::new(
            Config {
                path: "/close".to_owned(),
                host: "localhost".to_owned(),
                mode: mode.to_owned(),
                ..Config::default()
            },
            false,
        )
        .unwrap();
        let make = || Transport::new(HttpVersion::Http2, 0, tcp_dial(address));
        let mut stream = client.dial(&client.reuse_set(), &make, None).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        stream.shutdown().await.unwrap();
        let read =
            tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut echoed))
                .await
                .unwrap_or_else(|_| panic!("{mode} kept reading after the client closed"));
        assert_eq!(read.unwrap(), 0, "{mode}");
        tokio::time::timeout(std::time::Duration::from_secs(5), sessions_ended.recv())
            .await
            .unwrap_or_else(|_| panic!("{mode} session outlived the closed client"));
    }
}

#[tokio::test]
async fn h2_receive_window_emits_initial_window_size_setting() {
    const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    for (configured, expected) in [(0u32, 2u32 << 20), (8 << 20, 8 << 20), (16 << 20, 16 << 20)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut preface = [0u8; 24];
            stream.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, CLIENT_PREFACE);

            let mut header = [0u8; 9];
            stream.read_exact(&mut header).await.unwrap();
            let length =
                ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | (header[2] as usize);
            assert_eq!(header[3], 0x04, "expected HTTP/2 SETTINGS frame");
            let mut payload = vec![0u8; length];
            stream.read_exact(&mut payload).await.unwrap();
            let mut initial_window = None;
            for entry in payload.as_chunks::<6>().0 {
                let id = u16::from_be_bytes([entry[0], entry[1]]);
                let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
                if id == 0x04 {
                    initial_window = Some(value);
                }
            }
            initial_window
        });

        let client = Client::new(
            Config {
                path: "/win".to_owned(),
                host: "localhost".to_owned(),
                mode: "stream-one".to_owned(),
                max_receive_buffer_per_stream: configured,
                ..Config::default()
            },
            false,
        )
        .unwrap();
        let make = move || {
            Transport::with_h2_receive_window(HttpVersion::Http2, -1, configured, tcp_dial(address))
        };
        let reuse = client.reuse_set();
        let dial_task = tokio::spawn(async move {
            let _ = client.dial(&reuse, &make, None).await;
        });
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        dial_task.abort();
        assert_eq!(got, Some(expected), "configured window {configured}");
    }
}

#[tokio::test]
async fn reuse_manager_skips_expired_busy_entries() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for config in [
        ReuseConfig {
            max_concurrency: "16".to_owned(),
            h_max_reusable_secs: "1".to_owned(),
            ..ReuseConfig::default()
        },
        ReuseConfig {
            max_connections: "1".to_owned(),
            h_max_reusable_secs: "1".to_owned(),
            ..ReuseConfig::default()
        },
    ] {
        let manager = super::reuse::ReuseManager::new(&config).unwrap();
        let created = Arc::new(AtomicUsize::new(0));
        let make = || {
            created.fetch_add(1, Ordering::SeqCst);
            Transport::new(
                HttpVersion::Http2,
                -1,
                Arc::new(|| Box::pin(async { Err(std::io::Error::other("unused")) })),
            )
        };
        let lease1 = manager.get(&make);
        assert_eq!(created.load(Ordering::SeqCst), 1);

        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

        let lease2 = manager.get(&make);
        assert_eq!(
            created.load(Ordering::SeqCst),
            2,
            "expired busy entry should not be reused"
        );
        drop(lease1);
        drop(lease2);
    }
}
