use super::*;

use tokio::io::duplex;

#[tokio::test]
async fn http_connect_preserves_authority_and_sends_raw_basic_credentials_to_the_proxy() {
    let (client, mut proxy) = duplex(4096);
    let expected = b"CONNECT Cover.Fixture.test:00443 HTTP/1.1\r\n\
Host: Cover.Fixture.test:00443\r\n\
User-Agent: Go-http-client/1.1\r\n\
Proxy-Authorization: Basic dUB6OnA6/w==\r\n\r\n";
    let proxy = async {
        let mut wire = vec![0; expected.len()];
        proxy.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire, expected);
        proxy
            .write_all(b"HTTP/1.1 200 Tunnel ready\r\n\r\ndiscarded-read-ahead")
            .await
            .unwrap();
        let mut tunnel_bytes = [0; 4];
        proxy.read_exact(&mut tunnel_bytes).await.unwrap();
        assert_eq!(&tunnel_bytes, b"ping");
        proxy.write_all(b"pong").await.unwrap();
    };
    let client = async {
        let mut client = connect_http(
            client,
            "Cover.Fixture.test:00443",
            Some((b"u@z", b"p:\xff")),
        )
        .await
        .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    };
    tokio::join!(proxy, client);
}

#[tokio::test]
async fn http_connect_preserves_ipv6_zone_in_target_and_omits_it_in_host() {
    let (client, mut proxy) = duplex(4096);
    let proxy = async {
        let expected = b"CONNECT [fe80::1%eth0]:443 HTTP/1.1\r\n\
Host: [fe80::1]:443\r\n\
User-Agent: Go-http-client/1.1\r\n\r\n";
        let mut wire = vec![0; expected.len()];
        proxy.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire, expected);
        proxy.write_all(b"HTTP/1.0 200\r\n\r\n").await.unwrap();
    };
    let (result, ()) = tokio::join!(connect_http(client, "[fe80::1%eth0]:443", None), proxy);
    assert!(result.is_ok());
}

#[tokio::test]
async fn http_connect_keeps_the_raw_target_when_go_empties_host() {
    for (authority, host) in [
        ("edge<.fixture.test:443", ""),
        ("edge%.fixture.test:443", "edge%.fixture.test:443"),
    ] {
        let (client, mut proxy) = duplex(4096);
        let expected = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
        let exchange = async {
            let mut wire = vec![0; expected.len()];
            proxy.read_exact(&mut wire).await.unwrap();
            assert_eq!(wire, expected.as_bytes());
            proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        };
        let (result, ()) = tokio::join!(connect_http(client, authority, None), exchange);
        assert!(result.is_ok());
    }
}

#[tokio::test]
async fn http_connect_uses_the_first_status_and_requires_exactly_200() {
    for (response, error) in [
        (
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n".as_slice(),
            "Continue",
        ),
        (
            b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\r\n".as_slice(),
            "Early Hints",
        ),
        (
            b"HTTP/1.1 201 Not a tunnel\r\n\r\n".as_slice(),
            "Not a tunnel",
        ),
        (
            b"HTTP/1.1 407 Proxy credentials rejected\r\n\r\n".as_slice(),
            "Proxy credentials rejected",
        ),
        (b"HTTP/1.1 502\r\n\r\n".as_slice(), "unknown status code"),
    ] {
        let (client, mut proxy) = duplex(1024);
        proxy.write_all(response).await.unwrap();
        assert_eq!(
            connect_http(client, "cover.fixture.test:443", None)
                .await
                .unwrap_err()
                .to_string(),
            error,
        );
    }
}

#[tokio::test]
async fn http_connect_rejects_a_200_with_invalid_framing() {
    for header in [
        "Content-Length: NaN\r\n",
        "Content-Length: 0\r\nContent-Length: 1\r\n",
        "Transfer-Encoding: gzip\r\n",
        "Transfer-Encoding: chunked\r\nTrailer: Content-Length\r\n",
        "Invalid Field: value\r\n",
    ] {
        let (client, mut proxy) = duplex(1024);
        proxy
            .write_all(format!("HTTP/1.1 200 OK\r\n{header}\r\n").as_bytes())
            .await
            .unwrap();
        let result = connect_http(client, "cover.fixture.test:443", None).await;
        assert_eq!(
            result.unwrap_err().kind(),
            io::ErrorKind::InvalidData,
            "{header}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn http_connect_cannot_wait_forever_for_a_proxy_response() {
    let (client, _proxy) = duplex(1024);
    let start = tokio::time::Instant::now();
    let result = connect_http(client, "cover.fixture.test:443", None).await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), CONNECT_TIMEOUT);
}

#[tokio::test]
async fn socks_connect_offers_no_auth_then_credentials_and_uses_the_logical_dns_name() {
    let (client, mut proxy) = duplex(1024);
    let proxy = async {
        let mut methods = [0; 4];
        proxy.read_exact(&mut methods).await.unwrap();
        assert_eq!(methods, [5, 2, 0, 2]);
        proxy.write_all(&[5, 2]).await.unwrap();
        let expected = b"\x01\x03u@z\x03p:\xff";
        let mut auth = [0; 9];
        proxy.read_exact(&mut auth).await.unwrap();
        assert_eq!(&auth, expected);
        proxy.write_all(&[1, 0]).await.unwrap();

        let expected = b"\x05\x01\x00\x03\x12cover.fixture.test\x01\xbb";
        let mut connect = vec![0; expected.len()];
        proxy.read_exact(&mut connect).await.unwrap();
        assert_eq!(&connect, expected);
        proxy
            .write_all(b"\x05\x00\x00\x03\x02\xff\x80\x12\x34pong")
            .await
            .unwrap();
    };
    let client = async {
        let mut client =
            connect_socks5(client, "cover.fixture.test", 443, Some((b"u@z", b"p:\xff")))
                .await
                .unwrap();
        let mut forwarded = [0; 4];
        client.read_exact(&mut forwarded).await.unwrap();
        assert_eq!(&forwarded, b"pong");
    };
    tokio::join!(proxy, client);
}

#[tokio::test]
async fn socks_connect_accepts_no_auth_with_credentials_and_canonicalizes_ipv4_mapped_targets() {
    let (client, mut proxy) = duplex(1024);
    let proxy = async {
        let mut methods = [0; 4];
        proxy.read_exact(&mut methods).await.unwrap();
        assert_eq!(methods, [5, 2, 0, 2]);
        proxy.write_all(&[5, 0]).await.unwrap();
        let mut connect = [0; 10];
        proxy.read_exact(&mut connect).await.unwrap();
        assert_eq!(connect, [5, 1, 0, 1, 192, 0, 2, 1, 0, 80]);
        proxy
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(
        connect_socks5(
            client,
            "::ffff:192.0.2.1",
            80,
            Some((b"ignored", b"ignored"))
        ),
        proxy
    );
    assert!(result.is_ok());
}

#[tokio::test]
async fn socks_connect_without_credentials_follows_the_proxy_selection_like_go() {
    let (client, mut proxy) = duplex(1024);
    let proxy = async {
        let mut methods = [0; 3];
        proxy.read_exact(&mut methods).await.unwrap();
        assert_eq!(methods, [5, 1, 0]);
        proxy.write_all(&[5, 2]).await.unwrap();
        let mut connect = [0; 10];
        proxy.read_exact(&mut connect).await.unwrap();
        assert_eq!(connect, [5, 1, 0, 1, 192, 0, 2, 1, 0, 80]);
        proxy
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(connect_socks5(client, "192.0.2.1", 80, None), proxy);
    assert!(result.is_ok());
}

#[tokio::test]
async fn socks_connect_rejects_failed_auth_and_malformed_bind_replies() {
    let (client, mut proxy) = duplex(1024);
    proxy.write_all(&[5, 2, 0, 0]).await.unwrap();
    let result = connect_socks5(client, "cover.fixture.test", 80, Some((b"user", b"pass"))).await;
    assert_eq!(
        result.unwrap_err().to_string(),
        "invalid username/password version"
    );

    let (client, mut proxy) = duplex(1024);
    proxy.write_all(&[5, 2]).await.unwrap();
    let result = connect_socks5(client, "cover.fixture.test", 80, Some((b"", b"pass"))).await;
    assert_eq!(result.unwrap_err().to_string(), "invalid username/password");

    for (reply, message) in [
        ([5, 4, 0, 1], "unknown error host unreachable"),
        ([5, 0, 1, 1], "non-zero reserved field"),
        ([5, 0, 0, 2], "unknown address type 2"),
    ] {
        let (client, mut proxy) = duplex(1024);
        proxy.write_all(&[5, 0]).await.unwrap();
        proxy.write_all(&reply).await.unwrap();
        let result = connect_socks5(client, "cover.fixture.test", 80, None).await;
        assert_eq!(result.unwrap_err().to_string(), message);
    }
}
