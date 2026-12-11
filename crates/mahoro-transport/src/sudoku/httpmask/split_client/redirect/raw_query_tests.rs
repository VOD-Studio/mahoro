use std::time::Duration;

use http_body_util::Empty;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, duplex};
use tokio::time::timeout;

use super::*;

const BUDGET: Duration = Duration::from_secs(5);
const RAW_QUERY: &[u8] = b"q=\xff x\"";

fn raw_redirect() -> Redirect {
    let mut redirect = test_redirect(
        "http://cover.test:80/session".parse().unwrap(),
        Method::GET,
        "cover.test:80",
        HeaderValue::from_static("cover.test"),
    )
    .unwrap();
    let location = HeaderValue::from_bytes(b"http://cover.test:80/step?q=\xff x\"").unwrap();
    assert!(redirect.follow(StatusCode::FOUND, Some(&location)).unwrap());
    redirect
}

fn wire_request(redirect: &Redirect, uri: Uri) -> Request<Empty<Bytes>> {
    let mut request = Request::builder().uri(uri).body(Empty::new()).unwrap();
    redirect.set_headers(request.headers_mut()).unwrap();
    redirect.set_wire_query(&mut request).unwrap();
    request
}

#[test]
fn preserves_raw_query_through_fragment_redirect_and_referer() {
    let mut redirect = raw_redirect();
    assert_eq!(redirect.uri.query(), None);
    assert_eq!(redirect.query(), Some(RAW_QUERY));

    let location = HeaderValue::from_static("#frag\ttrail");
    assert!(redirect.follow(StatusCode::FOUND, Some(&location)).unwrap());
    assert_eq!(redirect.query(), Some(RAW_QUERY));
    let mut headers = HeaderMap::new();
    redirect.set_headers(&mut headers).unwrap();
    assert_eq!(
        headers[REFERER].as_bytes(),
        b"http://cover.test:80/step?q=\xff x\""
    );

    let location = HeaderValue::from_static("/next?q=%0d%0a");
    assert!(redirect.follow(StatusCode::FOUND, Some(&location)).unwrap());
    assert_eq!(redirect.uri.query(), Some("q=%0d%0a"));
    assert!(redirect.raw_query.is_none());
    redirect.set_headers(&mut headers).unwrap();
    assert_eq!(
        headers[REFERER].as_bytes(),
        b"http://cover.test:80/step?q=\xff x\"#frag%09trail"
    );
}

#[test]
fn rejects_raw_query_controls_before_serialization() {
    for byte in (0..=31).chain([127]) {
        let mut location = b"/step?q=a".to_vec();
        location.push(byte);
        location.push(b'b');
        assert!(Reference::parse(&location).is_err());
        let query = Bytes::from(vec![b'a', byte, b'b']);
        assert!(hyper::ext::RawQuery::new(query.clone()).is_none());
        assert!(h2::ext::RawQuery::new(query).is_none());
    }
    assert!(hyper::ext::RawQuery::new(Bytes::from_static(b"a#b")).is_none());
    assert!(h2::ext::RawQuery::new(Bytes::from_static(b"a#b")).is_none());
}

#[tokio::test(start_paused = true)]
async fn writes_the_raw_query_in_http1_origin_and_absolute_forms() {
    let redirect = raw_redirect();
    let cases = [
        (
            redirect.uri.path().parse().unwrap(),
            &b"GET /step?q=\xff x\" HTTP/1.1\r\n"[..],
        ),
        (
            redirect.uri.clone(),
            &b"GET http://cover.test:80/step?q=\xff x\" HTTP/1.1\r\n"[..],
        ),
    ];
    for (uri, expected) in cases {
        let (client, server) = duplex(4096);
        let (mut sender, conn) = http1::handshake(TokioIo::new(client)).await.unwrap();
        let connection = tokio::spawn(conn);
        let request = wire_request(&redirect, uri);
        let response = tokio::spawn(async move { sender.send_request(request).await });
        let mut peer = BufReader::new(server);
        let mut line = Vec::new();
        timeout(BUDGET, peer.read_until(b'\n', &mut line))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(line, expected);
        loop {
            line.clear();
            let bytes = timeout(BUDGET, peer.read_until(b'\n', &mut line))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(bytes, 0);
            if line == b"\r\n" {
                break;
            }
        }
        peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(
            timeout(BUDGET, response)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        connection.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn writes_the_raw_query_in_http2_path() {
    let redirect = raw_redirect();
    let (client, mut peer) = duplex(4096);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(client))
        .await
        .unwrap();
    let connection = tokio::spawn(conn);
    let request = wire_request(&redirect, redirect.uri.clone());
    let response = tokio::spawn(async move { sender.send_request(request).await });
    let mut preface = [0; 24];
    timeout(BUDGET, peer.read_exact(&mut preface))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    peer.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();

    let block = timeout(BUDGET, async {
        loop {
            let mut head = [0; 9];
            peer.read_exact(&mut head).await.unwrap();
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            let mut payload = vec![0; length];
            peer.read_exact(&mut payload).await.unwrap();
            if head[3] == 1 {
                assert_ne!(head[4] & 4, 0);
                assert_eq!(&head[5..], &[0, 0, 0, 1]);
                break payload;
            }
        }
    })
    .await
    .unwrap();
    // Literal indexed name 4 (:path), then Huffman-encoded path from Go's HPACK encoder.
    let expected = [
        0x04, 0x8d, 0x61, 0x09, 0x2d, 0x7f, 0xe7, 0x68, 0x3f, 0xff, 0xfe, 0xe5, 0x3c, 0xff, 0x3f,
    ];
    assert!(block.windows(expected.len()).any(|field| field == expected));
    response.abort();
    connection.abort();
}
