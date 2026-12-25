use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

use super::*;

#[test]
fn bundles_preserve_boundaries_and_partial_input() {
    let mut body = BytesMut::new();
    append_packet(&mut body, b"").unwrap();
    append_packet(&mut body, b"alpha").unwrap();
    append_packet(&mut body, &[0, 255]).unwrap();
    assert_eq!(&body[..], b"\0\0\0\x05alpha\0\x02\0\xff");
    assert_eq!(take_packet(&mut body), Some(Bytes::new()));
    assert_eq!(take_packet(&mut body).unwrap(), b"alpha"[..]);
    let suffix = body.split_off(1);
    assert!(take_packet(&mut body).is_none());
    body.extend_from_slice(&suffix[..2]);
    assert!(take_packet(&mut body).is_none());
    body.extend_from_slice(&suffix[2..]);
    assert_eq!(take_packet(&mut body).unwrap(), [0, 255][..]);
    assert!(body.is_empty());
    let largest = vec![255; usize::from(u16::MAX)];
    append_packet(&mut body, &largest).unwrap();
    assert_eq!(take_packet(&mut body).unwrap(), largest);
    assert!(append_packet(&mut body, &[0; 65_536]).is_err());
}

#[tokio::test]
async fn request_limit_carries_the_next_datagram_into_the_next_poll() {
    let options = ClientOptions {
        url: "https://localhost/mekya".parse().unwrap(),
        polling_interval: Duration::from_millis(15),
        write_delay: Duration::from_millis(10),
        max_request_size: 8,
    };
    let (send, mut receive) = mpsc::channel(3);
    for body in [b"ab", b"cd", b"ef"] {
        send.try_send(Bytes::from_static(body)).unwrap();
    }
    let mut next = None;
    assert_eq!(
        request_body(&options, &mut receive, &mut next)
            .await
            .unwrap(),
        b"\0\x02ab\0\x02cd"[..],
    );
    assert_eq!(
        request_body(&options, &mut receive, &mut next)
            .await
            .unwrap(),
        b"\0\x02ef"[..],
    );
    assert!(
        request_body(&options, &mut receive, &mut next)
            .await
            .unwrap()
            .is_empty(),
    );
}

#[tokio::test(start_paused = true)]
async fn zero_polling_interval_defaults_to_200ms_instead_of_busy_looping() {
    let options = ClientOptions {
        url: "https://localhost/mekya".parse().unwrap(),
        polling_interval: Duration::ZERO,
        write_delay: Duration::from_millis(10),
        max_request_size: 4096,
    };
    let (_send, mut receive) = mpsc::channel(1);
    let mut next = None;
    let started = tokio::time::Instant::now();
    let body = request_body(&options, &mut receive, &mut next)
        .await
        .unwrap();
    assert!(body.is_empty());
    assert_eq!(started.elapsed(), Duration::from_millis(200));
}

struct GoPeer(Child);

impl Drop for GoPeer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn the_session_captures_its_selected_http_peer_and_stops_with_its_transport() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let handler = hyper::service::service_fn(|_| async {
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::new())))
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(socket), handler)
            .await;
    });
    let options = ClientOptions {
        url: format!("http://{address}/mekya").parse().unwrap(),
        polling_interval: Duration::from_millis(20),
        write_delay: Duration::from_millis(5),
        max_request_size: 4096,
    };
    let closed = CancellationToken::new();
    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let fallback = "0.0.0.0:0".parse().unwrap();
    let mut stream = options
        .connect_until(
            fallback,
            &mkcp::Config::default(),
            closed.clone(),
            move |request| {
                let response = client.request(request.map(Full::new));
                async move { response.await.map_err(io::Error::other) }
            },
        )
        .unwrap();

    timeout(Duration::from_secs(5), async {
        while stream.peer_ip().is_none() {
            sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(stream.peer_ip(), Some(address.ip()));
        closed.cancel();
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        serving.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the pinned Go Mekya peer executable in MAHORO_MEKYA_PEER"]
async fn rust_mekya_client_exchanges_with_the_pinned_go_listener() {
    let executable = std::env::var_os("MAHORO_MEKYA_PEER").unwrap();
    for h2 in [false, true] {
        let mut go = GoPeer(
            Command::new(&executable)
                .stdout(Stdio::piped())
                .stdin(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut lines = BufReader::new(go.0.stdout.take().unwrap()).lines();
        let peer: SocketAddr = lines.next().unwrap().unwrap().parse().unwrap();
        let options = ClientOptions {
            url: format!("http://{peer}/mekya?fixture=rust").parse().unwrap(),
            polling_interval: Duration::from_millis(20),
            write_delay: Duration::from_millis(5),
            max_request_size: 4096,
        };
        let config = mkcp::Config {
            tti: 15,
            seed: "mekya-fixture".to_owned(),
            header: "dtls".to_owned(),
            ..mkcp::Config::default()
        };
        let client = Client::builder(TokioExecutor::new())
            .http2_only(h2)
            .build(HttpConnector::new());
        let stream = options
            .connect(peer, &config, move |request| {
                let response = client.request(request.map(Full::new));
                async move { response.await.map_err(io::Error::other) }
            })
            .unwrap();
        let (mut input, mut output) = tokio::io::split(stream);
        let request = sequence(b'C');
        let mut reply = vec![0; 128 * 1024];
        timeout(Duration::from_secs(10), async {
            tokio::try_join!(output.write_all(&request), input.read_exact(&mut reply),)
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(reply, sequence(b'S'));
        tokio::task::spawn_blocking(move || {
            assert_eq!(lines.next().unwrap().unwrap(), "passed");
            drop(go.0.stdin.take());
            assert!(go.0.wait().unwrap().success());
        })
        .await
        .unwrap();
        println!(
            "HTTP/{}: Rust client and Go listener passed",
            if h2 { "2" } else { "1.1" }
        );
    }
}

fn sequence(seed: u8) -> Vec<u8> {
    (0..128 * 1024)
        .map(|index| seed.wrapping_add((index ^ (index >> 8) ^ (index >> 16)) as u8))
        .collect()
}
