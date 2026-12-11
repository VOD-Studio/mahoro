use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker, ready};

use bytes::Bytes;
use http::{Method, Response};
use http_body::{Body, Frame};
use http_body_util::Full;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    DuplexStream,
};
use tokio::io::{ReadBuf, duplex};
use tokio::sync::mpsc;
use tokio::time::advance;

use super::*;

const BUDGET: Duration = Duration::from_millis(40);

#[derive(Default)]
struct FlushGate {
    blocked: AtomicBool,
    waiter: Mutex<Option<Waker>>,
}

impl FlushGate {
    fn block(&self) {
        self.blocked.store(true, Ordering::SeqCst);
    }

    fn release(&self) {
        self.blocked.store(false, Ordering::SeqCst);
        if let Some(waiter) = self.waiter.lock().unwrap().take() {
            waiter.wake();
        }
    }
}

struct FlushIo(DuplexStream, Arc<FlushGate>);

impl AsyncRead for FlushIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, output)
    }
}

impl AsyncWrite for FlushIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut waiter = self.1.waiter.lock().unwrap();
            if self.1.blocked.load(Ordering::SeqCst) {
                *waiter = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn read_h1_head(peer: &mut (impl AsyncBufRead + Unpin)) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert_ne!(peer.read_until(b'\n', &mut head).await.unwrap(), 0);
    }
    head
}

#[tokio::test(start_paused = true)]
async fn h1_header_timeout_ignores_delay_before_underlying_flush() {
    let (client, server) = duplex(2048);
    let gate = Arc::new(FlushGate::default());
    gate.block();
    let (mut sender, conn) = http1::handshake(TokioIo::new(FlushIo(client, Arc::clone(&gate))))
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("Host", "fixture.test")
        .body(Full::new(Bytes::from_static(b"upload")))
        .unwrap();
    let mark = RequestWritten::arm(&mut request);
    let result = tokio::spawn(async move {
        mark.wait_for_headers(sender.send_request(request), BUDGET)
            .await
    });

    let mut peer = BufReader::new(server);
    read_h1_head(&mut peer).await;
    let mut payload = [0; 6];
    peer.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"upload");
    advance(BUDGET * 3).await;
    assert!(!result.is_finished());
    let flushed_after = Instant::now();
    gate.release();
    let error = result.await.unwrap().unwrap_err();
    assert_eq!(Instant::now() - flushed_after, BUDGET);
    assert_eq!(response_timeout_is_transient(&error), Some(false));
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

struct DeferredBody(Option<oneshot::Receiver<Bytes>>);

impl Body for DeferredBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let Some(data) = &mut self.0 else {
            return Poll::Ready(None);
        };
        let frame = ready!(Pin::new(data).poll(cx))
            .map(Frame::data)
            .map_err(io::Error::other);
        self.0 = None;
        Poll::Ready(Some(frame))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }
}

#[tokio::test(start_paused = true)]
async fn h1_streaming_request_is_not_timed_while_its_body_is_pending() {
    let (client, server) = duplex(2048);
    let (mut sender, conn) = http1::handshake(TokioIo::new(client)).await.unwrap();
    tokio::spawn(conn);
    let (release, body) = oneshot::channel();
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/upload")
        .header("Host", "fixture.test")
        .header("Expect", "100-continue")
        .body(DeferredBody(Some(body)))
        .unwrap();
    let mark = RequestWritten::arm(&mut request);
    let result = tokio::spawn(async move {
        mark.wait_for_headers(sender.send_request(request), BUDGET)
            .await
    });
    let mut peer = BufReader::new(server);
    let head = read_h1_head(&mut peer).await;
    assert!(
        head.windows(b"expect: 100-continue".len())
            .any(|line| line.eq_ignore_ascii_case(b"expect: 100-continue"))
    );
    advance(BUDGET * 3).await;
    assert!(!result.is_finished());
    peer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
        .await
        .unwrap();
    release.send(Bytes::from_static(b"probe")).unwrap();
    let expected = b"5\r\nprobe\r\n0\r\n\r\n";
    let mut encoded = [0; 15];
    assert_eq!(encoded.len(), expected.len());
    peer.read_exact(&mut encoded).await.unwrap();
    assert_eq!(&encoded, expected);
    let error = result.await.unwrap().unwrap_err();
    assert_eq!(response_timeout_is_transient(&error), Some(false));
}

type Accepted = (Request<h2::RecvStream>, h2::server::SendResponse<Bytes>);

fn h2_peer(io: DuplexStream) -> mpsc::UnboundedReceiver<Accepted> {
    let (accepted, requests) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut conn = h2::server::Builder::new()
            .initial_window_size(32)
            .handshake(io)
            .await
            .unwrap();
        while let Some(Ok(request)) = conn.accept().await {
            if accepted.send(request).is_err() {
                break;
            }
        }
    });
    requests
}

fn h2_request(path: &str, payload: Bytes) -> Request<Full<Bytes>> {
    Request::builder()
        .method(if payload.is_empty() {
            Method::GET
        } else {
            Method::POST
        })
        .uri(format!("http://fixture.test{path}"))
        .body(Full::new(payload))
        .unwrap()
}

#[tokio::test]
async fn h2_omits_the_http1_host_when_the_wire_authority_is_scoped() {
    let (client, server) = duplex(16384);
    let mut peer = h2_peer(server);
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(client))
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut request = Request::builder()
        .uri("https://[::1%lo]:18443/cover")
        .header("host", "[::1]:18443")
        .body(Full::new(Bytes::new()))
        .unwrap();
    request.extensions_mut().insert(h2::ext::OmitHost);
    let response = tokio::spawn(async move { sender.send_request(request).await.unwrap() });
    let (request, mut reply) = peer.recv().await.unwrap();
    assert_eq!(
        request.uri().authority().unwrap().as_str(),
        "[::1%lo]:18443"
    );
    assert!(!request.headers().contains_key("host"));
    reply.send_response(Response::new(()), true).unwrap();
    assert_eq!(response.await.unwrap().status(), http::StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn h2_header_only_request_waits_for_underlying_flush() {
    let (client, server) = duplex(16384);
    let mut peer = h2_peer(server);
    let gate = Arc::new(FlushGate::default());
    let (mut sender, conn) = http2::handshake(
        TokioExecutor::new(),
        TokioIo::new(FlushIo(client, Arc::clone(&gate))),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    let mut warmed = sender.clone();
    let warm = tokio::spawn(async move {
        warmed
            .send_request(h2_request("/warm", Bytes::new()))
            .await
            .unwrap()
    });
    let (request, mut response) = peer.recv().await.unwrap();
    assert_eq!(request.uri().path(), "/warm");
    response.send_response(Response::new(()), true).unwrap();
    warm.await.unwrap();

    gate.block();
    let mut request = h2_request("/blocked", Bytes::new());
    let mark = RequestWritten::arm(&mut request);
    let result = tokio::spawn(async move {
        mark.wait_for_headers(sender.send_request(request), BUDGET)
            .await
    });
    let (request, _response) = peer.recv().await.unwrap();
    assert_eq!(request.uri().path(), "/blocked");
    advance(BUDGET * 3).await;
    assert!(!result.is_finished());
    let flushed_after = Instant::now();
    gate.release();
    let error = result.await.unwrap().unwrap_err();
    assert_eq!(Instant::now() - flushed_after, BUDGET);
    assert_eq!(response_timeout_is_transient(&error), Some(true));
}

#[tokio::test(start_paused = true)]
async fn h2_concurrent_request_is_timed_independently_of_flow_blocked_upload() {
    let (client, server) = duplex(16384);
    let mut peer = h2_peer(server);
    let (mut producer, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(client))
        .await
        .unwrap();
    let mut other = producer.clone();
    tokio::spawn(conn);

    let mut upload = h2_request("/upload", Bytes::from(vec![9; 128]));
    let mark = RequestWritten::arm(&mut upload);
    let long = tokio::spawn(async move {
        mark.wait_for_headers(producer.send_request(upload), BUDGET)
            .await
    });
    let (mut upload, _upload_response) = peer.recv().await.unwrap();
    let mut data = upload.body_mut().data().await.unwrap().unwrap().len();
    assert_eq!(data, 32);

    let mut small = h2_request("/small", Bytes::new());
    let mark = RequestWritten::arm(&mut small);
    let small = tokio::spawn(async move {
        mark.wait_for_headers(other.send_request(small), BUDGET)
            .await
    });
    let (small_request, _small_response) = peer.recv().await.unwrap();
    assert_eq!(small_request.uri().path(), "/small");
    assert_eq!(
        response_timeout_is_transient(&small.await.unwrap().unwrap_err()),
        Some(true),
    );
    assert!(!long.is_finished());

    let body = upload.body_mut();
    body.flow_control().release_capacity(data).unwrap();
    while let Some(frame) = body.data().await {
        let frame = frame.unwrap();
        data += frame.len();
        body.flow_control().release_capacity(frame.len()).unwrap();
    }
    assert_eq!(data, 128);
    assert_eq!(
        response_timeout_is_transient(&long.await.unwrap().unwrap_err()),
        Some(true),
    );
}
