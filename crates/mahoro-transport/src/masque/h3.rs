use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use async_compression::tokio::bufread::GzipDecoder;
use bytes::{Buf, Bytes};
use h3::client::{RequestStream, SendRequest};
use h3::error::Code;
use http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, USER_AGENT};
use http::{HeaderMap, Method, Request};
use quinn_jls::{Connection, Endpoint, EndpointConfig};
use quinn_proto_jls::RandomConnectionIdGenerator;
use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};
use tokio::task::JoinHandle;

use crate::hysteria2::http3::{Http3Connection, Open, Receive, Transmit};

pub fn quic_endpoint_config() -> EndpointConfig {
    let mut config = EndpointConfig::default();
    // The reference uses 20-byte connection IDs for compatibility with the relay.
    config.cid_generator(Arc::new(|| Box::new(RandomConnectionIdGenerator::new(20))));
    config
}

struct Session {
    sender: Mutex<SendRequest<Open, Bytes>>,
    connection: Connection,
    driver: JoinHandle<()>,
    _endpoint: Endpoint,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"client closed");
        self.driver.abort();
    }
}

/// A single HTTP/3 session shared by the CONNECT streams for an outbound.
#[derive(Clone)]
pub struct H3Client(Arc<Session>);

impl H3Client {
    pub async fn new(endpoint: Endpoint, connection: Connection) -> io::Result<Self> {
        let (mut driver, sender) = h3::client::new(Http3Connection::new(connection.clone()))
            .await
            .map_err(io::Error::other)?;
        let driver = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        Ok(Self(Arc::new(Session {
            sender: Mutex::new(sender),
            connection,
            driver,
            _endpoint: endpoint,
        })))
    }

    pub fn is_open(&self) -> bool {
        self.0.connection.close_reason().is_none() && !self.0.driver.is_finished()
    }

    pub async fn connect(&self, target: SocketAddr) -> io::Result<H3Tunnel> {
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri(target.to_string())
            .header(ACCEPT_ENCODING, "gzip")
            .header(USER_AGENT, "quic-go HTTP/3")
            .body(())
            .map_err(io::Error::other)?;
        let mut sender = self
            .0
            .sender
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let mut stream = match sender.send_request(request).await {
            Ok(stream) => stream,
            Err(error) => {
                self.0.connection.close(0u32.into(), b"client closed");
                return Err(io::Error::other(error));
            }
        };
        let response = stream.recv_response().await.map_err(io::Error::other)?;
        let status = response.status();
        if !status.is_success() {
            stream.stop_sending(Code::H3_REQUEST_CANCELLED);
            stream.stop_stream(Code::H3_REQUEST_CANCELLED);
            return Err(io::Error::other(format!(
                "CONNECT rejected with status {}",
                status.as_u16()
            )));
        }
        let length = content_length(response.headers())?;
        let gzip = response
            .headers()
            .get(CONTENT_ENCODING)
            .is_some_and(|encoding| encoding == "gzip");
        let (send, receive) = stream.split();
        let reader = H3Reader::new(receive, length);
        let download: Box<dyn AsyncRead + Send + Unpin> = if gzip {
            let mut decoder = GzipDecoder::new(BufReader::new(reader));
            decoder.multiple_members(true);
            Box::new(decoder)
        } else {
            Box::new(reader)
        };
        Ok(H3Tunnel {
            stream: send,
            download,
            write_closed: false,
            _session: self.clone(),
        })
    }
}

pub(super) fn content_length(headers: &HeaderMap) -> io::Result<Option<u64>> {
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let Some(first) = lengths.next() else {
        return Ok(None);
    };
    let length = first
        .to_str()
        .ok()
        .filter(|value| value.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP/3 content length")
        })?;
    if lengths.any(|value| value != first) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "contradicting HTTP/3 content lengths",
        ));
    }
    Ok(Some(length as u64))
}

/// HTTP/3 DATA on one bidirectional QUIC stream.
pub struct H3Tunnel {
    stream: RequestStream<Transmit, Bytes>,
    download: Box<dyn AsyncRead + Send + Unpin>,
    write_closed: bool,
    _session: H3Client,
}

impl AsyncRead for H3Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.download.as_mut()).poll_read(cx, buffer)
    }
}

pub(super) struct H3Reader {
    stream: RequestStream<Receive, Bytes>,
    received: Bytes,
    length: Option<u64>,
    closed: bool,
}

impl H3Reader {
    pub(super) fn new(stream: RequestStream<Receive, Bytes>, length: Option<u64>) -> Self {
        Self {
            stream,
            length,
            received: Bytes::new(),
            closed: false,
        }
    }
}

impl AsyncRead for H3Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.closed || buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.received.is_empty() {
            let Some(mut data) =
                ready!(self.stream.poll_recv_data(cx)).map_err(io::Error::other)?
            else {
                self.closed = true;
                return Poll::Ready(Ok(()));
            };
            if let Some(remaining) = &mut self.length {
                let Some(next) = remaining.checked_sub(data.remaining() as u64) else {
                    self.stream.stop_sending(Code::H3_MESSAGE_ERROR);
                    self.closed = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP/3 response exceeded its content length",
                    )));
                };
                *remaining = next;
            }
            self.received = data.copy_to_bytes(data.remaining());
        }
        let len = buffer.remaining().min(self.received.len());
        buffer.put_slice(&self.received.split_to(len));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H3Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.stream.poll_send_ready(cx)).map_err(io::Error::other)?;
        // Retain at most one small frame if the QUIC stream runs out of credit.
        let len = data.len().min(16 * 1024);
        self.stream
            .start_send_data(Bytes::copy_from_slice(&data[..len]))
            .map_err(io::Error::other)?;
        if let Poll::Ready(result) = self.stream.poll_send_ready(cx) {
            result.map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_send_ready(cx).map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            ready!(self.stream.poll_finish(cx)).map_err(io::Error::other)?;
            self.write_closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for H3Reader {
    fn drop(&mut self) {
        if !self.closed {
            self.stream.stop_sending(Code::H3_NO_ERROR);
        }
    }
}
