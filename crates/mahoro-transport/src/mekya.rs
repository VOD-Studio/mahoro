//! Mekya transports mKCP datagrams in length-prefixed HTTP request and response bodies.

mod server;

pub use server::{Server, ServerOptions, Sessions};

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex as SyncMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Method, Request, Response, Uri};
use http_body::Body;
use http_body_util::BodyExt;
use hyper_util::client::legacy::connect::capture_connection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

use crate::http_connection::captured_peer;
use crate::mkcp;

const BUNDLE_OVERHEAD: usize = 2;
const PACKET_QUEUE: usize = 256;
const DEFAULT_POLLING_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub url: Uri,
    pub polling_interval: Duration,
    pub write_delay: Duration,
    pub max_request_size: usize,
}

impl ClientOptions {
    fn effective_polling_interval(&self) -> Duration {
        if self.polling_interval.is_zero() {
            DEFAULT_POLLING_INTERVAL
        } else {
            self.polling_interval
        }
    }
    /// Open one mKCP conversation using an HTTP exchange that supports streaming responses.
    pub fn connect<Exchange, Task, B>(
        &self,
        peer: SocketAddr,
        config: &mkcp::Config,
        exchange: Exchange,
    ) -> io::Result<mkcp::Stream>
    where
        Exchange: Fn(Request<Bytes>) -> Task + Send + 'static,
        Task: Future<Output = io::Result<Response<B>>> + Send + 'static,
        B: Body<Data = Bytes> + Send + Unpin + 'static,
    {
        self.connect_until(peer, config, CancellationToken::new(), exchange)
            .map(|stream| stream.inner)
    }

    /// Stops this session if its parent HTTP transport is retired.
    pub fn connect_until<Exchange, Task, B>(
        &self,
        peer: SocketAddr,
        config: &mkcp::Config,
        closed: CancellationToken,
        exchange: Exchange,
    ) -> io::Result<Stream>
    where
        Exchange: Fn(Request<Bytes>) -> Task + Send + 'static,
        Task: Future<Output = io::Result<Response<B>>> + Send + 'static,
        B: Body<Data = Bytes> + Send + Unpin + 'static,
    {
        config.validate()?;
        let session = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 16]>());
        let (requests, outgoing) = mpsc::channel(PACKET_QUEUE);
        let (incoming, responses) = mpsc::channel(PACKET_QUEUE);
        let request_peer = Arc::new(SyncMutex::new(None));
        let polling = poll(
            self.clone(),
            session,
            exchange,
            outgoing,
            incoming,
            request_peer.clone(),
        );
        let task = tokio::spawn(async move {
            tokio::select! {
                () = closed.cancelled() => {}
                () = polling => {}
            }
        });
        let datagram = HttpDatagrams {
            requests,
            responses: Mutex::new(responses),
            task,
        };
        Ok(Stream {
            inner: mkcp::Stream::connect_datagram(Box::new(datagram), peer, config)?,
            request_peer,
        })
    }
}

/// An mKCP session whose remote IP follows the carrier selected for its HTTP exchanges.
pub struct Stream {
    inner: mkcp::Stream,
    request_peer: Arc<SyncMutex<Option<IpAddr>>>,
}

impl Stream {
    pub fn peer_ip(&self) -> Option<IpAddr> {
        let peer = *self
            .request_peer
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        peer.or_else(|| {
            let peer = self.inner.peer_addr().ip();
            (!peer.is_unspecified()).then_some(peer)
        })
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct HttpDatagrams {
    requests: mpsc::Sender<Bytes>,
    responses: Mutex<mpsc::Receiver<Bytes>>,
    task: JoinHandle<()>,
}

impl mkcp::Datagram for HttpDatagrams {
    fn send<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.requests
                .send(Bytes::copy_from_slice(payload))
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            Ok(payload.len())
        })
    }

    fn recv<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            let packet = self
                .responses
                .lock()
                .await
                .recv()
                .await
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            let count = packet.len().min(buffer.len());
            buffer[..count].copy_from_slice(&packet[..count]);
            Ok(count)
        })
    }
}

impl Drop for HttpDatagrams {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn poll<Exchange, Task, B>(
    options: ClientOptions,
    session: String,
    exchange: Exchange,
    mut outgoing: mpsc::Receiver<Bytes>,
    incoming: mpsc::Sender<Bytes>,
    request_peer: Arc<SyncMutex<Option<IpAddr>>>,
) where
    Exchange: Fn(Request<Bytes>) -> Task,
    Task: Future<Output = io::Result<Response<B>>> + Send + 'static,
    B: Body<Data = Bytes> + Send + Unpin + 'static,
{
    let mut requests = JoinSet::new();
    let mut next_packet = None;
    while let Some(body) = request_body(&options, &mut outgoing, &mut next_packet).await {
        while requests.try_join_next().is_some() {}
        let Ok(mut request) = Request::builder()
            .method(Method::POST)
            .uri(&options.url)
            .header("X-Session-ID", &session)
            .body(body)
        else {
            return;
        };
        let mut connection = capture_connection(&mut request);
        let response = exchange(request);
        let incoming = incoming.clone();
        let request_peer = request_peer.clone();
        requests.spawn(async move {
            let mut response = std::pin::pin!(response);
            let save_peer = |peer| {
                if let Some(peer) = peer {
                    *request_peer.lock().unwrap_or_else(|error| error.into_inner()) = Some(peer);
                }
            };
            let (result, observed) = tokio::select! {
                biased;
                peer = async { connection.wait_for_connection_metadata().await.as_ref().and_then(captured_peer) } => {
                    save_peer(peer);
                    (response.as_mut().await, true)
                }
                response = response.as_mut() => (response, false),
            };
            if !observed {
                save_peer(connection.connection_metadata().as_ref().and_then(captured_peer));
            }
            if let Ok(response) = result {
                read_response(response.into_body(), incoming).await;
            }
        });
    }
}

async fn request_body(
    options: &ClientOptions,
    outgoing: &mut mpsc::Receiver<Bytes>,
    next_packet: &mut Option<Bytes>,
) -> Option<Bytes> {
    let mut body = BytesMut::new();
    let timer = sleep(options.effective_polling_interval());
    tokio::pin!(timer);
    loop {
        let packet = match next_packet.take() {
            Some(packet) => packet,
            None => tokio::select! {
                _ = &mut timer => break,
                packet = outgoing.recv() => packet?,
            },
        };
        let frame_size = BUNDLE_OVERHEAD + packet.len();
        if options.max_request_size != 0 && body.len() + frame_size > options.max_request_size {
            if body.is_empty() {
                // No future request can carry this datagram. Close the session instead of spinning.
                return None;
            }
            *next_packet = Some(packet);
            break;
        }
        if body.is_empty() {
            timer.set(sleep(options.write_delay));
        }
        append_packet(&mut body, &packet).ok()?;
    }
    Some(body.freeze())
}

async fn read_response<B>(mut body: B, incoming: mpsc::Sender<Bytes>)
where
    B: Body<Data = Bytes> + Unpin,
{
    let mut pending = BytesMut::new();
    while let Some(frame) = body.frame().await.and_then(Result::ok) {
        if let Ok(data) = frame.into_data() {
            pending.extend_from_slice(&data);
            while let Some(packet) = take_packet(&mut pending) {
                if incoming.send(packet).await.is_err() {
                    return;
                }
            }
        }
    }
}

fn append_packet(body: &mut BytesMut, packet: &[u8]) -> io::Result<()> {
    let len = u16::try_from(packet.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    body.put_u16(len);
    body.extend_from_slice(packet);
    Ok(())
}

fn take_packet(body: &mut BytesMut) -> Option<Bytes> {
    let length = usize::from(u16::from_be_bytes(
        body.get(..BUNDLE_OVERHEAD)?.try_into().ok()?,
    ));
    if body.len() < BUNDLE_OVERHEAD + length {
        return None;
    }
    body.advance(BUNDLE_OVERHEAD);
    Some(body.split_to(length).freeze())
}

#[cfg(test)]
mod tests;
