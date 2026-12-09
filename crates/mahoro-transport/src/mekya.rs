//! Mekya transports mKCP datagrams in length-prefixed HTTP request and response bodies.

mod server;

pub use server::{Server, ServerOptions, Sessions};

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Method, Request, Response, Uri};
use http_body::Body;
use http_body_util::BodyExt;
use tokio::sync::{Mutex, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::sleep;

use crate::mkcp;

const BUNDLE_OVERHEAD: usize = 2;
const PACKET_QUEUE: usize = 256;

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub url: Uri,
    pub polling_interval: Duration,
    pub write_delay: Duration,
    pub max_request_size: usize,
}

impl ClientOptions {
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
        config.validate()?;
        let session = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 16]>());
        let (requests, outgoing) = mpsc::channel(PACKET_QUEUE);
        let (incoming, responses) = mpsc::channel(PACKET_QUEUE);
        let task = tokio::spawn(poll(self.clone(), session, exchange, outgoing, incoming));
        let datagram = HttpDatagrams {
            requests,
            responses: Mutex::new(responses),
            task,
        };
        mkcp::Stream::connect_datagram(Box::new(datagram), peer, config)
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
) where
    Exchange: Fn(Request<Bytes>) -> Task,
    Task: Future<Output = io::Result<Response<B>>> + Send + 'static,
    B: Body<Data = Bytes> + Send + Unpin + 'static,
{
    let mut requests = JoinSet::new();
    let mut next_packet = None;
    while let Some(body) = request_body(&options, &mut outgoing, &mut next_packet).await {
        while requests.try_join_next().is_some() {}
        let Ok(request) = Request::builder()
            .method(Method::POST)
            .uri(&options.url)
            .header("X-Session-ID", &session)
            .body(body)
        else {
            return;
        };
        let response = exchange(request);
        let incoming = incoming.clone();
        requests.spawn(async move {
            if let Ok(response) = response.await {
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
    let timer = sleep(options.polling_interval);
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
