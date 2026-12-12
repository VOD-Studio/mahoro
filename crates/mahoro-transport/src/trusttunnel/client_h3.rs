//! TrustTunnel CONNECT streams sharing HTTP/3 carriers.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::client::{self, RequestStream, SendRequest};
use h3::error::{Code, StreamError};
use http::{Request, StatusCode};
use quinn_jls::{Connection, Endpoint, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::{JoinHandle, JoinSet};

use crate::hysteria2::http3::{Bidi, Http3Connection, Open, Receive, Transmit};
use crate::stream_limits::StreamLimits;
use crate::xhttp::QuicDialed;

use super::health::HealthTimer;
use super::health_status;

const MAX_RESPONSE_HEADER_SIZE: u64 = 10 << 20;
const WRITE_CHUNK: usize = 16 * 1024;

pub(super) struct H3Pool {
    limits: StreamLimits,
    carriers: AsyncMutex<Vec<Arc<Carrier>>>,
}

impl H3Pool {
    pub(super) fn new(limits: StreamLimits) -> Self {
        Self {
            limits,
            carriers: AsyncMutex::new(Vec::new()),
        }
    }

    pub(super) async fn open<Dial, Connect>(
        &self,
        request: Request<()>,
        dial: Dial,
        timer: Option<HealthTimer>,
    ) -> io::Result<(H3BodyStream, Option<IpAddr>)>
    where
        Dial: Fn() -> Connect + Sync,
        Connect: Future<Output = io::Result<QuicDialed>> + Send,
    {
        let (stream, lease) = self.open_request(request, &dial).await?;
        let peer = lease.0.peer;
        Ok((H3BodyStream::new(stream, lease, timer), peer))
    }

    pub(super) async fn check<Dial, Connect>(
        &self,
        request: Request<()>,
        dial: Dial,
    ) -> io::Result<()>
    where
        Dial: Fn() -> Connect + Sync,
        Connect: Future<Output = io::Result<QuicDialed>> + Send,
    {
        let (mut stream, _lease) = self.open_request(request, &dial).await?;
        stream.finish().await.map_err(io::Error::other)?;
        let response = stream.recv_response().await.map_err(io::Error::other)?;
        stream.stop_sending(Code::H3_REQUEST_CANCELLED);
        health_status(response.status())
    }

    async fn open_request<Dial, Connect>(
        &self,
        request: Request<()>,
        dial: &Dial,
    ) -> io::Result<(RequestStream<Bidi, Bytes>, Lease)>
    where
        Dial: Fn() -> Connect + Sync,
        Connect: Future<Output = io::Result<QuicDialed>> + Send,
    {
        let mut lease = self.reserve(dial).await?;
        let stream = match lease.send_request(request.clone()).await {
            Ok(stream) => stream,
            Err(error) if error.retry => {
                drop(lease);
                lease = self.reserve(dial).await?;
                lease
                    .send_request(request)
                    .await
                    .map_err(|error| error.source)?
            }
            Err(error) => return Err(error.source),
        };
        Ok((stream, lease))
    }

    async fn reserve<Dial, Connect>(&self, dial: &Dial) -> io::Result<Lease>
    where
        Dial: Fn() -> Connect + Sync,
        Connect: Future<Output = io::Result<QuicDialed>> + Send,
    {
        let mut carriers = self.carriers.lock().await;
        carriers.retain(|carrier| carrier.usable());
        let least_active = carriers
            .iter()
            .map(|carrier| (carrier.active.load(Relaxed), carrier))
            .min_by_key(|(active, _)| *active);
        if let Some((active, carrier)) = least_active
            && self.limits.reuse(active, carriers.len())
            && carrier.usable()
        {
            return Ok(Lease::new(carrier.clone()));
        }

        let carrier = Arc::new(Carrier::new(dial().await?).await?);
        let lease = Lease::new(carrier.clone());
        carriers.push(carrier);
        Ok(lease)
    }
}

struct Carrier {
    sender: Mutex<SendRequest<Open, Bytes>>,
    connection: Connection,
    _endpoint: Endpoint,
    driver: JoinHandle<()>,
    active: AtomicUsize,
    retired: AtomicBool,
    peer: Option<IpAddr>,
}

impl Carrier {
    async fn new(dialed: QuicDialed) -> io::Result<Self> {
        let (mut connection, sender) = client::builder()
            .max_field_section_size(MAX_RESPONSE_HEADER_SIZE)
            .send_grease(false)
            .build(Http3Connection::new(dialed.connection.clone()))
            .await
            .map_err(io::Error::other)?;
        let driver = tokio::spawn(async move {
            let _ = connection.wait_idle().await;
        });
        Ok(Self {
            sender: Mutex::new(sender),
            connection: dialed.connection,
            _endpoint: dialed.endpoint,
            driver,
            active: AtomicUsize::new(0),
            retired: AtomicBool::new(false),
            peer: dialed.peer,
        })
    }

    fn usable(&self) -> bool {
        !self.retired.load(Relaxed)
            && self.connection.close_reason().is_none()
            && !self.driver.is_finished()
    }
}

impl Drop for Carrier {
    fn drop(&mut self) {
        self.connection.close(
            VarInt::from_u32(Code::H3_NO_ERROR.value() as u32),
            b"client closed",
        );
        self.driver.abort();
    }
}

struct Lease(Arc<Carrier>);

struct OpenError {
    source: io::Error,
    retry: bool,
}

impl Lease {
    fn new(carrier: Arc<Carrier>) -> Self {
        carrier.active.fetch_add(1, Relaxed);
        Self(carrier)
    }

    async fn send_request(
        &self,
        request: Request<()>,
    ) -> Result<RequestStream<Bidi, Bytes>, OpenError> {
        if !self.0.usable() {
            return Err(OpenError {
                source: io::Error::new(io::ErrorKind::BrokenPipe, "HTTP/3 carrier closed"),
                retry: true,
            });
        }
        let mut sender = self
            .0
            .sender
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        sender.send_request(request).await.map_err(|error| {
            // Sending HEADERS and opening the stream share one future. A connection error
            // alone cannot establish whether the peer had already received the request.
            let retry = error.is_remote_closing()
                || matches!(
                    &error,
                    StreamError::RemoteTerminate { code, .. } | StreamError::StreamError { code, .. }
                        if *code == Code::H3_REQUEST_REJECTED
                );
            if retry || error.is_connection_error() {
                self.0.retired.store(true, Relaxed);
            }
            OpenError {
                source: io::Error::other(error),
                retry,
            }
        })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

type ReceiveHead = Pin<Box<dyn Future<Output = io::Result<ReceiveBody>> + Send>>;

enum ResponseBody {
    Waiting(ReceiveHead),
    Reading(ReceiveBody),
    Ended,
}

/// A logical CONNECT request whose upload may start before the response headers arrive.
pub struct H3BodyStream {
    send: RequestStream<Transmit, Bytes>,
    response: ResponseBody,
    write_finished: bool,
    _lease: Lease,
}

impl H3BodyStream {
    fn new(stream: RequestStream<Bidi, Bytes>, lease: Lease, timer: Option<HealthTimer>) -> Self {
        let (send, receive) = stream.split();
        let mut receive = ReceiveBody::new(receive);
        let receive_head = async move {
            let status = receive
                .stream
                .recv_response()
                .await
                .map_err(io::Error::other)?
                .status();
            if status != StatusCode::OK {
                return Err(io::Error::other(format!(
                    "unexpected status code: {}",
                    status.as_u16()
                )));
            }
            Ok(receive)
        };
        let response: ReceiveHead = if let Some(timer) = timer {
            let mut tasks = JoinSet::new();
            tasks.spawn(async move {
                let body = receive_head.await?;
                timer.reset();
                Ok(body)
            });
            Box::pin(async move {
                tasks
                    .join_next()
                    .await
                    .ok_or(io::ErrorKind::BrokenPipe)?
                    .map_err(io::Error::other)?
            })
        } else {
            Box::pin(receive_head)
        };
        Self {
            send,
            response: ResponseBody::Waiting(response),
            write_finished: false,
            _lease: lease,
        }
    }

    fn stop_upload(&mut self) {
        if !self.write_finished {
            self.send.stop_stream(Code::H3_REQUEST_CANCELLED);
            self.write_finished = true;
        }
    }
}

impl AsyncRead for H3BodyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let ResponseBody::Waiting(response) = &mut self.response {
            let response = ready!(response.as_mut().poll(cx));
            match response {
                Ok(body) => self.response = ResponseBody::Reading(body),
                Err(error) => {
                    self.response = ResponseBody::Ended;
                    self.stop_upload();
                    return Poll::Ready(Err(error));
                }
            }
        }
        match &mut self.response {
            ResponseBody::Reading(body) => body.poll_read(cx, out),
            _ => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for H3BodyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(self.send.poll_send_ready(cx)).map_err(io::Error::other)?;
        let count = input.len().min(WRITE_CHUNK);
        self.send
            .start_send_data(Bytes::copy_from_slice(&input[..count]))
            .map_err(io::Error::other)?;
        if let Poll::Ready(result) = self.send.poll_send_ready(cx) {
            result.map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.poll_send_ready(cx).map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_finished {
            ready!(self.send.poll_finish(cx)).map_err(io::Error::other)?;
            self.write_finished = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for H3BodyStream {
    fn drop(&mut self) {
        self.stop_upload();
    }
}

struct ReceiveBody {
    stream: Box<RequestStream<Receive, Bytes>>,
    buffered: Bytes,
    ended: bool,
}

impl ReceiveBody {
    fn new(stream: RequestStream<Receive, Bytes>) -> Self {
        Self {
            stream: Box::new(stream),
            buffered: Bytes::new(),
            ended: false,
        }
    }

    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.ended {
            return Poll::Ready(Ok(()));
        }
        while self.buffered.is_empty() {
            let Some(mut data) =
                ready!(self.stream.poll_recv_data(cx)).map_err(io::Error::other)?
            else {
                self.ended = true;
                return Poll::Ready(Ok(()));
            };
            self.buffered = data.copy_to_bytes(data.remaining());
        }
        let count = out.remaining().min(self.buffered.len());
        out.put_slice(&self.buffered.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl Drop for ReceiveBody {
    fn drop(&mut self) {
        if !self.ended {
            self.stream.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
    }
}
