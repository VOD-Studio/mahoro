//! TrustTunnel CONNECT streams sharing HTTP/3 carriers.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use h3::client::{RequestStream, SendRequest};
use h3::error::{Code, StreamError};
use http::{Request, StatusCode};
use quinn_jls::{Connection, Endpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::{JoinHandle, JoinSet};

use crate::http_tunnel::client_h3::{self, ReceiveBody, SendBody};
use crate::hysteria2::http3::{Bidi, Open};
use crate::stream_limits::StreamLimits;
use crate::xhttp::QuicDialed;

use super::health::HealthTimer;
use super::health_status;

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
        let (sender, driver) = client_h3::start(&dialed.connection).await?;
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
        client_h3::close(&self.connection, &self.driver);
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
    send: SendBody,
    response: ResponseBody,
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
            send: SendBody::new(send),
            response: ResponseBody::Waiting(response),
            _lease: lease,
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
                    self.send.stop();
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
        self.send.poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.poll_shutdown(cx)
    }
}

impl Drop for H3BodyStream {
    fn drop(&mut self) {
        self.send.stop();
    }
}
