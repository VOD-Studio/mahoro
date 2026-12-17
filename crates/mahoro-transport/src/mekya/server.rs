use mahoro_common::atomic::AtomicU64;
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::alphabet::URL_SAFE;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};
use bytes::{Buf, Bytes, BytesMut};
use http::header::HeaderValue;
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mahoro_common::structure::{DynValue, StructureDecoder};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout};

use super::{BUNDLE_OVERHEAD, append_packet};
use crate::grpc;
use crate::mkcp::{self, DatagramReply, RelayedPacket};

const HTTP_TIMEOUT: Duration = Duration::from_secs(240);
const SESSION_ID: GeneralPurpose =
    GeneralPurpose::new(&URL_SAFE, NO_PAD.with_decode_allow_trailing_bits(true));
const RECEIVE_PACKET_SIZE: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerOptions {
    pub kcp: mkcp::Config,
    pub max_write_size: usize,
    pub max_write_duration: Duration,
    pub max_simultaneous_write_connection: usize,
    pub packet_writing_buffer: usize,
}

impl ServerOptions {
    pub fn decode(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let number = |key| {
            fields
                .get_i64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        // The reference also accepts the client settings in the listener map.
        fields
            .get_string_opt("url")
            .map_err(|error| error.to_string())?;
        for key in [
            "h2-pool-size",
            "max-write-delay",
            "max-request-size",
            "polling-interval-initial",
        ] {
            number(key)?;
        }
        let kcp = match fields.get("kcp") {
            None | Some(DynValue::Null) => mkcp::Config::default(),
            Some(DynValue::Map(kcp)) => {
                let fields = StructureDecoder::new_proxy_or_inbound(kcp);
                fields
                    .get_bool_opt("enable")
                    .map_err(|error| error.to_string())?;
                mkcp::Config::decode(&fields)?
            }
            Some(_) => return Err("'kcp' is not a map".to_owned()),
        };
        let buffer = number("packet-writing-buffer")?;
        if usize::try_from(buffer).is_err() {
            return Err("'packet-writing-buffer' is outside the supported range".to_owned());
        }
        Ok(Self::from_limits(
            kcp,
            number("max-write-size")?,
            number("max-write-duration-ms")?,
            number("max-simultaneous-write-connection")?,
            buffer,
        ))
    }

    /// Convert signed listener limits after decoding the configuration.
    #[must_use]
    pub fn from_limits(
        kcp: mkcp::Config,
        max_write_size: i64,
        max_write_duration_ms: i64,
        max_simultaneous_write_connection: i64,
        packet_writing_buffer: i64,
    ) -> Self {
        let size = |n: i64| usize::try_from(n.max(0)).unwrap_or(usize::MAX);
        let nanos = max_write_duration_ms.wrapping_mul(1_000_000);
        Self {
            kcp,
            max_write_size: size(max_write_size),
            max_write_duration: Duration::from_nanos(nanos.max(0) as u64),
            max_simultaneous_write_connection: size(max_simultaneous_write_connection),
            // Invalid channel capacities are rejected by validate() before binding.
            packet_writing_buffer: usize::try_from(packet_writing_buffer).unwrap_or(usize::MAX),
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        self.kcp.validate()?;
        if self.packet_writing_buffer > tokio::sync::Semaphore::MAX_PERMITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "'packet-writing-buffer' is outside the supported range",
            ));
        }
        Ok(())
    }
}

/// Accepts reliable streams arriving through Mekya HTTP connections.
pub struct Server {
    listener: mkcp::Listener,
    sessions: Sessions,
}

impl Server {
    pub fn new(local: SocketAddr, options: ServerOptions) -> io::Result<Self> {
        options.validate()?;
        let (send, receive) = mpsc::channel(16);
        let listener = mkcp::Listener::listen_relay(receive, local, options.kcp.clone())?;
        Ok(Self {
            listener,
            sessions: Sessions(Arc::new(Dispatcher {
                options,
                incoming: send,
                entries: Mutex::new(SessionTable {
                    by_id: HashMap::new(),
                    next_cleanup: Instant::now() + HTTP_TIMEOUT,
                    next_route: 0,
                }),
            })),
        })
    }

    pub fn sessions(&self) -> Sessions {
        self.sessions.clone()
    }

    pub async fn accept(&mut self) -> io::Result<mkcp::Stream> {
        self.listener.accept().await
    }

    pub async fn shutdown(self) {
        self.listener.shutdown().await;
    }
}

#[derive(Clone)]
pub struct Sessions(Arc<Dispatcher>);

impl Sessions {
    /// Serve HTTP/1.1 or HTTP/2 on the supplied connection, after any outer TLS handshake.
    pub async fn serve(
        self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        peer: SocketAddr,
    ) {
        self.serve_with_alpn(stream, peer, false).await;
    }

    /// If the TLS handshake selected h2, send SETTINGS without waiting for the client preface.
    pub async fn serve_with_alpn(
        self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        peer: SocketAddr,
        http2_alpn: bool,
    ) {
        self.serve_with_alpn_inner(Box::new(stream), peer, http2_alpn)
            .await;
    }

    async fn serve_with_alpn_inner(
        self,
        mut stream: Box<dyn crate::sing_mux::MuxStream>,
        peer: SocketAddr,
        http2_alpn: bool,
    ) {
        let (h2, prefix) = if http2_alpn {
            (true, Vec::new())
        } else {
            let Ok(selection) = grpc::peek_http2(&mut stream).await else {
                return;
            };
            selection
        };
        let service = service_fn(move |mut request: Request<Incoming>| {
            let dispatcher = self.0.clone();
            async move {
                if let Some(response) =
                    grpc::http1::preflight(&mut request, || Full::new(Bytes::new()).boxed()).await
                {
                    return Ok::<_, Infallible>(response);
                }
                let head = request.method() == http::Method::HEAD;
                let mut reply = dispatcher.handle(request, peer).await;
                if h2 {
                    let size = reply.body().size_hint().exact();
                    grpc::buffered_http2(&mut reply, head, size, || {
                        Full::new(Bytes::new()).boxed()
                    });
                }
                Ok::<_, Infallible>(reply)
            }
        });
        let (reader, writer) = tokio::io::split(stream);
        let io = TokioIo::new(tokio::io::join(
            AsyncReadExt::chain(prefix.as_slice(), reader),
            writer,
        ));
        if h2 {
            let _ = grpc::http2_builder(http2_alpn, HTTP_TIMEOUT)
                .serve_connection(io, service)
                .await;
        } else {
            let _ = grpc::http1::builder(HTTP_TIMEOUT)
                .header_read_timeout(HTTP_TIMEOUT)
                .serve_connection(io, service)
                .await;
        }
    }
}

type ResponseBody = BoxBody<Bytes, Infallible>;

struct Dispatcher {
    options: ServerOptions,
    incoming: mpsc::Sender<RelayedPacket>,
    entries: Mutex<SessionTable>,
}

struct SessionTable {
    by_id: HashMap<Vec<u8>, (Arc<Session>, Instant)>,
    next_cleanup: Instant,
    next_route: u64,
}

impl Dispatcher {
    async fn handle(&self, request: Request<Incoming>, peer: SocketAddr) -> Response<ResponseBody> {
        let encoded = request
            .headers()
            .get("X-Session-ID")
            .map_or(&[][..], |id| id.as_bytes());
        let Ok(session_id) = SESSION_ID.decode(encoded) else {
            return http_error(StatusCode::BAD_REQUEST, "invalid session id");
        };
        let mut body = match timeout(HTTP_TIMEOUT, request.into_body().collect()).await {
            Ok(Ok(body)) => body.aggregate(),
            Ok(Err(error)) => return http_error(StatusCode::BAD_REQUEST, &error.to_string()),
            Err(_) => return http_error(StatusCode::BAD_REQUEST, "i/o timeout"),
        };
        let session = self.session(session_id, peer);
        while body.has_remaining() {
            if body.remaining() < BUNDLE_OVERHEAD {
                return http_error(StatusCode::BAD_REQUEST, "unexpected EOF");
            }
            let len = usize::from(body.get_u16());
            if body.remaining() < len {
                let error = if body.has_remaining() {
                    "unexpected EOF"
                } else {
                    "EOF"
                };
                return http_error(StatusCode::BAD_REQUEST, error);
            }
            let payload = body.copy_to_bytes(len);
            let packet = RelayedPacket {
                payload: payload.slice(..payload.len().min(RECEIVE_PACKET_SIZE)),
                route: session.route,
                peer: session.peer,
                reply: session.clone(),
            };
            if self.incoming.send(packet).await.is_err() {
                return http_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "use of closed network connection",
                );
            }
        }
        let (send, mut receive) = mpsc::channel(1);
        let window = Writer::start(session, self.options.max_simultaneous_write_connection);
        tokio::spawn(window.write(
            send,
            self.options.max_write_size,
            self.options.max_write_duration.min(HTTP_TIMEOUT),
        ));
        // A poll only flushes the status with its first packet. An empty
        // poll returns Content-Length: 0 when the write window closes.
        let Some(first) = receive.recv().await else {
            return Response::new(Full::new(Bytes::new()).boxed());
        };
        Response::new(
            PollBody {
                first: Some(first),
                receive,
            }
            .boxed(),
        )
    }

    fn session(&self, id: Vec<u8>, peer: SocketAddr) -> Arc<Session> {
        let now = Instant::now();
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if now >= entries.next_cleanup {
            entries.by_id.retain(|_, (session, last_poll)| {
                now.duration_since(*last_poll) < HTTP_TIMEOUT || Arc::strong_count(session) > 1
            });
            entries.next_cleanup = now + HTTP_TIMEOUT;
        }
        if let Some((session, last_poll)) = entries.by_id.get_mut(&id) {
            *last_poll = now;
            return session.clone();
        }
        let route = entries.next_route;
        entries.next_route = route.wrapping_add(1);
        let session = Arc::new(Session {
            route,
            peer,
            outgoing: Replies::new(self.options.packet_writing_buffer),
            writers: Mutex::new(VecDeque::new()),
            next_writer: AtomicU64::new(0),
        });
        entries.by_id.insert(id, (session.clone(), now));
        session
    }
}

fn http_error(status: StatusCode, message: &str) -> Response<ResponseBody> {
    let mut response = Response::new(Full::new(Bytes::from(format!("{message}\n"))).boxed());
    *response.status_mut() = status;
    response.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

struct PollBody {
    first: Option<Bytes>,
    receive: mpsc::Receiver<Bytes>,
}

impl Body for PollBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if let Some(first) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(first))));
        }
        self.receive
            .poll_recv(cx)
            .map(|packet| packet.map(|data| Ok(Frame::data(data))))
    }
}

struct Session {
    route: u64,
    peer: SocketAddr,
    outgoing: Replies,
    writers: Mutex<VecDeque<(u64, oneshot::Sender<()>)>>,
    next_writer: AtomicU64,
}

impl DatagramReply for Session {
    fn send(&self, packet: &[u8]) {
        self.outgoing.send(packet);
    }
}

enum Replies {
    Buffered {
        send: mpsc::Sender<Bytes>,
        receive: AsyncMutex<mpsc::Receiver<Bytes>>,
    },
    Rendezvous {
        reader: AsyncMutex<()>,
        pending: Mutex<Option<oneshot::Sender<Bytes>>>,
    },
}

impl Replies {
    fn new(capacity: usize) -> Self {
        if capacity == 0 {
            Self::Rendezvous {
                reader: AsyncMutex::new(()),
                pending: Mutex::new(None),
            }
        } else {
            let (send, receive) = mpsc::channel(capacity);
            Self::Buffered {
                send,
                receive: AsyncMutex::new(receive),
            }
        }
    }

    fn send(&self, packet: &[u8]) {
        match self {
            Self::Buffered { send, .. } => {
                if let Ok(permit) = send.try_reserve() {
                    permit.send(Bytes::copy_from_slice(packet));
                }
            }
            Self::Rendezvous { pending, .. } => {
                let write = pending
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .take();
                if let Some(write) = write {
                    let _ = write.send(Bytes::copy_from_slice(packet));
                }
            }
        }
    }

    async fn recv(&self) -> Option<Bytes> {
        match self {
            Self::Buffered { receive, .. } => receive.lock().await.recv().await,
            Self::Rendezvous { reader, pending } => {
                let _reader = reader.lock().await;
                let (send, receive) = oneshot::channel();
                *pending.lock().unwrap_or_else(|error| error.into_inner()) = Some(send);
                receive.await.ok()
            }
        }
    }
}

struct Writer {
    session: Arc<Session>,
    id: u64,
    stop: oneshot::Receiver<()>,
}

impl Writer {
    fn start(session: Arc<Session>, limit: usize) -> Self {
        let id = session.next_writer.fetch_add(1, Ordering::Relaxed);
        let (stop, stopped) = oneshot::channel();
        {
            let mut writers = session
                .writers
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            writers.push_back((id, stop));
            if limit != 0 && writers.len() > limit {
                writers.pop_front();
            }
        }
        Self {
            session,
            id,
            stop: stopped,
        }
    }

    async fn write(mut self, body: mpsc::Sender<Bytes>, limit: usize, duration: Duration) {
        let timer = sleep(duration);
        tokio::pin!(timer);
        let mut written = 0;
        loop {
            let permit = tokio::select! {
                _ = &mut self.stop => break,
                _ = &mut timer => break,
                permit = body.reserve() => {
                    let Ok(permit) = permit else { break };
                    permit
                }
            };
            let packet = tokio::select! {
                _ = &mut self.stop => break,
                _ = &mut timer => break,
                _ = body.closed() => break,
                packet = self.session.outgoing.recv() => {
                    let Some(packet) = packet else { break };
                    packet
                }
            };
            let mut frame = BytesMut::with_capacity(BUNDLE_OVERHEAD + packet.len());
            if append_packet(&mut frame, &packet).is_err() {
                break;
            }
            written += frame.len();
            permit.send(frame.freeze());
            if limit != 0 && written >= limit {
                break;
            }
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        let mut writers = self
            .session
            .writers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        writers.retain(|(id, _)| *id != self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn mekya_http2_starts_after_alpn_and_allows_four_idle_minutes() {
        use tokio::io::{AsyncWriteExt, duplex};

        let addr = SocketAddr::from(([127, 0, 0, 1], 1));
        let server = Server::new(
            addr,
            ServerOptions {
                kcp: mkcp::Config::default(),
                max_write_size: 0,
                max_write_duration: Duration::from_millis(100),
                max_simultaneous_write_connection: 0,
                packet_writing_buffer: 0,
            },
        )
        .unwrap();
        let (mut client, transport) = duplex(1024);
        let task = tokio::spawn(server.sessions().serve_with_alpn(transport, addr, true));
        let mut header = [0; 9];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..4], &[0, 0, 30, 4]);
        let mut settings = [0; 30];
        client.read_exact(&mut settings).await.unwrap();
        client.write_all(grpc::H2_PREFACE).await.unwrap();
        client
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0])
            .await
            .unwrap();
        let start = Instant::now();
        loop {
            client.read_exact(&mut header).await.unwrap();
            if header[3] == 7 {
                assert_eq!(start.elapsed(), HTTP_TIMEOUT);
                break;
            }
            let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
            client.read_exact(&mut vec![0; len]).await.unwrap();
        }
        drop(client);
        task.await.unwrap();
        server.shutdown().await;
    }

    #[tokio::test]
    async fn newer_writer_replaces_the_oldest_http_response() {
        let session = Arc::new(Session {
            route: 0,
            peer: SocketAddr::from(([127, 0, 0, 1], 1)),
            outgoing: Replies::new(1),
            writers: Mutex::new(VecDeque::new()),
            next_writer: AtomicU64::new(0),
        });
        let mut oldest = Writer::start(session.clone(), 2);
        let mut recent = Writer::start(session.clone(), 2);
        let mut newest = Writer::start(session, 2);
        assert_eq!(
            oldest.stop.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
        assert_eq!(
            recent.stop.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        assert_eq!(
            newest.stop.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
    }

    #[tokio::test]
    async fn unbuffered_replies_require_a_waiting_response() {
        let replies = Replies::new(0);
        replies.send(b"no reader");
        let waiting = replies.recv();
        tokio::pin!(waiting);
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("an unbuffered reply was queued"),
            _ = std::future::ready(()) => {}
        }
        replies.send(b"delivered");
        assert_eq!(waiting.await.unwrap(), b"delivered"[..]);
    }
}
