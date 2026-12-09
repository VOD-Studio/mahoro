use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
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
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use mahoro_common::structure::{DynValue, StructureDecoder};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout};

use super::{BUNDLE_OVERHEAD, append_packet};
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
        let size =
            |key| number(key).map(|value| usize::try_from(value.max(0)).unwrap_or(usize::MAX));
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
        let packet_writing_buffer = usize::try_from(number("packet-writing-buffer")?)
            .map_err(|_| "'packet-writing-buffer' is outside the supported range".to_owned())?;
        Ok(Self {
            kcp,
            max_write_size: size("max-write-size")?,
            max_write_duration: Duration::from_millis(
                number("max-write-duration-ms")?.max(0) as u64
            ),
            max_simultaneous_write_connection: size("max-simultaneous-write-connection")?,
            packet_writing_buffer,
        })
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
        let mut server = auto::Builder::new(TokioExecutor::new());
        server
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HTTP_TIMEOUT);
        let _ = server
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |request| {
                    let dispatcher = self.0.clone();
                    async move { Ok::<_, Infallible>(dispatcher.handle(request, peer).await) }
                }),
            )
            .await;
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
        let (send, receive) = mpsc::channel(1);
        let window = Writer::start(session, self.options.max_simultaneous_write_connection);
        tokio::spawn(window.write(
            send,
            self.options.max_write_size,
            self.options.max_write_duration.min(HTTP_TIMEOUT),
        ));
        Response::new(PollBody(receive).boxed())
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

struct PollBody(mpsc::Receiver<Bytes>);

impl Body for PollBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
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
