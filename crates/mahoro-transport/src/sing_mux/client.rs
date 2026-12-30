use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use http::{Method, Request, Version};
use mahoro_net::tcp_brutal::BrutalSocket;
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::h2stream::Http2Stream;
use crate::h2stream::pool::H2Pool;
use crate::packet_stream::{PacketMode, PacketReader, PacketWriter};
use crate::smux::ClientSession as SmuxSession;
use crate::socks5::SocksAddr;
use crate::stream_limits::StreamLimits;

use super::padding::PaddingStream;
use super::yamux_client::ClientSession as YamuxSession;
use super::{
    BRUTAL_EXCHANGE, BrutalRates, H2MUX_ID, MuxOptions, MuxStream, Protocol, SMUX_ID, YAMUX_ID,
};

const TCP_TIMEOUT: Duration = Duration::from_secs(5);

/// Outbound sing-mux sessions and their proxy streams.
pub struct MuxClient {
    pool: SessionPool,
    options: MuxOptions,
}

/// TCP transport for a new sing-mux session and its optional socket control.
pub struct MuxCarrier<IO> {
    pub io: IO,
    pub peer: Option<IpAddr>,
    pub brutal_socket: Option<BrutalSocket>,
}

enum SessionPool {
    H2(H2Pool),
    Smux(StreamPool<SmuxSession>),
    Yamux(StreamPool<YamuxSession>),
}

type BoxedMux = Box<dyn MuxStream>;
type MuxChild = ClientStream<BoxedMux>;

impl MuxClient {
    pub fn new(
        protocol: Protocol,
        max_connections: i64,
        min_streams: i64,
        max_streams: i64,
        options: MuxOptions,
    ) -> Self {
        let limits = if options.brutal.is_some() {
            StreamLimits {
                max_connections: 1,
                ..Default::default()
            }
        } else {
            StreamLimits {
                max_connections,
                min_streams,
                max_streams,
            }
        };
        let pool = match protocol {
            Protocol::H2Mux => {
                let mut builder = h2::client::Builder::new();
                builder.max_frame_size(32 * 1024);
                SessionPool::H2(H2Pool::new(
                    limits,
                    Duration::from_secs(30),
                    builder,
                    options.brutal.is_none(),
                ))
            }
            Protocol::Smux => SessionPool::Smux(StreamPool::new(limits)),
            Protocol::Yamux => SessionPool::Yamux(StreamPool::new(limits)),
        };
        Self { pool, options }
    }

    async fn dial_session<IO, Connect>(
        &self,
        protocol: u8,
        dial: impl Fn() -> Connect,
    ) -> io::Result<MuxCarrier<BoxedMux>>
    where
        IO: MuxStream + 'static,
        Connect: Future<Output = io::Result<MuxCarrier<IO>>>,
    {
        timeout(TCP_TIMEOUT, async {
            let MuxCarrier {
                mut io,
                peer,
                brutal_socket,
            } = dial().await?;
            let padding = self.options.padding;
            let mut header = vec![u8::from(padding), protocol];
            if padding {
                let padding = rand::rng().random_range(256u16..768);
                header.push(1);
                header.extend_from_slice(&padding.to_be_bytes());
                header.resize(header.len() + usize::from(padding), 0);
            }
            io.write_all(&header).await?;
            io.flush().await?;
            let io: BoxedMux = if padding {
                Box::new(PaddingStream::new(io))
            } else {
                Box::new(io)
            };
            Ok(MuxCarrier {
                io,
                peer,
                brutal_socket,
            })
        })
        .await?
    }

    async fn open<IO, Dial, Connect>(&self, dial: Dial) -> io::Result<(BoxedMux, Option<IpAddr>)>
    where
        IO: MuxStream + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<MuxCarrier<IO>>>,
    {
        match self.open_once(&dial).await {
            Ok(stream) => Ok(stream),
            Err(_) => self.open_once(dial).await,
        }
    }

    async fn open_once<IO, Connect>(
        &self,
        dial: impl Fn() -> Connect,
    ) -> io::Result<(BoxedMux, Option<IpAddr>)>
    where
        IO: MuxStream + 'static,
        Connect: Future<Output = io::Result<MuxCarrier<IO>>>,
    {
        match &self.pool {
            SessionPool::H2(pool) => {
                let request = Request::builder()
                    .method(Method::CONNECT)
                    .version(Version::HTTP_2)
                    .uri("localhost")
                    .body(())
                    .map_err(io::Error::other)?;
                let brutal = self.options.brutal;
                let stream = pool
                    .open_with_setup(
                        request.clone(),
                        || async {
                            let carrier = self.dial_session(H2MUX_ID, &dial).await?;
                            let setup = brutal.map(|rates| (rates, carrier.brutal_socket));
                            Ok((carrier.io, carrier.peer, setup))
                        },
                        |lease, (rates, socket)| {
                            let request = request.clone();
                            async move {
                                timeout(TCP_TIMEOUT, async {
                                    let stream = lease.open(request).await?;
                                    let stream =
                                        Http2Stream::from_pending(stream, Some(TCP_TIMEOUT));
                                    negotiate_brutal(stream, rates, socket).await
                                })
                                .await?
                            }
                        },
                    )
                    .await?;
                let peer = stream.lease.peer();
                Ok((
                    Box::new(Http2Stream::from_pending(stream, Some(TCP_TIMEOUT))),
                    peer,
                ))
            }
            SessionPool::Smux(pool) => {
                pool.open(|| self.dial_session(SMUX_ID, &dial), self.options.brutal)
                    .await
            }
            SessionPool::Yamux(pool) => {
                pool.open(|| self.dial_session(YAMUX_ID, &dial), self.options.brutal)
                    .await
            }
        }
    }

    pub async fn connect_tcp<IO, Dial, Connect>(
        &self,
        destination: &SocksAddr,
        dial: Dial,
    ) -> io::Result<(MuxChild, Option<IpAddr>)>
    where
        IO: MuxStream + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<MuxCarrier<IO>>>,
    {
        let (stream, peer) = self.open(dial).await?;
        Ok((ClientStream::new(stream, 0, destination).await?, peer))
    }

    pub async fn connect_udp<IO, Dial, Connect>(
        &self,
        destination: SocketAddr,
        dial: Dial,
    ) -> io::Result<(MuxDatagrams, Option<IpAddr>)>
    where
        IO: MuxStream + 'static,
        Dial: Fn() -> Connect,
        Connect: Future<Output = io::Result<MuxCarrier<IO>>>,
    {
        let (stream, peer) = self.open(dial).await?;
        Ok((MuxDatagrams::new(stream, destination).await?, peer))
    }
}

async fn negotiate_brutal(
    io: impl MuxStream,
    rates: BrutalRates,
    socket: Option<BrutalSocket>,
) -> io::Result<()> {
    let destination = SocksAddr::Domain(BRUTAL_EXCHANGE.to_owned(), 0);
    let stream = ClientStream::new(io, 0, &destination).await?;
    let rate = rates
        .negotiate(stream)
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("brutal exchange: {error}")))?;
    // After the peer accepts, failure to set local socket options leaves the tunnel usable.
    if let Some(socket) = socket {
        let _ = socket.configure(rate);
    }
    Ok(())
}

struct StreamPool<S> {
    limits: StreamLimits,
    sessions: Mutex<Vec<Carrier<S>>>,
}

struct Carrier<S> {
    session: Arc<S>,
    peer: Option<IpAddr>,
}

trait StreamSession: Sized + Send + Sync + 'static {
    fn start(io: BoxedMux) -> Arc<Self>;
    fn is_closed(&self) -> bool;
    fn has_capacity(&self, _active: usize) -> bool {
        true
    }
    fn active_streams(&self) -> usize;
    fn reserve(
        self: &Arc<Self>,
    ) -> io::Result<impl Future<Output = io::Result<BoxedMux>> + Send + 'static>;
}

impl StreamSession for SmuxSession {
    fn start(io: BoxedMux) -> Arc<Self> {
        Self::start(io)
    }

    fn is_closed(&self) -> bool {
        !self.accepts_new_streams()
    }

    fn active_streams(&self) -> usize {
        self.active_streams()
    }

    fn reserve(
        self: &Arc<Self>,
    ) -> io::Result<impl Future<Output = io::Result<BoxedMux>> + Send + 'static> {
        let stream = self.reserve()?;
        Ok(async move { Ok(Box::new(stream.open().await?) as BoxedMux) })
    }
}

impl StreamSession for YamuxSession {
    fn start(io: BoxedMux) -> Arc<Self> {
        Self::start(io)
    }

    fn is_closed(&self) -> bool {
        self.is_closed()
    }

    fn has_capacity(&self, active: usize) -> bool {
        self.has_capacity(active)
    }

    fn active_streams(&self) -> usize {
        self.active_streams()
    }

    fn reserve(
        self: &Arc<Self>,
    ) -> io::Result<impl Future<Output = io::Result<BoxedMux>> + Send + 'static> {
        let stream = self.reserve();
        Ok(async move { Ok(Box::new(stream.open(TCP_TIMEOUT).await?) as BoxedMux) })
    }
}

impl<S: StreamSession> StreamPool<S> {
    fn new(limits: StreamLimits) -> Self {
        Self {
            limits,
            sessions: Mutex::default(),
        }
    }

    async fn open<Connect>(
        &self,
        dial: impl Fn() -> Connect,
        brutal: Option<BrutalRates>,
    ) -> io::Result<(BoxedMux, Option<IpAddr>)>
    where
        Connect: Future<Output = io::Result<MuxCarrier<BoxedMux>>>,
    {
        let (opening, peer) = {
            let mut sessions = self.sessions.lock().await;
            sessions.retain(|carrier| !carrier.session.is_closed());
            let existing = sessions
                .iter()
                .filter_map(|carrier| {
                    let active = carrier.session.active_streams();
                    carrier
                        .session
                        .has_capacity(active)
                        .then_some((active, carrier))
                })
                .min_by_key(|&(active, _)| active)
                .filter(|&(active, _)| self.limits.reuse(active, sessions.len()));
            if let Some((_, carrier)) = existing {
                (carrier.session.reserve()?, carrier.peer)
            } else {
                if self.limits.max_connections > 0
                    && sessions.len() as i64 >= self.limits.max_connections
                {
                    return Err(io::Error::other(
                        "all sing-mux sessions are at stream capacity",
                    ));
                }
                let MuxCarrier {
                    io,
                    peer,
                    brutal_socket,
                } = dial().await?;
                let session = S::start(io);
                if let Some(rates) = brutal {
                    timeout(TCP_TIMEOUT, async {
                        let stream = session.reserve()?.await?;
                        negotiate_brutal(stream, rates, brutal_socket).await
                    })
                    .await??;
                }
                let opening = session.reserve()?;
                sessions.push(Carrier { session, peer });
                (opening, peer)
            }
        };
        Ok((opening.await?, peer))
    }
}

pub struct MuxDatagrams {
    initial: SocketAddr,
    mode: PacketMode,
    reader: Mutex<PacketReader<ReadHalf<MuxChild>>>,
    writer: Mutex<PacketWriter<WriteHalf<MuxChild>>>,
}

impl MuxDatagrams {
    async fn new(stream: BoxedMux, initial: SocketAddr) -> io::Result<Self> {
        let destination = SocksAddr::from_socket_addr(initial);
        let stream = ClientStream::new(stream, 3, &destination).await?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(Self {
            initial,
            mode: PacketMode::socks5(&destination),
            reader: Mutex::new(PacketReader::new(reader)),
            writer: Mutex::new(PacketWriter::new(writer)),
        })
    }

    /// A cancelled partial send is completed by the next send (see [`PacketWriter`]).
    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let target = SocksAddr::from_socket_addr(target);
        self.writer
            .lock()
            .await
            .write(&self.mode, &target, payload)
            .await?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (size, source) = self
            .reader
            .lock()
            .await
            .receive(output, |data| self.mode.decode(data))
            .await?;
        Ok((size, source.sing_udp_source(self.initial)?))
    }
}

pub struct ClientStream<IO> {
    inner: IO,
    response: Response,
}

enum Response {
    Status,
    ErrorLength { length: u64, shift: u32 },
    ErrorMessage { text: Vec<u8>, remaining: u64 },
    Ready,
    Failed,
}

impl<IO: AsyncWrite + Unpin> ClientStream<IO> {
    async fn new(mut inner: IO, flags: u16, destination: &SocksAddr) -> io::Result<Self> {
        let mut header = flags.to_be_bytes().to_vec();
        destination.encode(&mut header)?;
        inner.write_all(&header).await?;
        inner.flush().await?;
        Ok(Self {
            inner,
            response: Response::Status,
        })
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ClientStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let stream = self.get_mut();
        loop {
            match &mut stream.response {
                Response::Ready => return Pin::new(&mut stream.inner).poll_read(cx, output),
                Response::Failed => return Poll::Ready(Ok(())),
                Response::Status => {
                    let status = ready!(read_byte(&mut stream.inner, cx))?;
                    stream.response = if status == 1 {
                        Response::ErrorLength {
                            length: 0,
                            shift: 0,
                        }
                    } else {
                        Response::Ready
                    };
                }
                Response::ErrorLength { length, shift } => {
                    let byte = ready!(read_byte(&mut stream.inner, cx))?;
                    if *shift == 63 && byte > 1 {
                        stream.response = Response::Failed;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid sing-mux error length",
                        )));
                    }
                    *length |= u64::from(byte & 0x7f) << *shift;
                    if byte < 128 {
                        stream.response = Response::ErrorMessage {
                            text: Vec::new(),
                            remaining: *length,
                        };
                    } else {
                        *shift += 7;
                    }
                }
                Response::ErrorMessage { text, remaining } => {
                    if *remaining > 0 {
                        let mut chunk = [0; 1024];
                        let length = (*remaining).min(chunk.len() as u64) as usize;
                        let mut message = ReadBuf::new(&mut chunk[..length]);
                        ready!(Pin::new(&mut stream.inner).poll_read(cx, &mut message))?;
                        if message.filled().is_empty() {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
                        text.extend_from_slice(message.filled());
                        *remaining -= message.filled().len() as u64;
                        continue;
                    }
                    let error = io::Error::other(format!(
                        "remote error: {}",
                        String::from_utf8_lossy(text)
                    ));
                    stream.response = Response::Failed;
                    return Poll::Ready(Err(error));
                }
            }
        }
    }
}

fn read_byte(io: &mut (impl AsyncRead + Unpin), cx: &mut Context<'_>) -> Poll<io::Result<u8>> {
    let mut byte = [0];
    let mut buffer = ReadBuf::new(&mut byte);
    ready!(Pin::new(io).poll_read(cx, &mut buffer))?;
    Poll::Ready(
        buffer
            .filled()
            .first()
            .copied()
            .ok_or(io::ErrorKind::UnexpectedEof.into()),
    )
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ClientStream<IO> {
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

#[cfg(test)]
mod tests {
    use std::future::ready;

    use futures_util::FutureExt;
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn udp_reply_source_preserves_the_mux_stream_after_a_hostname() {
        let initial = "127.0.0.1:53".parse().unwrap();
        let second = "[::1]:5353".parse().unwrap();
        let (io, mut peer) = tokio::io::duplex(256);
        let socket = MuxDatagrams::new(Box::new(io), initial).await.unwrap();
        peer.write_u8(0).await.unwrap(); // Successful stream response.
        let mode = PacketMode::socks5(&SocksAddr::from_socket_addr(initial));
        for (address, source, data) in [
            (SocksAddr::Domain("::1".into(), 5353), second, b"v6"),
            (SocksAddr::Domain("reply.test".into(), 54), initial, b"dn"),
            (SocksAddr::from_socket_addr(second), second, b"ip"),
        ] {
            mode.write(&mut peer, &address, data).await.unwrap();
            let mut output = [0; 2];
            assert_eq!(socket.recv_from(&mut output).await.unwrap(), (2, source));
            assert_eq!(&output, data);
        }
    }

    #[tokio::test]
    async fn cancelled_send_only_finishes_datagrams_that_started() {
        let (io, mut peer) = tokio::io::duplex(9);
        let target = "127.0.0.1:53".parse().unwrap();
        let socket = MuxDatagrams::new(Box::new(io), target).await.unwrap();

        // The handshake fills the pipe, so this send has no wire bytes to finish.
        assert!(socket.send_to(b"discard", target).now_or_never().is_none());
        let mut header = [0; 9];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [0, 3, 1, 127, 0, 0, 1, 0, 53]);

        // Now the address and length fit, but not the payload.
        assert!(socket.send_to(b"a", target).now_or_never().is_none());
        let mut wire = Vec::new();
        let (sent, read) = tokio::join!(
            async move { socket.send_to(b"b", target).await },
            peer.read_to_end(&mut wire)
        );
        assert_eq!(sent.unwrap(), 1);
        read.unwrap();
        assert_eq!(
            wire,
            [
                1, 127, 0, 0, 1, 0, 53, 0, 1, b'a', 1, 127, 0, 0, 1, 0, 53, 0, 1, b'b'
            ]
        );
    }

    #[tokio::test]
    async fn resumes_the_remote_error_after_a_partial_response() {
        let (io, mut peer) = tokio::io::duplex(512);
        let target = SocksAddr::from_socket_addr("127.0.0.1:443".parse().unwrap());
        let mut stream = ClientStream::new(io, 0, &target).await.unwrap();
        let mut header = [0; 9];
        peer.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [0, 0, 1, 127, 0, 0, 1, 1, 187]);

        peer.write_all(&[1, 128]).await.unwrap();
        let mut data = [0; 8];
        tokio::select! {
            biased;
            result = stream.read(&mut data) => panic!("incomplete response: {result:?}"),
            () = ready(()) => {}
        }
        peer.write_u8(1).await.unwrap();
        peer.write_all(&[b'x'; 128]).await.unwrap();
        let error = stream.read(&mut data).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("remote error: {}", "x".repeat(128))
        );
    }
}
