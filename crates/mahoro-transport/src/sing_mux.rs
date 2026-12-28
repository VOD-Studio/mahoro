//! sing-mux session negotiation and per-stream framing.

mod brutal;
mod client;
mod padding;
mod yamux_client;
mod yamux_keepalive;

use std::future::{Future, poll_fn};
use std::io;
use std::time::Duration;

use bytes::Bytes;
use h2::server;
use http::Response;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use crate::h2stream::Http2Stream;
use crate::packet_stream::PacketMode;
use crate::socks5::SocksAddr;
use padding::PaddingStream;

pub type ReplyStream<IO> = crate::response_prefix::ResponsePrefix<IO, 1>;

pub use brutal::{BrutalRates, exchange_brutal};
pub use client::{ClientStream, MuxCarrier, MuxClient, MuxDatagrams};

pub const DESTINATION: &str = "sp.mux.sing-box.arpa";
pub const DESTINATION_PORT: u16 = 444;
pub const BRUTAL_EXCHANGE: &str = "_BrutalBwExchange";
const H2MUX_ID: u8 = 2;
const SMUX_ID: u8 = 0;
const YAMUX_ID: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Smux,
    Yamux,
    H2Mux,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MuxOptions {
    pub padding: bool,
    pub brutal: Option<BrutalRates>,
}

pub struct Session {
    pub protocol: Protocol,
    pub padded: bool,
}

pub trait MuxStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> MuxStream for T {}

type BoxFuture = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

/// Negotiates the session before accepting individual proxy streams.
pub async fn serve<IO, Handle, Task>(
    mut io: IO,
    require_padding: bool,
    handle: Handle,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
    Handle: Fn(Box<dyn MuxStream>, Session) -> Task + Send,
    Task: Future<Output = ()> + Send + 'static,
{
    let mut handle = move |stream: Box<dyn MuxStream>, session: Session| -> BoxFuture {
        Box::pin(handle(stream, session))
    };
    serve_inner(&mut io, require_padding, &mut handle).await
}

async fn serve_inner(
    io: &mut dyn MuxStream,
    require_padding: bool,
    handle: &mut (dyn FnMut(Box<dyn MuxStream>, Session) -> BoxFuture + Send),
) -> io::Result<()> {
    let version = io.read_u8().await?;
    if version > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported sing-mux version",
        ));
    }
    let protocol = io.read_u8().await?;
    let padded = version == 1 && io.read_u8().await? != 0;
    if padded {
        let length = u64::from(io.read_u16().await?);
        let discarded =
            tokio::io::copy(&mut (&mut *io).take(length), &mut tokio::io::sink()).await?;
        if discarded != length {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    } else if require_padding {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-padded connection rejected",
        ));
    }
    let mut padded_stream;
    let io: &mut dyn MuxStream = if padded {
        padded_stream = PaddingStream::new(io);
        &mut padded_stream
    } else {
        io
    };
    serve_protocol(io, protocol, padded, handle).await
}

async fn serve_protocol(
    io: &mut dyn MuxStream,
    protocol: u8,
    padded: bool,
    handle: &mut (dyn FnMut(Box<dyn MuxStream>, Session) -> BoxFuture + Send),
) -> io::Result<()> {
    match protocol {
        SMUX_ID => {
            crate::smux::serve(io, |stream| {
                handle(
                    Box::new(stream),
                    Session {
                        protocol: Protocol::Smux,
                        padded,
                    },
                )
            })
            .await
        }
        YAMUX_ID => {
            serve_yamux(io, &mut |stream| {
                handle(
                    stream,
                    Session {
                        protocol: Protocol::Yamux,
                        padded,
                    },
                )
            })
            .await
        }
        H2MUX_ID => {
            serve_h2mux(io, &mut |stream| {
                handle(
                    Box::new(stream),
                    Session {
                        protocol: Protocol::H2Mux,
                        padded,
                    },
                )
            })
            .await
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported sing-mux protocol",
        )),
    }
}

/// Let accepted bytes drain on carrier EOF. A stalled destination must not
/// retain the stream and its runtime after the carrier has gone away. Dropping
/// the parent future at any point also drops the set, aborting its children.
pub(crate) async fn finish_streams(
    mut streams: JoinSet<()>,
    result: io::Result<()>,
) -> io::Result<()> {
    let drain = async {
        while let Some(joined) = streams.join_next().await {
            joined.map_err(io::Error::other)?;
        }
        Ok(())
    };
    match timeout(Duration::from_secs(1), drain).await {
        Ok(drained) => result.and(drained),
        Err(_) => result.and(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "mux stream drain timed out",
        ))),
    }
}

async fn serve_yamux(
    io: &mut dyn MuxStream,
    handle: &mut (dyn FnMut(Box<dyn MuxStream>) -> BoxFuture + Send),
) -> io::Result<()> {
    const MAX_STREAMS: usize = 1000;
    let mut config = yamux::Config::default();
    // One spare slot lets us reset a single overflow stream without closing the session.
    config.set_max_num_streams(MAX_STREAMS + 1);
    let io = yamux_keepalive::KeepaliveIo::new(io);
    let mut connection = yamux::Connection::new(io.compat(), config, yamux::Mode::Server);
    let mut streams = JoinSet::new();
    // Polling the session also drives reads and writes for its active children.
    let result = loop {
        let accepted = tokio::select! {
            biased;
            Some(joined) = streams.join_next(), if !streams.is_empty() => {
                joined.map_err(io::Error::other)?;
                continue;
            }
            stream = poll_fn(|cx| connection.poll_next_inbound(cx)) => stream,
        };
        match accepted {
            Some(Ok(stream)) if streams.len() < MAX_STREAMS => {
                streams.spawn(handle(Box::new(stream.compat())));
            }
            Some(Ok(_)) => {}
            Some(Err(error)) => break Err(io::Error::other(error)),
            None => break Ok(()),
        }
    };
    drop(connection);
    finish_streams(streams, result).await
}

async fn serve_h2mux(
    io: &mut dyn MuxStream,
    handle: &mut (dyn FnMut(Http2Stream) -> BoxFuture + Send),
) -> io::Result<()> {
    const MAX_STREAMS: u32 = 250;
    let idle = Duration::from_secs(30);
    let mut connection: server::Connection<_, Bytes> = timeout(
        idle,
        server::Builder::new()
            .max_concurrent_streams(MAX_STREAMS)
            .max_frame_size(32 * 1024)
            .initial_window_size(1024 * 1024)
            .initial_connection_window_size(1024 * 1024)
            .handshake(io),
    )
    .await?
    .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    let result = loop {
        let accepted = tokio::select! {
            biased;
            Some(joined) = streams.join_next(), if !streams.is_empty() => {
                joined.map_err(io::Error::other)?;
                continue;
            }
            request = connection.accept() => request,
            () = sleep(idle), if streams.is_empty() => {
                connection.graceful_shutdown();
                let _ = timeout(
                    Duration::from_secs(1),
                    poll_fn(|cx| connection.poll_closed(cx)),
                ).await;
                break Ok(());
            }
        };
        let (request, mut reply) = match accepted {
            Some(Ok(request)) => request,
            Some(Err(error)) => break Err(io::Error::other(error)),
            None => break Ok(()),
        };
        // A peer can reset the HTTP/2 stream while its handler is still
        // dialing upstream. Limit handlers as well as wire streams.
        if streams.len() >= MAX_STREAMS as usize {
            reply.send_reset(h2::Reason::REFUSED_STREAM);
        } else if let Ok(send) = reply.send_response(Response::new(()), false) {
            streams.spawn(handle(Http2Stream::from_bodies(send, request.into_body())));
        }
    };
    drop(connection);
    finish_streams(streams, result).await
}

#[tokio::test(start_paused = true)]
async fn broken_yamux_and_h2mux_carriers_release_blocked_handlers() {
    use tokio::io::AsyncWriteExt;
    use tokio::sync::mpsc;

    for protocol in [YAMUX_ID, H2MUX_ID] {
        let (mut client, carrier) = tokio::io::duplex(8192);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let server = tokio::spawn(serve(carrier, false, move |stream, _| {
            let tx = tx.clone();
            async move {
                tx.send(()).unwrap();
                std::future::pending::<()>().await;
                drop((stream, tx));
            }
        }));
        client.write_all(&[0, protocol]).await.unwrap();
        if protocol == YAMUX_ID {
            client
                .write_all(&[0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 1])
                .await
                .unwrap();
            assert_eq!(
                timeout(Duration::from_secs(1), rx.recv()).await.unwrap(),
                Some(())
            );
            drop(client);
        } else {
            let (mut send, driver) = h2::client::handshake(client).await.unwrap();
            let driver = tokio::spawn(driver);
            let request = http::Request::get("https://localhost/").body(()).unwrap();
            let (_reply, _body) = send.send_request(request, false).unwrap();
            assert_eq!(
                timeout(Duration::from_secs(1), rx.recv()).await.unwrap(),
                Some(())
            );
            driver.abort();
            assert!(driver.await.unwrap_err().is_cancelled());
        }
        let result = timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
        assert_eq!(
            timeout(Duration::from_millis(1), rx.recv()).await.unwrap(),
            None
        );
    }
}

pub enum StreamRequest {
    Tcp(SocksAddr),
    Udp(PacketMode),
}

impl StreamRequest {
    pub async fn read(io: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let flags = io.read_u16().await?;
        let destination = SocksAddr::read_async(io).await?;
        Ok(if flags & 1 == 0 {
            Self::Tcp(destination)
        } else if flags & 2 == 0 {
            Self::Udp(PacketMode::fixed(destination))
        } else {
            Self::Udp(PacketMode::socks5(&destination))
        })
    }
}
