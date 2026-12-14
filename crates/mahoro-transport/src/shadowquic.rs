//! ShadowQUIC commands and association framing over an authenticated JLS QUIC connection.

mod brutal;
mod datagrams;
mod server;

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{BufMut, BytesMut};
use quinn_jls::crypto::rustls::HandshakeData;
use quinn_jls::{
    Connection, ConnectionError, Endpoint, RecvStream, SendStream, TransportConfig, VarInt,
};
use quinn_proto_jls::congestion::{
    BbrProfile, ControllerSwitch, MetaBbrV1Config, MetaBbrV2Config, MetaCubicConfig,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, Join, ReadBuf};
use tokio::time::{Instant, timeout_at};

use crate::socks5::SocksAddr;
use brutal::BrutalServer;
pub use brutal::{ClientBandwidth, ServerBandwidth};
pub use datagrams::Association;
use datagrams::Datagrams;
pub use server::{
    FALLBACK_IDLE_TIMEOUT, FallbackFlow, FallbackReply, Incoming, Server, ServerOptions,
};

const CONNECT: u8 = 1;
const ASSOCIATE_DATAGRAM: u8 = 3;
const ASSOCIATE_STREAM: u8 = 4;
const EXTENSION: u8 = 0xff;
const EXTENSION_CONNECTION: u64 = 1;
const EXTENSION_USER: u64 = 2;
const EXTENSION_BRUTAL: u64 = 0x6d69_686f_6d6f_0001;
const EXTENSION_GET_STATS: u8 = 0;
const EXTENSION_NOT_AVAILABLE: [u8; 2] = [1, 0];
const CONNECTION_STATS_SIZE: u32 = 26;

/// Configure the ShadowQUIC DATAGRAM advertisement, including the send-only sentinel.
pub fn configure_datagram_limit(config: &mut TransportConfig, configured: i64) -> io::Result<()> {
    let size = match configured {
        -1 => {
            config.datagram_send_only();
            return Ok(());
        }
        0 => 1400,
        size => size,
    };
    let limit = u64::try_from(size)
        .ok()
        .and_then(|size| VarInt::from_u64(size).ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid ShadowQUIC max-datagram-frame-size: {size}"),
            )
        })?;
    config.max_datagram_frame_size(limit);
    Ok(())
}

/// Configure the ShadowQUIC receive windows. Zero enables growth from the Mihomo defaults.
pub fn configure_receive_windows(config: &mut TransportConfig, stream: VarInt, connection: VarInt) {
    fn limits(configured: VarInt, default: u32) -> (VarInt, VarInt) {
        if configured.into_inner() == 0 {
            ((default / 10).into(), default.into())
        } else {
            (configured, configured)
        }
    }

    let (initial_stream, max_stream) = limits(stream, 15 * 1024 * 1024);
    let (initial_connection, max_connection) = limits(connection, 64 * 1024 * 1024);
    config
        .stream_receive_window(initial_stream)
        .receive_window(initial_connection)
        .receive_window_autotune(max_stream, max_connection);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CongestionOptions {
    Cubic(MetaCubicConfig),
    BbrV1(i64),
    BbrV2(MetaBbrV2Config),
}

impl CongestionOptions {
    pub fn from_config(controller: &str, cwnd: i64, profile: &str) -> Option<Self> {
        match controller {
            "cubic" => Some(Self::Cubic(MetaCubicConfig::Cubic)),
            "new_reno" => Some(Self::Cubic(MetaCubicConfig::NewReno)),
            "bbr_meta_v1" => Some(Self::BbrV1(cwnd)),
            "bbr" | "bbr_meta_v2" => Some(Self::automatic_bbr(cwnd, profile)),
            _ => None,
        }
    }

    pub(super) fn automatic_bbr(cwnd: i64, profile: &str) -> Self {
        Self::BbrV2(MetaBbrV2Config::new(cwnd, BbrProfile::from_name(profile)))
    }

    pub fn select(self, control: &ControllerSwitch) {
        match self {
            Self::Cubic(config) => control.select(Arc::new(config)),
            Self::BbrV1(cwnd) => control.select(Arc::new(MetaBbrV1Config::new(cwnd))),
            Self::BbrV2(config) => control.select(Arc::new(config)),
        }
    }
}

pub fn parse_versions(values: &[String]) -> Result<Vec<u32>, String> {
    parse_version_labels(values)
        .map_err(|value| format!("unsupported QUIC version {value:?} (supported: v1, v2)"))
}

/// Parses versions in order and returns the first unsupported label unchanged.
pub fn parse_version_labels(values: &[String]) -> Result<Vec<u32>, &str> {
    let mut versions = Vec::new();
    for label in values {
        let version = parse_version(label).ok_or(label.as_str())?;
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    if versions.is_empty() {
        versions.push(1);
    }
    Ok(versions)
}

fn parse_version(value: &str) -> Option<u32> {
    match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "v1" | "1" | "rfc9000" | "rfc-9000" => Some(1),
        "v2" | "2" | "rfc9369" | "rfc-9369" => Some(quinn_proto_jls::QUIC_VERSION_2),
        _ => None,
    }
}

/// A multiplexed connection. Active client streams retain their dialing endpoint.
pub struct Session {
    _endpoint: Option<Endpoint>,
    connection: Connection,
    datagrams: Arc<Datagrams>,
    early: bool,
    brutal: Option<BrutalServer>,
}

pub enum Request {
    Connect(SocksAddr, Stream),
    Associate(Association),
}

impl Session {
    pub fn client(endpoint: Endpoint, connection: Connection) -> Self {
        Self::new(Some(endpoint), connection)
    }

    pub fn early_client(
        endpoint: Endpoint,
        connection: Connection,
        deadline: Instant,
        on_authenticated: impl FnOnce() + Send + 'static,
    ) -> Self {
        let peer = connection.clone();
        tokio::spawn(async move {
            let authenticated = timeout_at(deadline, verify_early_peer(&peer)).await;
            match authenticated {
                Ok(Ok(())) => on_authenticated(),
                Err(_) => peer.close(0u32.into(), b"handshake timed out"),
                Ok(Err(_)) => {}
            }
        });
        let mut session = Self::client(endpoint, connection);
        session.early = true;
        session
    }

    fn new(endpoint: Option<Endpoint>, connection: Connection) -> Self {
        Self {
            _endpoint: endpoint,
            datagrams: Datagrams::new(&connection),
            connection,
            early: false,
            brutal: None,
        }
    }

    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.connection.close_reason()
    }

    /// The pinned client's packet-stream accept loop exits on Err0RTTRejected,
    /// retiring the carrier even if TLS subsequently finished successfully.
    pub fn early_data_rejected(&self) -> bool {
        self.early
            && self
                .connection
                .handshake_data()
                .and_then(|data| data.downcast::<HandshakeData>().ok())
                .and_then(|data| data.early_data_accepted)
                == Some(false)
    }

    /// Start the optional bandwidth extension alongside application streams.
    pub fn negotiate_bandwidth(&self, bandwidth: ClientBandwidth, control: ControllerSwitch) {
        if bandwidth.enabled() {
            let (connection, early) = (self.connection.clone(), self.early);
            tokio::spawn(async move {
                let _ = bandwidth.negotiate(connection, early, control).await;
            });
        }
    }

    pub fn verify_peer(connection: &Connection) -> io::Result<()> {
        if connection.is_jls() == Some(true) {
            return Ok(());
        }
        connection.close(0u32.into(), b"JLS authentication failed");
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "shadowquic: JLS authentication failed",
        ))
    }

    pub fn peer_ip(&self) -> IpAddr {
        self.connection.remote_address().ip().to_canonical()
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    pub fn local_ip(&self) -> Option<IpAddr> {
        self.connection.local_ip()
    }

    pub async fn accept_stream(&self) -> io::Result<(SendStream, RecvStream)> {
        self.connection.accept_bi().await.map_err(io::Error::other)
    }

    pub async fn read_request(
        self: &Arc<Self>,
        send: SendStream,
        mut receive: RecvStream,
    ) -> io::Result<Option<Request>> {
        let command = receive.read_u8().await?;
        let request = match command {
            CONNECT => {
                let target = SocksAddr::read_async(&mut receive).await?;
                Request::Connect(target, self.stream(send, receive))
            }
            ASSOCIATE_DATAGRAM | ASSOCIATE_STREAM => {
                SocksAddr::read_async(&mut receive).await?;
                Request::Associate(Association::new(
                    self,
                    send,
                    receive,
                    command == ASSOCIATE_STREAM,
                ))
            }
            EXTENSION => {
                self.handle_extension(send, receive).await?;
                return Ok(None);
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown ShadowQUIC command",
                ));
            }
        };
        Ok(Some(request))
    }

    async fn handle_extension(
        &self,
        mut send: SendStream,
        mut receive: RecvStream,
    ) -> io::Result<()> {
        let opcode = receive.read_u64().await?;
        let stats_requested = match opcode {
            EXTENSION_CONNECTION => receive.read_u8().await? == EXTENSION_GET_STATS,
            EXTENSION_USER => {
                receive.read_u8().await?;
                false
            }
            EXTENSION_BRUTAL => {
                if let Some(brutal) = &self.brutal {
                    return brutal.negotiate(send, receive).await;
                }
                return Ok(());
            }
            _ => false,
        };
        if stats_requested {
            let stats = self.connection.stats().path;
            let mut response = BytesMut::with_capacity(5 + CONNECTION_STATS_SIZE as usize);
            response.put_u8(0);
            response.put_u32(CONNECTION_STATS_SIZE);
            response.put_u64(stats.lost_packets);
            response.put_u64(stats.sent_packets);
            response.put_f64(stats.rtt.as_secs_f64() * 1_000.0);
            response.put_u16(stats.current_mtu);
            send.write_all(&response).await.map_err(io::Error::other)?;
        } else {
            send.write_all(&EXTENSION_NOT_AVAILABLE)
                .await
                .map_err(io::Error::other)?;
        }
        send.finish().map_err(io::Error::other)
    }

    pub async fn connect(self: &Arc<Self>, target: &SocksAddr) -> io::Result<Stream> {
        let (send, receive) = self.command(CONNECT, target).await?;
        Ok(self.stream(send, receive))
    }

    fn stream(self: &Arc<Self>, send: SendStream, receive: RecvStream) -> Stream {
        let authenticate: Option<VerifyPeer> = (self.early && receive.is_0rtt()).then(|| {
            let peer = self.connection.clone();
            Box::pin(async move { verify_early_peer(&peer).await }) as VerifyPeer
        });
        Stream {
            io: tokio::io::join(receive, send),
            authenticate,
            _session: self.clone(),
        }
    }

    pub async fn associate(self: &Arc<Self>, over_stream: bool) -> io::Result<Association> {
        let command = if over_stream {
            ASSOCIATE_STREAM
        } else {
            ASSOCIATE_DATAGRAM
        };
        let (send, receive) = self
            .command(command, &SocksAddr::Ipv4(Ipv4Addr::UNSPECIFIED, 0))
            .await?;
        Ok(Association::new(self, send, receive, over_stream))
    }

    async fn command(
        &self,
        command: u8,
        target: &SocksAddr,
    ) -> io::Result<(SendStream, RecvStream)> {
        let mut header = vec![command];
        target.encode(&mut header)?;
        let (mut send, receive) = self.connection.open_bi().await.map_err(io::Error::other)?;
        if self.early && !receive.is_0rtt() {
            Self::verify_peer(&self.connection)?;
            // The handshake can finish while open_bi is waiting for credit.
            if self.early_data_rejected() {
                return Err(io::Error::other("shadowquic: 0-RTT rejected"));
            }
        }
        send.write_all(&header).await.map_err(io::Error::other)?;
        Ok((send, receive))
    }
}

async fn verify_early_peer(peer: &Connection) -> io::Result<()> {
    peer.authenticated().await.map_err(io::Error::other)?;
    Session::verify_peer(peer)
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
    }
}

pub struct Stream {
    io: Join<RecvStream, SendStream>,
    authenticate: Option<VerifyPeer>,
    _session: Arc<Session>,
}

type VerifyPeer = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(authenticate) = &mut self.authenticate {
            let result = ready!(authenticate.as_mut().poll(cx));
            self.authenticate = None;
            result?;
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
