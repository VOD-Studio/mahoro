//! QUIC settings and socket lifecycle for TrustTunnel.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use http::{HeaderValue, Version};
use quinn_jls::crypto::ServerConfig as CryptoConfig;
use quinn_jls::{Connection, TransportConfig};
use tokio::net::UdpSocket;

use crate::http_tunnel::quic;
pub use crate::http_tunnel::quic::client_endpoint_config;
use crate::shadowquic::CongestionOptions;
use crate::socks5::SocksAddr;
use crate::xhttp::QuicDialed;

use super::client_h3::H3Pool;
use super::health::Pools;
use super::{
    ClientStream, Datagrams, Destination, HealthConnector, IcmpStream, authorization,
    client_limits, connect_request,
};

pub use super::client_h3::H3BodyStream;

pub struct Client {
    authorization: HeaderValue,
    pools: Pools<H3Pool>,
}

impl Client {
    pub fn new(
        username: &[u8],
        password: &[u8],
        max_connections: i64,
        min_streams: i64,
        max_streams: i64,
        health_check: bool,
    ) -> Self {
        Self {
            authorization: authorization(username, password),
            pools: Pools::new(
                client_limits(max_connections, min_streams, max_streams),
                health_check,
                |limits, _| H3Pool::new(limits),
            ),
        }
    }

    pub async fn dial<Dial, Connect>(
        &self,
        destination: &SocksAddr,
        dial: Dial,
        health_dial: impl FnOnce() -> HealthConnector<QuicDialed>,
    ) -> io::Result<(ClientStream<H3BodyStream>, Option<IpAddr>)>
    where
        Dial: Fn() -> Connect + Sync,
        Connect: Future<Output = io::Result<QuicDialed>> + Send,
    {
        self.open(Destination::Tcp(destination), dial, health_dial)
            .await
    }

    pub async fn listen_packets<Dial, Connect>(
        &self,
        dial: Dial,
        health_dial: impl FnOnce() -> HealthConnector<QuicDialed>,
    ) -> io::Result<(Datagrams<ClientStream<H3BodyStream>>, Option<IpAddr>)>
    where
        Dial: Fn() -> Connect + Sync,
        Connect: Future<Output = io::Result<QuicDialed>> + Send,
    {
        let (stream, peer) = self.open(Destination::Udp, dial, health_dial).await?;
        Ok((Datagrams::new(stream), peer))
    }

    pub async fn listen_icmp<Dial, Connect>(
        &self,
        dial: Dial,
        health_dial: impl FnOnce() -> HealthConnector<QuicDialed>,
    ) -> io::Result<(IcmpStream<ClientStream<H3BodyStream>>, Option<IpAddr>)>
    where
        Dial: Fn() -> Connect + Sync,
        Connect: Future<Output = io::Result<QuicDialed>> + Send,
    {
        let (stream, peer) = self.open(Destination::Icmp, dial, health_dial).await?;
        Ok((IcmpStream::new(stream), peer))
    }

    async fn open<Dial, Connect>(
        &self,
        destination: Destination<'_>,
        dial: Dial,
        health_dial: impl FnOnce() -> HealthConnector<QuicDialed>,
    ) -> io::Result<(ClientStream<H3BodyStream>, Option<IpAddr>)>
    where
        Dial: Fn() -> Connect + Sync,
        Connect: Future<Output = io::Result<QuicDialed>> + Send,
    {
        let request = connect_request(destination, &self.authorization, Version::HTTP_3)?;
        let auth = self.authorization.clone();
        let (pool, health) = self.pools.reserve(health_dial, move |pool, dial| {
            let auth = auth.clone();
            async move {
                let probe = connect_request(Destination::Health, &auth, Version::HTTP_3)?;
                pool.check(probe, || dial()).await
            }
        });
        let timer = health.as_ref().map(|lease| lease.timer.clone());
        let (stream, peer) = pool.open(request, dial, timer).await?;
        Ok((ClientStream::new(stream, health), peer))
    }
}

const IDLE_TIMEOUT_MS: u32 = 74_000;

pub struct QuicListener(quic::Listener);

impl QuicListener {
    pub fn bind(
        socket: UdpSocket,
        tls: Arc<dyn CryptoConfig>,
        congestion: Option<CongestionOptions>,
    ) -> io::Result<Self> {
        quic::Listener::bind(socket, tls, congestion, IDLE_TIMEOUT_MS).map(Self)
    }

    pub async fn accept(&self) -> Option<QuicIncoming> {
        self.0.accept().await.map(QuicIncoming)
    }

    pub async fn close(self) {
        self.0.close().await;
    }
}

pub struct QuicIncoming(quic::Incoming);

impl QuicIncoming {
    /// Like ListenEarly, expose HTTP/3 as soon as TLS has processed the ClientHello.
    /// The caller must authenticate each CONNECT, including on resumed sessions.
    pub async fn connect(self) -> io::Result<Connection> {
        let (mut connecting, control) = self.0.start(IDLE_TIMEOUT_MS)?;
        connecting
            .handshake_data()
            .await
            .map_err(io::Error::other)?;
        // Only a valid resumption ticket installs the keys to read early streams.
        let connection = match connecting.into_0rtt() {
            Ok(connection) => connection,
            Err(connecting) => connecting.await.map_err(io::Error::other)?,
        };
        if let Some((control, congestion)) = control {
            congestion.select(&control);
        }
        Ok(connection)
    }
}

pub fn client_transport_config() -> TransportConfig {
    quic::client_transport(IDLE_TIMEOUT_MS, 128 << 10)
}
