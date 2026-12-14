//! QUIC settings and socket lifecycle for TrustTunnel.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use http::{HeaderValue, Version};
use quinn_jls::congestion::{ControllerSwitch, CubicConfig};
use quinn_jls::crypto::ServerConfig as CryptoConfig;
use quinn_jls::{
    Connection, Endpoint, EndpointConfig, Incoming, Runtime, ServerConfig, TokioRuntime,
    TransportConfig, VarInt,
};
use quinn_proto_jls::RandomConnectionIdGenerator;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

use crate::quic_socket;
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

pub struct QuicListener {
    endpoint: Endpoint,
    config: ServerConfig,
    congestion: Option<CongestionOptions>,
    socket_released: oneshot::Receiver<()>,
}

impl QuicListener {
    pub fn bind(
        socket: UdpSocket,
        tls: Arc<dyn CryptoConfig>,
        congestion: Option<CongestionOptions>,
    ) -> io::Result<Self> {
        let mut config = ServerConfig::with_crypto(tls);
        config.transport_config(Arc::new(server_transport()));
        let runtime = Arc::new(TokioRuntime);
        let (socket, socket_released) =
            quic_socket::track_release(runtime.wrap_udp_socket(socket.into_std()?)?);
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config(4),
            Some(config.clone()),
            socket,
            runtime,
        )?;
        Ok(Self {
            endpoint,
            config,
            congestion,
            socket_released,
        })
    }

    pub async fn accept(&self) -> Option<QuicIncoming> {
        Some(QuicIncoming {
            incoming: self.endpoint.accept().await?,
            config: self.config.clone(),
            congestion: self.congestion,
        })
    }

    pub async fn close(self) {
        self.endpoint.close(0x100u32.into(), b"listener closed");
        self.endpoint.wait_idle().await;
        drop(self.endpoint);
        let _ = self.socket_released.await;
    }
}

pub struct QuicIncoming {
    incoming: Incoming,
    config: ServerConfig,
    congestion: Option<CongestionOptions>,
}

impl QuicIncoming {
    /// Like ListenEarly, expose HTTP/3 as soon as TLS has processed the ClientHello.
    /// The caller must authenticate each CONNECT, including on resumed sessions.
    pub async fn connect(mut self) -> io::Result<Connection> {
        let control = self.congestion.map(|congestion| {
            let control = ControllerSwitch::default();
            let mut transport = server_transport();
            transport.congestion_controller_switch(control.clone());
            self.config.transport_config(Arc::new(transport));
            (control, congestion)
        });
        let mut connecting = self
            .incoming
            .accept_with(Arc::new(self.config))
            .map_err(io::Error::other)?;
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

fn server_transport() -> TransportConfig {
    let mut transport = transport_config();
    transport
        .unlimited_bidi_streams()
        .stream_receive_window((2u32 << 20).into());
    transport
}

pub fn client_transport_config() -> TransportConfig {
    let mut transport = transport_config();
    transport
        .max_concurrent_bidi_streams(0u32.into())
        .stream_receive_window((128u32 << 10).into());
    if !crate::hysteria::PATH_MTU_DISCOVERY_AVAILABLE {
        transport.mtu_discovery_config(None);
    }
    transport
}

pub fn client_endpoint_config() -> EndpointConfig {
    endpoint_config(0)
}

fn endpoint_config(cid_length: usize) -> EndpointConfig {
    let mut config = EndpointConfig::default();
    config
        .supported_versions(vec![1])
        .cid_generator(Arc::new(move || {
            Box::new(RandomConnectionIdGenerator::new(cid_length))
        }));
    config
}

fn transport_config() -> TransportConfig {
    let mut transport = TransportConfig::default();
    let mut congestion = CubicConfig::default();
    congestion.initial_window(32 * 1280);
    transport
        .max_idle_timeout(Some(VarInt::from_u32(74_000).into()))
        .max_concurrent_uni_streams(100u32.into())
        .initial_mtu(1280)
        .receive_window((3u32 << 20).into())
        .receive_window_autotune((6u32 << 20).into(), (15u32 << 20).into())
        .datagram_receive_buffer_size(None)
        .congestion_controller_factory(Arc::new(congestion));
    transport
}
