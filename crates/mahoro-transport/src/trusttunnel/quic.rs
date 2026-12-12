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
use super::{Datagrams, Destination, authorization, client_limits, connect_request};

pub use super::client_h3::H3BodyStream;

pub struct Client {
    authorization: HeaderValue,
    pool: H3Pool,
}

impl Client {
    pub fn new(
        username: &[u8],
        password: &[u8],
        max_connections: i64,
        min_streams: i64,
        max_streams: i64,
    ) -> Self {
        Self {
            authorization: authorization(username, password),
            pool: H3Pool::new(client_limits(max_connections, min_streams, max_streams)),
        }
    }

    pub async fn dial<Dial, Connect>(
        &self,
        destination: &SocksAddr,
        dial: Dial,
    ) -> io::Result<(H3BodyStream, Option<IpAddr>)>
    where
        Dial: Fn() -> Connect + Sync,
        Connect: Future<Output = io::Result<QuicDialed>> + Send,
    {
        let request = connect_request(
            Destination::Tcp(destination),
            &self.authorization,
            Version::HTTP_3,
        )?;
        self.pool.open(request, dial).await
    }

    pub async fn listen_packets<Dial, Connect>(
        &self,
        dial: Dial,
    ) -> io::Result<(Datagrams<H3BodyStream>, Option<IpAddr>)>
    where
        Dial: Fn() -> Connect + Sync,
        Connect: Future<Output = io::Result<QuicDialed>> + Send,
    {
        let request = connect_request(Destination::Udp, &self.authorization, Version::HTTP_3)?;
        let (stream, peer) = self.pool.open(request, dial).await?;
        Ok((Datagrams::new(stream), peer))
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
    pub async fn connect(mut self) -> io::Result<Connection> {
        let control = self.congestion.map(|congestion| {
            let control = ControllerSwitch::default();
            let mut transport = server_transport();
            transport.congestion_controller_switch(control.clone());
            self.config.transport_config(Arc::new(transport));
            (control, congestion)
        });
        let connecting = self
            .incoming
            .accept_with(Arc::new(self.config))
            .map_err(io::Error::other)?;
        // Authenticate the TLS peer before an HTTP request can reach the tunnel.
        let connection = connecting.await.map_err(io::Error::other)?;
        if let Some((control, congestion)) = control {
            congestion.select(&control);
        }
        Ok(connection)
    }
}

fn server_transport() -> TransportConfig {
    let mut transport = transport_config();
    transport
        .max_concurrent_bidi_streams(1024u32.into())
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
