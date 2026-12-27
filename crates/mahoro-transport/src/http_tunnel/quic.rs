//! QUIC endpoint setup for HTTP CONNECT. Each protocol completes its own TLS handshake.

use std::io;
use std::sync::Arc;

use quinn_jls::congestion::{ControllerSwitch, CubicConfig};
use quinn_jls::crypto::ServerConfig as CryptoConfig;
use quinn_jls::{
    Connecting, Endpoint, EndpointConfig, Runtime, ServerConfig, TokioRuntime, TransportConfig,
    VarInt,
};
use quinn_proto_jls::RandomConnectionIdGenerator;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

use crate::quic_socket;
use crate::shadowquic::CongestionOptions;

pub(crate) struct Listener {
    endpoint: Endpoint,
    config: ServerConfig,
    congestion: Option<CongestionOptions>,
    socket_released: oneshot::Receiver<()>,
}

impl Listener {
    pub(crate) fn bind(
        socket: UdpSocket,
        tls: Arc<dyn CryptoConfig>,
        congestion: Option<CongestionOptions>,
        idle_timeout_ms: u32,
    ) -> io::Result<Self> {
        let mut config = ServerConfig::with_crypto(tls);
        config.transport_config(Arc::new(server_transport(idle_timeout_ms)));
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

    pub(crate) async fn accept(&self) -> Option<Incoming> {
        Some(Incoming {
            incoming: self.endpoint.accept().await?,
            config: self.config.clone(),
            congestion: self.congestion,
        })
    }

    pub(crate) async fn close(self) {
        self.endpoint.close(0x100u32.into(), b"listener closed");
        self.endpoint.wait_idle().await;
        drop(self.endpoint);
        let _ = self.socket_released.await;
    }
}

pub(crate) struct Incoming {
    incoming: quinn_jls::Incoming,
    config: ServerConfig,
    congestion: Option<CongestionOptions>,
}

type CongestionSwitch = (ControllerSwitch, CongestionOptions);

impl Incoming {
    pub(crate) fn start(
        mut self,
        idle_timeout_ms: u32,
    ) -> io::Result<(Connecting, Option<CongestionSwitch>)> {
        let control = self.congestion.map(|congestion| {
            let control = ControllerSwitch::default();
            let mut transport = server_transport(idle_timeout_ms);
            transport.congestion_controller_switch(control.clone());
            self.config.transport_config(Arc::new(transport));
            (control, congestion)
        });
        let connecting = self
            .incoming
            .accept_with(Arc::new(self.config))
            .map_err(io::Error::other)?;
        Ok((connecting, control))
    }
}

fn server_transport(idle_timeout_ms: u32) -> TransportConfig {
    let mut transport = transport_config(idle_timeout_ms);
    transport
        .unlimited_bidi_streams()
        .stream_receive_window((2u32 << 20).into());
    transport
}

pub(crate) fn client_transport(idle_timeout_ms: u32, stream_window: u32) -> TransportConfig {
    let mut transport = transport_config(idle_timeout_ms);
    transport
        .max_concurrent_bidi_streams(0u32.into())
        .stream_receive_window(stream_window.into());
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

fn transport_config(idle_timeout_ms: u32) -> TransportConfig {
    let mut transport = TransportConfig::default();
    let mut congestion = CubicConfig::default();
    congestion.initial_window(32 * 1280);
    transport
        .max_idle_timeout(Some(VarInt::from_u32(idle_timeout_ms).into()))
        .max_concurrent_uni_streams(100u32.into())
        .initial_mtu(1280)
        .receive_window((3u32 << 20).into())
        .receive_window_autotune((6u32 << 20).into(), (15u32 << 20).into())
        .datagram_receive_buffer_size(None)
        .congestion_controller_factory(Arc::new(congestion));
    transport
}
