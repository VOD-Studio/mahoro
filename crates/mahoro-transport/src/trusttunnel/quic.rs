//! QUIC endpoint and socket lifecycle for the named TrustTunnel listener.

use std::io;
use std::sync::Arc;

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
        let mut endpoint_config = EndpointConfig::default();
        endpoint_config
            .supported_versions(vec![1])
            .cid_generator(Arc::new(|| Box::new(RandomConnectionIdGenerator::new(4))));
        let runtime = Arc::new(TokioRuntime);
        let (socket, socket_released) =
            quic_socket::track_release(runtime.wrap_udp_socket(socket.into_std()?)?);
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config,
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
    let mut transport = TransportConfig::default();
    let mut congestion = CubicConfig::default();
    congestion.initial_window(32 * 1280);
    transport
        .max_idle_timeout(Some(VarInt::from_u32(74_000).into()))
        .max_concurrent_bidi_streams(1024u32.into())
        .max_concurrent_uni_streams(100u32.into())
        .initial_mtu(1280)
        .stream_receive_window((2u32 << 20).into())
        .receive_window((3u32 << 20).into())
        .receive_window_autotune((6u32 << 20).into(), (15u32 << 20).into())
        .datagram_receive_buffer_size(None)
        .congestion_controller_factory(Arc::new(congestion));
    transport
}
