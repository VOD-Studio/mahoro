//! QUIC listener configuration and lifecycle for NaiveProxy HTTP/3.

use std::io;
use std::sync::Arc;

use quinn_jls::crypto::ServerConfig as CryptoConfig;
use quinn_jls::{Connection, TransportConfig};
use tokio::net::UdpSocket;

use crate::http_tunnel::quic;
pub use crate::http_tunnel::quic::client_endpoint_config;
use crate::shadowquic::CongestionOptions;

pub const IDLE_TIMEOUT_MS: u32 = 180_000;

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
    pub async fn connect(self) -> io::Result<Connection> {
        let (connecting, control) = self.0.start(IDLE_TIMEOUT_MS)?;
        let connection = connecting.await.map_err(io::Error::other)?;
        if let Some((control, congestion)) = control {
            congestion.select(&control);
        }
        Ok(connection)
    }
}

pub fn client_transport_config(idle_timeout_ms: u32) -> TransportConfig {
    quic::client_transport(idle_timeout_ms, 2 << 20)
}
