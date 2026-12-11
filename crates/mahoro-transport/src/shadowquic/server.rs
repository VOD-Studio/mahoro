use std::future::poll_fn;
use std::io;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

use mahoro_tls::jls::JlsServer;
use quinn_jls::crypto::rustls::{QuicServerConfig, mihomo_quic_provider};
use quinn_jls::{
    Endpoint, EndpointConfig, Runtime, ServerConfig, TokioRuntime, TransportConfig, VarInt,
};
use quinn_proto_jls::congestion::ControllerSwitch;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::quic_socket;

use super::{BrutalServer, CongestionOptions, ServerBandwidth, Session, configure_receive_windows};

mod forward;
use forward::Forwarder;
pub use forward::{FALLBACK_IDLE_TIMEOUT, FallbackFlow, FallbackReply};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerOptions {
    pub alpn: Vec<String>,
    pub versions: Vec<u32>,
    pub zero_rtt: bool,
    pub max_idle_time: Duration,
    pub stream_window: u64,
    pub connection_window: u64,
    pub max_datagram_size: u64,
    pub disable_mtu_discovery: bool,
    pub congestion: Option<CongestionOptions>,
    pub bandwidth: ServerBandwidth,
    pub upstream_sni: String,
    pub rate_limit: u64,
}

/// A listening ShadowQUIC endpoint and its upstream packet writer.
pub struct Server {
    endpoint: Option<Endpoint>,
    config: Arc<ServerConfig>,
    bandwidth: ServerBandwidth,
    congestion: Option<CongestionOptions>,
    zero_rtt: bool,
    replies: JoinSet<()>,
    socket_released: oneshot::Receiver<()>,
}

pub struct Incoming {
    inner: quinn_jls::Incoming,
    config: Arc<ServerConfig>,
    bandwidth: ServerBandwidth,
    congestion: Option<CongestionOptions>,
    zero_rtt: bool,
}

impl Server {
    pub fn bind(
        socket: UdpSocket,
        options: &ServerOptions,
        users: &[(String, String)],
    ) -> io::Result<(Self, mpsc::Receiver<FallbackFlow>)> {
        let mut tls = JlsServer::tls_config_with_provider(
            &options.upstream_sni,
            users,
            &options.alpn,
            mihomo_quic_provider(),
        )?;
        if options.zero_rtt {
            tls.max_early_data_size = u32::MAX;
        }
        let mut crypto = QuicServerConfig::try_from(tls).map_err(io::Error::other)?;
        if options.zero_rtt && options.versions.len() > 1 {
            crypto = crypto.with_separate_v2_sessions(256);
        }
        let mut transport = TransportConfig::default();
        let max_streams = u32::MAX.into();
        transport
            .jls_recovery()
            .max_idle_timeout(Some(
                options.max_idle_time.try_into().map_err(io::Error::other)?,
            ))
            .max_concurrent_bidi_streams(max_streams)
            .max_concurrent_uni_streams(max_streams)
            .max_datagram_frame_size(
                VarInt::from_u64(options.max_datagram_size).map_err(io::Error::other)?,
            );
        configure_receive_windows(
            &mut transport,
            VarInt::from_u64(options.stream_window).map_err(io::Error::other)?,
            VarInt::from_u64(options.connection_window).map_err(io::Error::other)?,
        );
        if options.disable_mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        let mut server = ServerConfig::with_crypto(Arc::new(crypto));
        server.transport_config(Arc::new(transport));

        let (forwarder, flows, mut outgoing) = Forwarder::new(options.rate_limit);
        let mut config = EndpointConfig::default();
        config
            .supported_versions(options.versions.clone())
            .jls_packet_forwarder(Arc::new(forwarder));
        let runtime = Arc::new(TokioRuntime);
        let (socket, socket_released) =
            quic_socket::track_release(runtime.wrap_udp_socket(socket)?);
        let mut sender = socket.create_sender();
        let endpoint =
            Endpoint::new_with_abstract_socket(config, Some(server.clone()), socket, runtime)?;
        let mut replies = JoinSet::new();
        replies.spawn(async move {
            while let Some(reply) = outgoing.recv().await {
                poll_fn(|cx| reply.poll_send(|transmit| sender.as_mut().poll_send(transmit, cx)))
                    .await;
            }
        });
        Ok((
            Self {
                endpoint: Some(endpoint),
                config: Arc::new(server),
                bandwidth: options.bandwidth,
                congestion: options.congestion,
                zero_rtt: options.zero_rtt,
                replies,
                socket_released,
            },
            flows,
        ))
    }

    pub async fn accept(&self) -> Option<Incoming> {
        Some(Incoming {
            inner: self.endpoint.as_ref()?.accept().await?,
            config: self.config.clone(),
            bandwidth: self.bandwidth,
            congestion: self.congestion,
            zero_rtt: self.zero_rtt,
        })
    }

    pub async fn close(mut self) {
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), b"listener closed");
            endpoint.wait_idle().await;
        }
        self.replies.shutdown().await;
        // The idle endpoint still owns the socket until its driver exits.
        drop(self.endpoint.take());
        let _ = (&mut self.socket_released).await;
    }
}

impl Incoming {
    pub async fn authenticate(self) -> Option<(Arc<Session>, String)> {
        let control = ControllerSwitch::default();
        let mut config = self.config.as_ref().clone();
        let mut transport = config.transport.as_ref().clone();
        transport.congestion_controller_switch(control.clone());
        config.transport_config(Arc::new(transport));
        let connecting = self.inner.accept_with(Arc::new(config)).ok()?;
        let connection = if self.zero_rtt {
            match connecting.into_0rtt() {
                Ok(connection) => {
                    // The TLS backend consumes the stateful ticket and verifies its binder
                    // before installing early keys. Wait if JLS has not classified the peer yet.
                    if connection.jls_chosen_user().is_none() {
                        connection.authenticated().await.ok()?;
                    }
                    connection
                }
                Err(connecting) => connecting.await.ok()?,
            }
        } else {
            connecting.await.ok()?
        };
        let Some(user) = connection.jls_chosen_user() else {
            connection.close(0u32.into(), b"JLS authentication failed");
            return None;
        };
        if let Some(congestion) = self.congestion {
            congestion.select(&control);
        }
        let mut session = Session::new(None, connection);
        session.brutal = Some(BrutalServer {
            bandwidth: self.bandwidth,
            control,
        });
        Some((Arc::new(session), user))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), b"listener closed");
        }
    }
}
