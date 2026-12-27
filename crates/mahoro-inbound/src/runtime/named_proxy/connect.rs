//! TCP and HTTP/3 carriers for NaiveProxy and TrustTunnel.

use std::io;
use std::path::Path;
use std::sync::Arc;

use axum_server::accept::Accept;
use futures_util::future::Either;
use mahoro_core::config::{NamedProxyConfig, NamedProxyProtocol};
use mahoro_net::auth::AuthStore;
use mahoro_transport::shadowquic::CongestionOptions;
use mahoro_transport::sing_mux::MuxStream;
use mahoro_transport::{naive, trusttunnel};
use quinn_jls::crypto::ServerConfig as QuicCrypto;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::{Live, route, tls};
use crate::ProxyConnection;
use crate::connect::Router;
use crate::tls_files::CertificateReload;

pub(super) async fn serve_tcp(
    stream: TcpStream,
    connection: ProxyConnection,
    config: &NamedProxyConfig,
    users: Arc<AuthStore>,
    live: Live,
    tls: Option<tls::Acceptor>,
    mut closing: watch::Receiver<()>,
) {
    let handler = Router::new(
        users,
        move || connection.clone(),
        route(config),
        move || live().tunnel,
    );
    let naive = config.protocol == NamedProxyProtocol::Naive;
    let shutdown = async move {
        let _ = closing.changed().await;
    };
    match tls {
        None if naive => {
            let _ = naive::server::serve_until(stream, handler, shutdown).await;
        }
        Some(tls::Acceptor::Rustls(tls_config)) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(tls_config.get_inner());
            if let Ok(stream) = acceptor.accept(stream).await {
                let _ = serve_tls(stream, handler, shutdown, naive).await;
            }
        }
        Some(tls::Acceptor::Ech(acceptor)) => {
            if let Ok((stream, ())) = acceptor.accept(stream, ()).await {
                let _ = serve_tls(stream, handler, shutdown, naive).await;
            }
        }
        _ if naive => unreachable!("unexpected TLS acceptor on Naive listener"),
        _ => unreachable!("the TrustTunnel listener requires TLS certificates"),
    }
}

fn serve_tls(
    stream: impl MuxStream + 'static,
    handler: Arc<impl naive::server::Handler + trusttunnel::server::Handler>,
    shutdown: impl Future<Output = ()> + Send,
    naive: bool,
) -> impl Future<Output = io::Result<()>> {
    if naive {
        Either::Left(naive::server::serve_until(stream, handler, shutdown))
    } else {
        Either::Right(trusttunnel::server::serve_until(stream, handler, shutdown))
    }
}

pub(super) struct Security {
    config: Arc<dyn QuicCrypto>,
    _reload: Option<CertificateReload>,
}

impl Security {
    pub(super) fn load(
        home: &Path,
        config: &NamedProxyConfig,
    ) -> Result<Option<Arc<Self>>, String> {
        if !matches!(
            config.protocol,
            NamedProxyProtocol::TrustTunnel | NamedProxyProtocol::Naive
        ) || !super::transports(config).contains(&super::ListenerTransport::Udp)
        {
            return Ok(None);
        }
        let early_data = config.protocol == NamedProxyProtocol::TrustTunnel;
        let (config, reload) = tls::load_quic(home, &config.tls, &["h3".to_owned()], early_data)?;
        Ok(Some(Arc::new(Self {
            config,
            _reload: reload,
        })))
    }
}

enum Listener {
    Naive(naive::quic::QuicListener),
    TrustTunnel(trusttunnel::quic::QuicListener),
}

pub(super) fn spawn(
    socket: UdpSocket,
    config: Arc<NamedProxyConfig>,
    users: Arc<AuthStore>,
    live: Live,
    security: Arc<Security>,
) -> io::Result<(JoinHandle<()>, oneshot::Sender<()>)> {
    let local = socket.local_addr()?;
    let crypto = security.config.clone();
    let listener = if config.protocol == NamedProxyProtocol::Naive {
        let options = config.naive.as_ref().expect("Naive options");
        let congestion = CongestionOptions::from_config(
            &options.congestion_controller,
            options.cwnd,
            &options.bbr_profile,
        );
        Listener::Naive(naive::quic::QuicListener::bind(socket, crypto, congestion)?)
    } else {
        let options = config.trusttunnel.as_ref().expect("TrustTunnel options");
        let congestion = CongestionOptions::from_config(
            &options.congestion_controller,
            options.cwnd,
            &options.bbr_profile,
        );
        Listener::TrustTunnel(trusttunnel::quic::QuicListener::bind(
            socket, crypto, congestion,
        )?)
    };
    let (stop, mut closing) = oneshot::channel();
    let task = crate::listener::start_service(async move {
        let _security = security;
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut closing => break,
                _ = sessions.join_next(), if !sessions.is_empty() => {},
                incoming = async {
                    match &listener {
                        Listener::Naive(l) => l.accept().await.map(Either::Left),
                        Listener::TrustTunnel(l) => l.accept().await.map(Either::Right),
                    }
                } => {
                    let Some(incoming) = incoming else { break };
                    let config = config.clone();
                    let users = users.clone();
                    let live = live.clone();
                    sessions.spawn(async move {
                        let connection = match incoming {
                            Either::Left(i) => i.connect().await?,
                            Either::Right(i) => i.connect().await?,
                        };
                        let peer = connection.clone();
                        let handler = Router::new(
                            users,
                            move || ProxyConnection::new(
                                peer.remote_address(), crate::quic::local_addr(local, peer.local_ip()), None,
                            ),
                            route(&config),
                            move || live().tunnel,
                        );
                        if config.protocol == NamedProxyProtocol::Naive {
                            naive::server::serve_h3(connection, handler).await
                        } else {
                            trusttunnel::server::serve_h3(connection, handler).await
                        }
                    });
                }
            }
        }
        match listener {
            Listener::Naive(l) => l.close().await,
            Listener::TrustTunnel(l) => l.close().await,
        }
        sessions.shutdown().await;
    });
    Ok((task, stop))
}
