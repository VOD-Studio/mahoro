use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use mahoro_core::config::{NamedProxyConfig, RawTls};
use mahoro_inbound::{ProxyConnection, trusttunnel};
use mahoro_net::auth::AuthStore;
use mahoro_transport::shadowquic::CongestionOptions;
use mahoro_transport::trusttunnel::quic::QuicListener;
use mahoro_transport::trusttunnel::server::serve_h3;
use quinn_jls::crypto::ServerConfig as QuicCrypto;
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::{Live, route, tls};
use crate::tls_files::CertificateReload;

pub(super) struct Security {
    config: Arc<dyn QuicCrypto>,
    _reload: Option<CertificateReload>,
}

impl Security {
    pub(super) fn load(home: &Path, options: &RawTls) -> Result<Arc<Self>, String> {
        let (config, reload) = tls::load_quic(home, options, &["h3".to_owned()], true)?;
        Ok(Arc::new(Self {
            config,
            _reload: reload,
        }))
    }
}

pub(super) fn spawn(
    socket: UdpSocket,
    config: Arc<NamedProxyConfig>,
    users: Arc<AuthStore>,
    live: watch::Receiver<Arc<Live>>,
    security: Arc<Security>,
) -> io::Result<(JoinHandle<()>, oneshot::Sender<()>)> {
    let options = config.trusttunnel.as_ref().expect("TrustTunnel options");
    let congestion = CongestionOptions::from_config(
        &options.congestion_controller,
        options.cwnd,
        &options.bbr_profile,
    );
    let local = socket.local_addr()?;
    let listener = QuicListener::bind(socket, security.config.clone(), congestion)?;
    let (stop, mut closing) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _security = security;
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut closing => break,
                _ = sessions.join_next(), if !sessions.is_empty() => {},
                incoming = listener.accept() => {
                    let Some(incoming) = incoming else { break };
                    let config = config.clone();
                    let users = users.clone();
                    let live = live.clone();
                    sessions.spawn(async move {
                        let connection = incoming.connect().await?;
                        let peer = connection.clone();
                        let handler = trusttunnel::handler(users, move || {
                            let local_ip = peer.local_ip().unwrap_or(local.ip());
                            ProxyConnection::new(
                                peer.remote_address(), SocketAddr::new(local_ip, local.port()), None,
                            )
                        }, route(&config), move || live.borrow().running.tunnel.clone());
                        serve_h3(connection, handler).await
                    });
                }
            }
        }
        listener.close().await;
        sessions.shutdown().await;
    });
    Ok((task, stop))
}
