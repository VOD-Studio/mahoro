use std::sync::Arc;
use std::time::Duration;

use crate::realm::RealmServer;
use axum_server::accept::Accept;
use mahoro_core::config::NamedRealm;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::{next_connection, tls::Acceptor};

pub(super) struct Service {
    pub(super) server: Arc<RealmServer>,
    reaper: JoinHandle<()>,
}

impl Service {
    pub(super) fn new(options: NamedRealm) -> Result<Self, String> {
        let server = Arc::new(RealmServer::new(options)?);
        let sessions = server.clone();
        let reaper = tokio::spawn(async move { sessions.reap().await });
        Ok(Self { server, reaper })
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.reaper.abort();
    }
}

pub(super) async fn serve(
    listener: TcpListener,
    live: super::Live,
    realm: Arc<RealmServer>,
    name: String,
    acceptor: Option<Acceptor>,
    mut closing: oneshot::Receiver<()>,
) {
    let mut listener = mahoro_net::listener::TcpAcceptor::new(listener);
    loop {
        tokio::select! {
            _ = &mut closing => break,
            incoming = next_connection(&mut listener, &name) => {
                let Some((stream, peer, _)) = incoming else { break };
                let (realm, acceptor) = (realm.clone(), acceptor.clone());
                // Accepted HTTP connections can continue using the previous service after rebind.
                crate::listener::accept(&live().tunnel, mahoro_common::metadata::InboundType::Http, async move {
                    let handshake_timeout = Duration::from_secs(10);
                    match acceptor {
                        Some(Acceptor::Rustls(config)) => {
                            let acceptor = tokio_rustls::TlsAcceptor::from(config.get_inner());
                            if let Ok(Ok(stream)) = timeout(handshake_timeout, acceptor.accept(stream)).await {
                                let _ = realm.serve(stream, peer).await;
                            }
                        }
                        Some(Acceptor::Ech(acceptor)) => {
                            if let Ok(Ok((stream, ()))) = timeout(handshake_timeout, acceptor.accept(stream, ())).await {
                                let _ = realm.serve(stream, peer).await;
                            }
                        }
                        None => {
                            let _ = realm.serve(stream, peer).await;
                        }
                        _ => unreachable!("Realm uses TLS or plain HTTP"),
                    }
                });
            }
        }
    }
}
