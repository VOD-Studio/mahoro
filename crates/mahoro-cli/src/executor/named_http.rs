mod tls;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "controller-ech")]
use axum_server::accept::Accept;
use mahoro_core::config::NamedHttpConfig;
use mahoro_inbound::http::{HttpRoute, handle_http_route};
use mahoro_net::auth::AuthStore;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::{BoundListener, ListenerTransport, Live, bind_endpoint, named_endpoint};

#[derive(Default)]
pub(super) struct HttpListeners {
    entries: HashMap<String, ActiveHttpListener>,
}

struct ActiveHttpListener {
    config: Arc<NamedHttpConfig>,
    tasks: HashMap<u16, JoinHandle<()>>,
    tls: Option<tls::HttpTls>,
}

impl HttpListeners {
    pub(super) async fn update(
        &mut self,
        listeners: Vec<NamedHttpConfig>,
        live: watch::Receiver<Arc<Live>>,
        home: &Path,
    ) {
        let desired: HashMap<_, _> = listeners
            .iter()
            .map(|config| (&config.listener.name, config))
            .collect();
        let retired: Vec<_> = self
            .entries
            .extract_if(|name, active| {
                desired
                    .get(name)
                    .is_none_or(|config| *config != active.config.as_ref())
            })
            .flat_map(|(_, active)| active.tasks.into_values())
            .collect();
        for task in &retired {
            task.abort();
        }
        for task in retired {
            let _ = task.await;
        }

        let options = live.borrow().running.raw.tcp_listen_options();
        for config in listeners {
            let active = match self.entries.entry(config.listener.name.clone()) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let tls = match tls::HttpTls::load(home, &config.tls) {
                        Ok(tls) => tls,
                        Err(error) => {
                            eprintln!("Listener {} listen err: {error}", config.listener.name);
                            continue;
                        }
                    };
                    entry.insert(ActiveHttpListener {
                        config: Arc::new(config),
                        tasks: HashMap::new(),
                        tls,
                    })
                }
            };
            active.tasks.retain(|_, task| !task.is_finished());
            let base = &active.config.listener;
            let auth = active
                .config
                .users
                .as_ref()
                .map(|users| Arc::new(AuthStore::from_credentials(users.iter().cloned())));
            for port in base.ports.iter().cloned().flatten() {
                if active.tasks.contains_key(&port) {
                    continue;
                }
                let address = named_endpoint(&base.listen, port);
                let listener = match bind_endpoint(
                    &address,
                    ListenerTransport::Tcp,
                    base.routing_mark,
                    options,
                )
                .await
                {
                    Ok(BoundListener::Tcp(listener)) => listener,
                    Ok(BoundListener::Udp(_)) => unreachable!("named HTTP binding uses TCP"),
                    Err(error) => {
                        eprintln!("Listener {} listen err: {error}", base.name);
                        break;
                    }
                };
                active.tasks.insert(
                    port,
                    tokio::spawn(serve(
                        listener,
                        active.config.clone(),
                        auth.clone(),
                        live.clone(),
                        active.tls.as_ref().map(|tls| tls.acceptor.clone()),
                    )),
                );
            }
        }
    }
}

impl Drop for HttpListeners {
    fn drop(&mut self) {
        for entry in self.entries.values() {
            for task in entry.tasks.values() {
                task.abort();
            }
        }
    }
}

async fn serve(
    listener: TcpListener,
    config: Arc<NamedHttpConfig>,
    users: Option<Arc<AuthStore>>,
    live: watch::Receiver<Arc<Live>>,
    tls: Option<tls::Acceptor>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                eprintln!("Listener {} accept err: {error}", config.listener.name);
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(local) = stream.local_addr() else {
            continue;
        };
        let current = live.borrow().clone();
        let ip = peer.ip().to_canonical();
        if users.is_none() && !current.accepts(ip) {
            continue;
        }
        let config = config.clone();
        let users = users.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let auth = users.as_deref().or_else(|| {
                current
                    .auth
                    .as_ref()
                    .filter(|_| !current.skip_auth.iter().any(|range| range.contains(ip)))
            });
            let base = &config.listener;
            let route = HttpRoute {
                name: &base.name,
                rule: &base.rule,
                proxy: &base.proxy,
            };
            let tunnel = current.running.tunnel.clone();
            match tls {
                Some(tls::Acceptor::Rustls(config)) => {
                    let acceptor = tokio_rustls::TlsAcceptor::from(config.get_inner());
                    if let Ok(stream) = acceptor.accept(stream).await {
                        let _ = handle_http_route(stream, peer, local, route, auth, tunnel).await;
                    }
                }
                #[cfg(feature = "controller-ech")]
                Some(tls::Acceptor::Ech(acceptor)) => {
                    if let Ok((stream, ())) = acceptor.accept(stream, ()).await {
                        let _ = handle_http_route(stream, peer, local, route, auth, tunnel).await;
                    }
                }
                None => {
                    let _ = handle_http_route(stream, peer, local, route, auth, tunnel).await;
                }
            }
        });
    }
}
