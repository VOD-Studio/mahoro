use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use mahoro_core::config::{NamedProxyConfig, RawTls, RawTuicServer, tuic_server_options};
use mahoro_inbound::{CurrentTunnel, ProxyRoute};
use mahoro_transport::sing_mux::MuxOptions;
use mahoro_transport::tuic::server::{Server, ServerOptions};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::super::{BoundListener, ListenerTransport, bind_endpoint, share_udp_port};
use super::{Live, tls};

const GLOBAL_TUIC_NAME: &str = "DEFAULT-TUIC";

#[derive(Clone)]
struct RouteSpec {
    name: String,
    rule: String,
    proxy: String,
    mux: MuxOptions,
}

impl RouteSpec {
    fn from_named(config: &NamedProxyConfig) -> Self {
        Self {
            name: config.listener.name.clone(),
            rule: config.listener.rule.clone(),
            proxy: config.listener.proxy.clone(),
            mux: config.mux,
        }
    }

    fn global() -> Self {
        Self {
            name: GLOBAL_TUIC_NAME.to_owned(),
            rule: String::new(),
            proxy: String::new(),
            mux: MuxOptions::default(),
        }
    }

    fn as_route(&self) -> ProxyRoute<'_> {
        ProxyRoute {
            name: &self.name,
            rule: &self.rule,
            proxy: &self.proxy,
        }
    }
}

fn server_alpn(configured: &[String]) -> std::borrow::Cow<'_, [String]> {
    if configured.is_empty() {
        vec!["h3".to_owned()].into()
    } else {
        configured.into()
    }
}

pub(super) fn spawn(
    socket: UdpSocket,
    config: Arc<NamedProxyConfig>,
    live: watch::Receiver<Arc<Live>>,
    home: &Path,
) -> io::Result<(JoinHandle<()>, oneshot::Sender<()>)> {
    let options = config.tuic.as_ref().expect("TUIC listener options");
    let (tls, reload) = tls::load_quic(home, &config.tls, &server_alpn(&options.alpn), true)
        .map_err(io::Error::other)?;
    let local = socket.local_addr()?;
    let server_options = options.server_options(config.users.as_deref());
    let server = Server::bind(socket, tls, server_options)?;
    let route = RouteSpec::from_named(&config);
    let (stop, closing) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _reload = reload;
        serve(server, local, route, live, closing).await;
    });
    Ok((task, stop))
}

#[derive(Default)]
pub(in crate::executor) struct GlobalTuic {
    desired: Option<RawTuicServer>,
    active: Option<RawTuicServer>,
    tasks: Vec<(JoinHandle<()>, oneshot::Sender<()>)>,
}

impl GlobalTuic {
    pub(in crate::executor) fn controller_config(&self) -> Option<RawTuicServer> {
        self.active.clone()
    }

    pub(in crate::executor) async fn update(
        &mut self,
        config: &RawTuicServer,
        live: watch::Receiver<Arc<Live>>,
        home: &Path,
    ) {
        if self.active.is_some() && self.desired.as_ref() == Some(config) {
            return;
        }
        self.stop_all().await;
        self.active = None;
        self.desired = None;
        if !config.enable {
            return;
        }
        match self.start(config, live, home).await {
            Ok(()) => {
                self.active = Some(config.normalized_active());
                self.desired = Some(config.clone());
            }
            Err(error) => {
                self.stop_all().await;
                eprintln!("Start Tuic server error: {error}");
            }
        }
    }

    async fn start(
        &mut self,
        config: &RawTuicServer,
        live: watch::Receiver<Arc<Live>>,
        home: &Path,
    ) -> Result<(), String> {
        let raw_tls = RawTls {
            certificate: config.certificate.clone(),
            private_key: config.private_key.clone(),
            client_auth_type: config.client_auth_type.clone(),
            client_auth_cert: config.client_auth_cert.clone(),
            ech_key: config.ech_key.clone(),
            ..RawTls::default()
        };
        let (tls, reload) = tls::load_quic(home, &raw_tls, &server_alpn(&config.alpn), true)?;
        let reload = Arc::new(reload);
        let server_options: ServerOptions = tuic_server_options(
            &config.token,
            config
                .users
                .iter()
                .map(|(uuid, password)| (uuid.as_str(), password.as_str())),
            &config.congestion_controller,
            i64::from(config.cwnd),
            &config.bbr_profile,
            i64::from(config.max_idle_time),
            i64::from(config.authentication_timeout),
            i64::from(config.max_udp_relay_packet_size),
        );

        let listen_options = live.borrow().running.raw.tcp_listen_options();
        let mut sockets = Vec::new();
        for address in config.listen.split(',') {
            let endpoint = if address.is_empty() { ":0" } else { address };
            let BoundListener::Udp(socket) =
                bind_endpoint(endpoint, ListenerTransport::Udp, 0, listen_options)
                    .await
                    .map_err(|error| error.to_string())?
            else {
                unreachable!("UDP bind returned TCP")
            };
            share_udp_port(&socket);
            sockets.push(socket);
        }

        let mut servers = Vec::with_capacity(sockets.len());
        for socket in sockets {
            let local = socket.local_addr().map_err(|error| error.to_string())?;
            let server = Server::bind(socket, tls.clone(), server_options.clone())
                .map_err(|error| error.to_string())?;
            servers.push((server, local));
        }

        for (server, local) in servers {
            let live = live.clone();
            let reload = reload.clone();
            let (stop, closing) = oneshot::channel();
            let task = tokio::spawn(async move {
                let _reload = reload;
                serve(server, local, RouteSpec::global(), live, closing).await;
            });
            self.tasks.push((task, stop));
        }
        Ok(())
    }

    async fn stop_all(&mut self) {
        let tasks = std::mem::take(&mut self.tasks);
        for (task, stop) in tasks {
            let _ = stop.send(());
            let _ = task.await;
        }
    }
}

impl Drop for GlobalTuic {
    fn drop(&mut self) {
        for (task, stop) in self.tasks.drain(..) {
            let _ = stop.send(());
            task.abort();
        }
    }
}

async fn serve(
    server: Server,
    local: SocketAddr,
    route: RouteSpec,
    live: watch::Receiver<Arc<Live>>,
    mut closing: oneshot::Receiver<()>,
) {
    let mut tasks = JoinSet::new();
    let (sender, mut requests) = mpsc::channel(64);
    let current_tunnel: CurrentTunnel = Arc::new(move || live.borrow().running.tunnel.clone());
    loop {
        tokio::select! {
            biased;
            _ = &mut closing => break,
            _ = tasks.join_next(), if !tasks.is_empty() => {},
            incoming = server.accept() => {
                let Some(incoming) = incoming else { break };
                let sender = sender.clone();
                tasks.spawn(async move { incoming.run(sender).await; });
            }
            Some(request) = requests.recv() => {
                let route = route.clone();
                let tunnel = current_tunnel();
                let current_tunnel = current_tunnel.clone();
                tasks.spawn(async move {
                    let _ = mahoro_inbound::tuic::handle_request(
                        request,
                        local,
                        route.as_route(),
                        route.mux,
                        tunnel,
                        current_tunnel,
                    )
                    .await;
                });
            }
        }
    }
    server.close_and_release().await;
    tasks.shutdown().await;
}
