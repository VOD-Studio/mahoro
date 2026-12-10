use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::Hysteria2RealmOptions;
use mahoro_dns::resolver::IpFamily;
use mahoro_transport::hysteria2::realm::{
    ControlClient, PeerOffer, RealmSocket, StatusError, resolve_stun_servers,
};
use tokio::sync::{Mutex, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

use super::{Live, tls};
use crate::tls_files::CertificateReload;

const STUN_CACHE_TTL: Duration = Duration::from_secs(10);
const INITIAL_INTERVAL: Duration = Duration::from_secs(1);

pub(super) fn control(
    options: &Hysteria2RealmOptions,
    live: watch::Receiver<Arc<Live>>,
    home: &Path,
) -> io::Result<(ControlClient, Option<CertificateReload>)> {
    if options.server_url.is_empty() {
        return Err(io::Error::other("control server URL is required"));
    }
    if options.id.is_empty() {
        return Err(io::Error::other("realm ID is required"));
    }
    if options.stun_servers.is_empty() {
        return Err(io::Error::other("at least one STUN server is required"));
    }
    let roots = live.borrow().running.raw.tls.custom_certificates.clone();
    let (tls, reload) = tls::load_realm_client(home, options, roots).map_err(io::Error::other)?;
    let proxy = options.proxy.clone();
    let control = ControlClient::new(
        &options.server_url,
        &options.id,
        &options.token,
        tls,
        move |host, port| {
            let tunnel = live.borrow().running.tunnel.clone();
            let mut metadata = Metadata {
                network: Network::Tcp,
                inbound_type: InboundType::Inner,
                process: "mihomo".to_owned(),
                special_proxy: proxy.clone(),
                dst_port: port,
                ..Default::default()
            };
            if let Ok(ip) = host.parse::<IpAddr>() {
                metadata.dst_ip = Some(ip.to_canonical());
            } else {
                metadata.host = host.trim_end_matches('.').to_owned();
            }
            async move {
                let (client, server) = tokio::io::duplex(32 * 1024);
                tokio::spawn(async move {
                    let _ = tunnel.handle_tcp(server, metadata).await;
                });
                Ok(client)
            }
        },
    );
    Ok((control, reload))
}

pub(super) struct Listener {
    name: String,
    socket: RealmSocket,
    local: SocketAddr,
    control: ControlClient,
    stun_servers: Vec<String>,
    discovery: Mutex<Discovery>,
    live: watch::Receiver<Arc<Live>>,
}

#[derive(Default)]
struct Discovery {
    servers: Option<Vec<SocketAddr>>,
    mapped: Vec<SocketAddr>,
    refreshed: Option<Instant>,
}

impl Listener {
    pub(super) fn new(
        name: String,
        socket: RealmSocket,
        local: SocketAddr,
        control: ControlClient,
        stun_servers: Vec<String>,
        live: watch::Receiver<Arc<Live>>,
    ) -> Self {
        Self {
            name,
            socket,
            local,
            control,
            stun_servers,
            discovery: Mutex::default(),
            live,
        }
    }

    pub(super) async fn run(self, mut closing: oneshot::Receiver<()>) {
        let (session, receiver) = watch::channel(None);
        let listener = Arc::new(self);
        tokio::select! {
            _ = listener.maintain(&session) => {},
            _ = listener.clone().events(receiver) => {},
            _ = &mut closing => {},
        }
        let last = session.borrow().clone();
        if let Some(id) = last {
            match timeout(Duration::from_secs(5), listener.control.deregister(&id)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => listener.warn("deregister", error),
                Err(error) => listener.warn("deregister", error),
            }
        }
    }

    async fn maintain(&self, session: &watch::Sender<Option<Arc<str>>>) {
        let mut interval = INITIAL_INTERVAL;
        let mut published = Vec::new();
        loop {
            let id = session.borrow().clone();
            let mut register = id.is_none();
            if let Some(id) = id {
                let current = self.discovery.lock().await.mapped.clone();
                let changed = (published != current).then_some(current.as_slice());
                match self.control.heartbeat(&id, changed).await {
                    Ok(ttl) => {
                        interval = Duration::from_secs((ttl / 2).max(1));
                        published = current;
                    }
                    Err(error) => {
                        register = error
                            .get_ref()
                            .and_then(|cause| cause.downcast_ref::<StatusError>())
                            .is_some_and(|error| matches!(error.status.as_u16(), 401 | 404));
                        self.warn("heartbeat", error);
                    }
                }
            }
            if register {
                let result = async {
                    let addresses = self.addresses().await?;
                    let registration = self.control.register(&addresses).await?;
                    if registration.session_id.is_empty() {
                        return Err(io::Error::other("empty Realm session ID"));
                    }
                    Ok::<_, io::Error>((addresses, registration))
                }
                .await;
                match result {
                    Ok((addresses, registration)) => {
                        let previously_registered = session
                            .send_replace(Some(registration.session_id.into()))
                            .is_some();
                        published = addresses;
                        interval = if previously_registered {
                            Duration::from_secs((registration.ttl / 2).max(1))
                        } else {
                            INITIAL_INTERVAL
                        };
                    }
                    Err(error) => self.warn("register", error),
                }
            }
            sleep(interval).await;
        }
    }

    async fn events(self: Arc<Self>, mut session: watch::Receiver<Option<Arc<str>>>) {
        let mut backoff = INITIAL_INTERVAL;
        let mut tasks = JoinSet::new();
        loop {
            let id = {
                let Ok(current) = session.wait_for(Option::is_some).await else {
                    break;
                };
                current.as_ref().expect("registered Realm session").clone()
            };
            let subscribe = async {
                let mut stream = self.control.events(&id).await?;
                backoff = INITIAL_INTERVAL;
                loop {
                    let offer = match stream.next_offer().await {
                        Ok(offer) => offer,
                        Err(error) => break Err(error),
                    };
                    while tasks.try_join_next().is_some() {}
                    let listener = self.clone();
                    let id = id.clone();
                    tasks.spawn(async move {
                        listener.respond(&id, offer).await;
                    });
                }
            };
            let result: io::Result<()> = tokio::select! {
                result = subscribe => result,
                result = session.changed() => {
                    if result.is_err() { break }
                    backoff = INITIAL_INTERVAL;
                    continue;
                }
            };
            if let Err(error) = result {
                self.warn("read event stream", error);
            }
            tokio::select! {
                _ = sleep(backoff) => backoff = (backoff * 2).min(Duration::from_secs(30)),
                result = session.changed() => {
                    if result.is_err() { break }
                    backoff = INITIAL_INTERVAL;
                }
            }
        }
    }

    async fn respond(&self, session: &str, offer: PeerOffer) {
        match self.addresses().await {
            Ok(addresses) => {
                let response = self
                    .control
                    .respond(session, &offer.metadata.nonce, &addresses);
                match timeout(Duration::from_secs(4), response).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => self.warn("connect response", error),
                    Err(error) => self.warn("connect response", error),
                }
            }
            Err(error) => self.warn("connect STUN", error),
        }
        if let Err(error) = self.socket.respond(&offer.addresses, offer.metadata).await {
            self.warn("punch respond", error);
        }
    }

    async fn addresses(&self) -> io::Result<Vec<SocketAddr>> {
        let mut discovery = self.discovery.lock().await;
        if discovery
            .refreshed
            .is_some_and(|updated| updated.elapsed() < STUN_CACHE_TTL)
        {
            return Ok(discovery.mapped.clone());
        }
        if discovery.servers.is_none() {
            let tunnel = self.live.borrow().running.tunnel.clone();
            let resolver = tunnel.resolver().proxy_server();
            let ipv4 = self.local.is_ipv4() || self.local.ip().is_unspecified();
            let ipv6 = self.local.is_ipv6();
            let servers = resolve_stun_servers(
                &self.stun_servers,
                ipv4,
                ipv6,
                |host, ipv4, ipv6| async move {
                    let result = match (ipv4, ipv6) {
                        (true, false) => resolver.resolve_real_ip_family(&host, IpFamily::V4).await,
                        (false, true) => resolver.resolve_real_ip_family(&host, IpFamily::V6).await,
                        _ => resolver.resolve_real_ip(&host).await,
                    };
                    result.map(|records| records.ips).map_err(io::Error::other)
                },
            )
            .await?;
            discovery.servers = Some(servers);
        }
        let servers = discovery
            .servers
            .as_deref()
            .expect("resolved Realm STUN servers");
        match self.socket.discover(servers).await {
            Ok(mapped) => {
                discovery.refreshed = Some(Instant::now());
                discovery.mapped = mapped.clone();
                Ok(mapped)
            }
            Err(error) if !discovery.mapped.is_empty() => {
                self.warn("STUN discovery, using last known addresses", error);
                Ok(discovery.mapped.clone())
            }
            Err(error) => Err(error),
        }
    }

    fn warn(&self, action: &str, error: impl std::fmt::Display) {
        eprintln!("Hysteria2[{}] Realm {action}: {error}", self.name);
    }
}
