use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mahoro_api::{ConfigChange, ConfigRuntime, RunningConfig};
use mahoro_core::cache::CacheStore;
use mahoro_core::config::{RawConfig, ValidatedConfig, parse_and_validate};
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_inbound::http::handle_http_conn;
use mahoro_inbound::mixed::handle_mixed_conn;
use mahoro_inbound::socks::handle_socks_conn;
use mahoro_net::auth::AuthStore;
use mahoro_outbound::adapter::BoxFuture;
use mahoro_rules::cidr::{IpPrefix, IpRange};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

#[derive(Clone, Copy)]
enum Inbound {
    Http,
    Socks,
    Mixed,
}

impl Inbound {
    fn name(self) -> &'static str {
        match self {
            Self::Http => "DEFAULT-HTTP",
            Self::Socks => "DEFAULT-SOCKS",
            Self::Mixed => "DEFAULT-MIXED",
        }
    }
}

pub enum ConfigSource {
    File(PathBuf),
    Bytes(Vec<u8>),
}

impl ConfigSource {
    pub fn read(&self) -> io::Result<Vec<u8>> {
        match self {
            Self::File(path) => std::fs::read(path),
            Self::Bytes(bytes) => Ok(bytes.clone()),
        }
    }
}

struct Live {
    running: RunningConfig,
    addresses: BTreeMap<SocketAddr, Inbound>,
    auth: Option<AuthStore>,
    allowed: Vec<IpRange>,
    denied: Vec<IpRange>,
    skip_auth: Vec<IpRange>,
    sniffing_configured: bool,
}

impl Live {
    async fn new(raw: RawConfig, tunnel: Arc<Tunnel>) -> Result<Self, String> {
        let addresses = inbound_addresses(&raw).await?;
        let sniffing_configured = raw.sniffer.enable;
        let auth = AuthStore::from_entries(raw.authentication.iter().map(String::as_str));
        let allowed = prefixes(&raw.lan_allowed_ips)?;
        let denied = prefixes(&raw.lan_disallowed_ips)?;
        let skip_auth = prefixes(&raw.skip_auth_prefixes)?;
        Ok(Self {
            running: RunningConfig {
                raw: Arc::new(raw),
                tunnel,
            },
            addresses,
            auth: (!auth.is_empty()).then_some(auth),
            allowed,
            denied,
            skip_auth,
            sniffing_configured,
        })
    }
}

fn prefixes(values: &[String]) -> Result<Vec<IpRange>, String> {
    values
        .iter()
        .map(|value| {
            value
                .parse::<IpPrefix>()
                .map(|prefix| prefix.to_range())
                .map_err(|_| "Body invalid".to_owned())
        })
        .collect()
}

async fn inbound_addresses(raw: &RawConfig) -> Result<BTreeMap<SocketAddr, Inbound>, String> {
    let mut addresses = BTreeMap::new();
    for (port, role) in [
        (raw.port, Inbound::Http),
        (raw.socks_port, Inbound::Socks),
        (raw.mixed_port, Inbound::Mixed),
    ] {
        if port == 0 {
            continue;
        }
        let ip = if !raw.allow_lan {
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else if matches!(raw.bind_address.as_str(), "" | "*") {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        } else {
            let host = raw
                .bind_address
                .trim_start_matches('[')
                .trim_end_matches(']');
            tokio::net::lookup_host((host, 0))
                .await
                .map_err(|e| format!("bind-address {host}: {e}"))?
                .next()
                .ok_or_else(|| format!("no address for {host}"))?
                .ip()
        };
        let addr = SocketAddr::new(ip, port);
        if addresses.insert(addr, role).is_some() {
            return Err(format!("multiple inbound listeners use {addr}"));
        }
    }
    Ok(addresses)
}

fn bind(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if address.ip() == IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED) {
        socket.set_only_v6(false)?;
    }
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

fn listener_task(
    listener: TcpListener,
    address: SocketAddr,
    live: watch::Receiver<Arc<Live>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(connection) => connection,
                Err(err) => {
                    eprintln!("listener {address}: {err}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let live = live.borrow().clone();
            let Some(kind) = live.addresses.get(&address).copied() else {
                continue;
            };
            let ip = peer.ip().to_canonical();
            if !live.allowed.iter().any(|range| range.contains(ip))
                || live.denied.iter().any(|range| range.contains(ip))
            {
                continue;
            }
            tokio::spawn(async move {
                let auth = live
                    .auth
                    .as_ref()
                    .filter(|_| !live.skip_auth.iter().any(|range| range.contains(ip)));
                let tunnel = live.running.tunnel.clone();
                let local = stream.local_addr().unwrap_or(address);
                let result = match kind {
                    Inbound::Http => {
                        handle_http_conn(stream, peer, local, kind.name(), auth, tunnel).await
                    }
                    Inbound::Socks => {
                        handle_socks_conn(stream, peer, local, kind.name(), auth, tunnel).await
                    }
                    Inbound::Mixed => {
                        handle_mixed_conn(stream, peer, local, kind.name(), auth, tunnel).await
                    }
                };
                if let Err(error) = result
                    && live.running.raw.log_level == mahoro_common::constant::LogLevel::Debug
                {
                    eprintln!("{} {peer}: {error}", kind.name());
                }
            });
        }
    })
}

type ListenerTasks = BTreeMap<SocketAddr, JoinHandle<()>>;

#[derive(Clone)]
pub struct Executor {
    live: watch::Sender<Arc<Live>>,
    listeners: Arc<Mutex<ListenerTasks>>,
    source: Arc<ConfigSource>,
    home: Arc<PathBuf>,
    cache: Arc<CacheStore>,
}

impl Executor {
    pub async fn start(
        config: ValidatedConfig,
        source: ConfigSource,
        home: PathBuf,
        cache: Arc<CacheStore>,
    ) -> Result<Self, String> {
        let stats = ConnectionManager::new();
        cache.set_store_selected(config.raw.profile.store_selected);
        let tunnel = Tunnel::from_validated_config_at(&config, Some(cache.clone()), stats, &home)?;
        tunnel.initialize_rule_providers().await;
        let live = Live::new(config.raw, tunnel).await?;
        let (sender, rx) = watch::channel(Arc::new(live));
        let mut pending = Vec::new();
        for &address in sender.borrow().addresses.keys() {
            let listener = bind(address).map_err(|err| format!("listen {address}: {err}"))?;
            pending.push((address, listener));
        }
        let listeners = pending
            .into_iter()
            .map(|(address, listener)| (address, listener_task(listener, address, rx.clone())))
            .collect();
        cache.set_store_selected(sender.borrow().running.raw.profile.store_selected);
        Ok(Self {
            live: sender,
            listeners: Arc::new(Mutex::new(listeners)),
            source: Arc::new(source),
            home: Arc::new(home),
            cache,
        })
    }

    async fn apply_change(&self, change: ConfigChange) -> Result<(), String> {
        let mut listeners = self.listeners.lock().await;
        let old = self.current();
        let mut rebuild = false;
        let live = match change {
            ConfigChange::Patch(mut patch) => {
                if patch.tun.as_ref().is_some_and(|v| !v.is_object())
                    || patch.tuic_server.as_ref().is_some_and(|v| !v.is_object())
                {
                    return Err("Body invalid".to_owned());
                }
                if patch.redir_port.is_some_and(|port| port != 0)
                    || patch.tproxy_port.is_some_and(|port| port != 0)
                    || patch.ss_config.as_ref().is_some_and(|s| !s.is_empty())
                    || patch.vmess_config.as_ref().is_some_and(|s| !s.is_empty())
                    || patch.tun.as_ref().is_some_and(|v| v["enable"] == true)
                    || patch
                        .tuic_server
                        .as_ref()
                        .is_some_and(|v| v["enable"] == true)
                {
                    return Err("requested inbound type is unavailable".to_owned());
                }
                let configured = self.live.borrow().sniffing_configured;
                if !configured {
                    patch.sniffing = None;
                }
                let mut raw = (*old.raw).clone();
                patch.apply_to(&mut raw);
                let mut live = Live::new(raw, old.tunnel.clone()).await?;
                live.sniffing_configured = configured;
                live
            }
            ConfigChange::Reload {
                path,
                payload,
                force,
            } => {
                rebuild = true;
                let bytes = if !payload.is_empty() {
                    payload.into_bytes()
                } else if path.is_empty() {
                    self.source.read().map_err(|e| e.to_string())?
                } else {
                    read_reload_path(&self.home, Path::new(&path))?
                };
                let mut config = parse_and_validate(&bytes).map_err(|e| e.to_string())?;
                let raw = &mut config.raw;
                raw.secret.clone_from(&old.raw.secret);
                raw.external_controller
                    .clone_from(&old.raw.external_controller);
                raw.external_controller_cors
                    .clone_from(&old.raw.external_controller_cors);
                if !force {
                    raw.port = old.raw.port;
                    raw.socks_port = old.raw.socks_port;
                    raw.mixed_port = old.raw.mixed_port;
                    raw.redir_port = old.raw.redir_port;
                    raw.tproxy_port = old.raw.tproxy_port;
                    raw.allow_lan = old.raw.allow_lan;
                    raw.bind_address.clone_from(&old.raw.bind_address);
                    raw.skip_auth_prefixes
                        .clone_from(&old.raw.skip_auth_prefixes);
                    raw.lan_allowed_ips.clone_from(&old.raw.lan_allowed_ips);
                    raw.lan_disallowed_ips
                        .clone_from(&old.raw.lan_disallowed_ips);
                }
                ensure_supported_inbounds(raw)?;
                let tunnel = Tunnel::from_validated_config_at(
                    &config,
                    Some(self.cache.clone()),
                    old.tunnel.stats().clone(),
                    &self.home,
                )?;
                tunnel.initialize_rule_providers().await;
                Live::new(config.raw, tunnel).await?
            }
        };
        self.replace_listeners(&mut listeners, live, rebuild)
            .await?;
        if rebuild {
            old.tunnel.stop_rule_provider_updates();
        }
        Ok(())
    }

    async fn replace_listeners(
        &self,
        tasks: &mut ListenerTasks,
        live: Live,
        rebuild: bool,
    ) -> Result<(), String> {
        let mut pending = Vec::new();
        let mut stopped = Vec::new();
        let new_addresses: Vec<_> = live
            .addresses
            .keys()
            .filter(|address| !tasks.contains_key(address))
            .copied()
            .collect();
        for address in new_addresses {
            let overlapping: Vec<_> = tasks
                .keys()
                .filter(|old| {
                    !live.addresses.contains_key(old)
                        && old.port() == address.port()
                        && (old.ip().is_unspecified() || address.ip().is_unspecified())
                })
                .copied()
                .collect();
            for old in overlapping {
                if let Some(task) = tasks.remove(&old) {
                    task.abort();
                    let _ = task.await;
                    stopped.push(old);
                }
            }
            match bind(address) {
                Ok(listener) => pending.push((address, listener)),
                Err(error) => {
                    drop(pending);
                    for old in stopped {
                        let listener = bind(old).map_err(|rollback| {
                            format!("listen {address}: {error}; restore {old}: {rollback}")
                        })?;
                        tasks.insert(old, listener_task(listener, old, self.live.subscribe()));
                    }
                    return Err(format!("listen {address}: {error}"));
                }
            }
        }
        if !rebuild {
            live.running
                .tunnel
                .apply_runtime_settings(&live.running.raw);
        }
        self.cache
            .set_store_selected(live.running.raw.profile.store_selected);
        let live = Arc::new(live);
        self.live.send_replace(live.clone());
        let retired: Vec<_> = tasks
            .keys()
            .filter(|addr| !live.addresses.contains_key(addr))
            .copied()
            .collect();
        for address in retired {
            if let Some(task) = tasks.remove(&address) {
                task.abort();
                let _ = task.await;
            }
        }
        for (address, listener) in pending {
            tasks.insert(
                address,
                listener_task(listener, address, self.live.subscribe()),
            );
        }
        Ok(())
    }
}

impl ConfigRuntime for Executor {
    fn current(&self) -> RunningConfig {
        self.live.borrow().running.clone()
    }

    fn apply(&self, change: ConfigChange) -> BoxFuture<'_, Result<(), String>> {
        let executor = self.clone();
        Box::pin(async move {
            tokio::spawn(async move { executor.apply_change(change).await })
                .await
                .map_err(|e| e.to_string())?
        })
    }
}

fn read_reload_path(home: &Path, path: &Path) -> Result<Vec<u8>, String> {
    if !path.is_absolute() {
        return Err("path is not a absolute path".to_owned());
    }
    let mut roots = vec![home.to_owned()];
    if let Some(paths) = std::env::var_os("SAFE_PATHS") {
        roots.extend(std::env::split_paths(&paths));
    }
    let resolved = path.canonicalize().map_err(|e| e.to_string())?;
    if !roots.iter().any(|root| {
        root.canonicalize()
            .ok()
            .is_some_and(|root| resolved.starts_with(root))
    }) {
        let allowed = roots
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(format!(
            "path is not subpath of home directory or SAFE_PATHS: {} \n allowed paths: [{allowed}]",
            path.display()
        ));
    }
    std::fs::read(resolved).map_err(|e| e.to_string())
}

pub fn ensure_supported_inbounds(raw: &RawConfig) -> Result<(), String> {
    if raw.redir_port != 0
        || raw.tproxy_port != 0
        || raw.tun.enable
        || raw.tuic_server.enable
        || !raw.ss_config.is_empty()
        || !raw.vmess_config.is_empty()
        || !raw.listeners.is_empty()
    {
        return Err("requested inbound type is unavailable".to_owned());
    }
    Ok(())
}
