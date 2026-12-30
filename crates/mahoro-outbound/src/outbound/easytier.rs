//! EasyTier outbound over the upstream `easytier-core` crate (`adapter/outbound/easytier.go`).
//!
//! The instance starts on the first dial and restarts with a backoff after it fails or stops.
//! Peer traffic uses this proxy's dialer; overlay connections use the core's user-space stack.

mod config;
mod host;
mod overlay;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use easytier_core::config::toml::TomlConfig;
use easytier_core::connectivity::composite::ConnectorHostAdapter;
use easytier_core::gateway::{DataPlaneTcpStream, DataPlaneUdpSocket};
use easytier_core::instance::{CoreHostAdapters, CoreInstance, CoreInstanceState};
use easytier_core::process_runtime::CoreProcessRuntime;
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, PTR};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use mahoro_common::constant::LogLevel;
use mahoro_common::metadata::Metadata;
use mahoro_common::safe_path::SafePath;
use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::{DnsResolver, IpFamily};
use mahoro_net::dialer::{DEFAULT_TCP_TIMEOUT, DialOptions};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayStore, DialContext, PooledDialContext,
    ProxyAdapter, ProxyType, TrackedDatagram, with_remote_ip,
};

use self::config::Config;
use self::host::{DiscardPackets, EventLog, Host};
use self::overlay::Node;

const DEFAULT_STATE_DIR: &str = "easytier";
const INSTANCE_ID_FILE: &str = "instance_id";
const DNS_TTL: u32 = 60;
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

type Core = CoreInstance<ConnectorHostAdapter<Host, Host>>;

pub(super) struct EasyTier {
    name: String,
    udp: bool,
    settings: Arc<Settings>,
    delays: DelayStore,
    state: OnceLock<watch::Receiver<Option<Arc<Core>>>>,
    cancel: CancellationToken,
}

/// What a (re)start needs, shared with the supervising task.
struct Settings {
    name: String,
    instance_name: String,
    config: String,
    state_dir: PathBuf,
    zone: String,
    interface: Option<String>,
    routing_mark: Option<u32>,
}

impl EasyTier {
    /// Checks the options mihomo rejects while it builds the proxy.
    pub(super) fn validate(name: &str, config: &StructureDecoder<'_>) -> Result<(), String> {
        structured(name, config)?.validate()
    }

    pub(super) fn from_config(
        name: String,
        config: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<Self, String> {
        let structured = structured(&name, config)?;
        let rendered = config::apply_required_flags(&structured.render()?);
        let state_dir = match string(config, "state-dir")? {
            dir if dir.is_empty() => Path::new(DEFAULT_STATE_DIR).join(&name),
            dir => PathBuf::from(dir),
        };
        let state_dir = SafePath::new(home, &state_dir)?.path().to_owned();
        let interface = string(config, "interface-name")?;
        let routing_mark = config
            .get_i64_opt("routing-mark")
            .map_err(|error| error.to_string())?
            .unwrap_or_default() as u32;
        Ok(Self {
            udp: flag(config, "udp")?.unwrap_or_default(),
            settings: Arc::new(Settings {
                name: name.clone(),
                instance_name: structured.instance_name,
                config: rendered,
                state_dir,
                zone: overlay::normalize_zone(&structured.tld_dns_zone),
                interface: (!interface.is_empty()).then_some(interface),
                routing_mark: (routing_mark != 0).then_some(routing_mark),
            }),
            name,
            delays: DelayStore::default(),
            state: OnceLock::new(),
            cancel: CancellationToken::new(),
        })
    }

    /// Starts the supervisor on first use and waits until an instance is running.
    async fn ensure_started(&self, context: &DialContext) -> io::Result<Overlay> {
        let mut state = self
            .state
            .get_or_init(|| {
                let (sender, receiver) = watch::channel(None);
                tokio::spawn(supervise(
                    self.settings.clone(),
                    PooledDialContext::new(context),
                    sender,
                    self.cancel.clone(),
                ));
                receiver
            })
            .clone();
        loop {
            let running = state
                .borrow_and_update()
                .clone()
                .filter(|core| core.state() == CoreInstanceState::Running);
            if let Some(core) = running {
                return Ok(Overlay {
                    core,
                    settings: self.settings.clone(),
                    resolver: context.resolver.clone(),
                });
            }
            tokio::select! {
                () = self.cancel.cancelled() => return Err(closed()),
                changed = state.changed() => changed.map_err(|_| closed())?,
            }
        }
    }
}

impl Drop for EasyTier {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn closed() -> io::Error {
    io::Error::other("easytier outbound closed")
}

/// Keeps one instance running, restarting it with a backoff (`EasyTier.loop`).
async fn supervise(
    settings: Arc<Settings>,
    context: PooledDialContext,
    state: watch::Sender<Option<Arc<Core>>>,
    cancel: CancellationToken,
) {
    let mut backoff = MIN_BACKOFF;
    loop {
        let started = tokio::select! {
            () = cancel.cancelled() => return,
            started = settings.start(&context) => started,
        };
        match started {
            Ok(core) => {
                backoff = MIN_BACKOFF;
                state.send_replace(Some(core.clone()));
                let stopped = tokio::select! {
                    () = cancel.cancelled() => false,
                    () = core.wait() => true,
                };
                state.send_replace(None);
                core.stop().await;
                if !stopped {
                    return;
                }
                context.log(
                    LogLevel::Warning,
                    format!(
                        "[EasyTier]({}) instance stopped; restarting in {}s",
                        settings.name,
                        backoff.as_secs()
                    ),
                );
            }
            Err(error) => context.log(
                LogLevel::Warning,
                format!(
                    "[EasyTier]({}) start failed: {error:#}; retry in {}s",
                    settings.name,
                    backoff.as_secs()
                ),
            ),
        }
        tokio::select! {
            () = cancel.cancelled() => return,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

impl Settings {
    async fn start(&self, context: &PooledDialContext) -> anyhow::Result<Arc<Core>> {
        std::fs::create_dir_all(&self.state_dir)
            .map_err(|error| anyhow::anyhow!("easytier: create state-dir: {error}"))?;
        let state_dir = self.state_dir.clone();
        let id = tokio::task::spawn_blocking(move || load_instance_id(&state_dir)).await??;
        let toml = config::bind_instance_identity(&self.config, &id, &self.instance_name);
        let mut options: DialOptions = context.context().dialer.default_options().clone();
        if self.interface.is_some() {
            options.interface_name.clone_from(&self.interface);
        }
        if self.routing_mark.is_some() {
            options.routing_mark = self.routing_mark;
        }
        let host = Arc::new(Host::new(context.clone(), options));
        let connector = Arc::new(ConnectorHostAdapter::new(host.clone(), host.clone()));
        let mut adapters = CoreHostAdapters::new(
            connector,
            host,
            Arc::new(DiscardPackets),
            CoreProcessRuntime::new(),
        );
        let events = Arc::new(EventLog::new(self.name.clone(), context.clone()));
        adapters.events = events.clone();
        adapters.config.set_smoltcp_stack(true);
        let core = CoreInstance::from_toml(TomlConfig::new_from_str(&toml)?, adapters)?;
        core.start().await?;
        events.started(&id);
        Ok(core)
    }
}

fn load_instance_id(state_dir: &Path) -> anyhow::Result<String> {
    use std::io::{Read, Write};

    let path = state_dir.join(INSTANCE_ID_FILE);
    match path.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let id = uuid::Uuid::new_v4().to_string();
            let mut staged = tempfile::NamedTempFile::new_in(state_dir)?;
            writeln!(staged, "{id}")?;
            staged.as_file().sync_all()?;
            match staged.persist_noclobber(&path) {
                Ok(_) => return Ok(id),
                Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.error.into()),
            }
        }
        Err(error) => return Err(error.into()),
        Ok(meta) if !meta.is_file() => anyhow::bail!("instance_id is not a regular file"),
        Ok(_) => {}
    }
    // A concurrent creator won, or we are restarting. Never rewrite a valid
    // identity or treat an unreadable one as permission to invent a new ID.
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(129)
        .read_to_string(&mut text)?;
    if text.len() > 128 {
        anyhow::bail!("instance_id exceeds 128 bytes");
    }
    parse_instance_id(&text)
}

/// The EasyTier Go host's `parseInstanceUUID`: 32 hex digits, dashes optional.
fn parse_instance_id(text: &str) -> anyhow::Result<String> {
    let digits = text.trim().replace('-', "");
    let mut bytes = [0u8; 16];
    if digits.len() != 32 || !digits.is_ascii() {
        anyhow::bail!("invalid EasyTier instance ID {text:?}");
    }
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[index * 2..index * 2 + 2], 16)
            .map_err(|_| anyhow::anyhow!("invalid EasyTier instance ID {text:?}"))?;
    }
    Ok(uuid::Uuid::from_bytes(bytes).to_string())
}

/// A running instance plus what overlay name resolution needs.
#[derive(Clone)]
struct Overlay {
    core: Arc<Core>,
    settings: Arc<Settings>,
    resolver: Arc<DnsResolver>,
}

impl Overlay {
    async fn nodes(&self) -> Vec<Node> {
        let mut nodes = Vec::new();
        let local = self.core.node_snapshot().await;
        let node = Node {
            hostname: local.hostname,
            ipv4: local.ipv4_addr.map(|inet| inet.address()),
        };
        if !node.hostname.is_empty() || node.ipv4.is_some() {
            nodes.push(node);
        }
        for route in self.core.route_snapshots().await {
            let Some(address) = route.ipv4_addr.and_then(|inet| inet.address) else {
                continue;
            };
            nodes.push(Node {
                hostname: route.hostname,
                ipv4: Some(Ipv4Addr::from(address.addr)),
            });
        }
        nodes
    }

    async fn resolve_ipv4(&self, host: &str) -> io::Result<Ipv4Addr> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return match ip.to_canonical() {
                IpAddr::V4(ip) => Ok(ip),
                IpAddr::V6(_) => Err(ipv4_only()),
            };
        }
        let zone = &self.settings.zone;
        if let Some(ip) = overlay::lookup_overlay_host(host, zone, &self.nodes().await) {
            return Ok(ip);
        }
        if overlay::is_magic_dns(host, zone) {
            return Err(io::Error::other(format!(
                "easytier: overlay hostname {host:?} was not found"
            )));
        }
        let resolved = self
            .resolver
            .resolve_proxy_host(host, Some(IpFamily::V4))
            .await
            .map_err(io::Error::other)?;
        resolved
            .ips
            .iter()
            .find_map(|ip| match ip.to_canonical() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            })
            .ok_or_else(|| io::Error::other(format!("easytier: resolve {host:?}: no IPv4 address")))
    }

    /// mihomo's `ResolveUDP`.
    async fn udp_target(&self, metadata: &Metadata) -> io::Result<SocketAddr> {
        if !metadata.host.is_empty() {
            let ip = self.resolve_ipv4(&metadata.host).await.map_err(|error| {
                io::Error::new(error.kind(), format!("can't resolve ip: {error}"))
            })?;
            return Ok(SocketAddr::from((ip, metadata.dst_port)));
        }
        match metadata.dst_ip.map(|ip| ip.to_canonical()) {
            Some(IpAddr::V6(_)) => Err(ipv4_only()),
            ip => Ok(SocketAddr::new(
                ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                metadata.dst_port,
            )),
        }
    }
}

fn ipv4_only() -> io::Error {
    io::Error::other("easytier: overlay dial supports IPv4 only")
}

impl ProxyAdapter for EasyTier {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::EasyTier
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn is_l3_protocol(&self, _: &Metadata) -> bool {
        true
    }

    fn exchange_dns<'a>(
        &'a self,
        request: &'a Message,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Message>> {
        Box::pin(async move {
            let question = request
                .queries
                .first()
                .ok_or_else(|| io::Error::other("should have one question at least"))?;
            let overlay = self.ensure_started(context).await?;
            let nodes = overlay.nodes().await;
            let zone = &overlay.settings.zone;
            let name = question.name().to_utf8();
            let mut response = Message::response(request.metadata.id, request.metadata.op_code);
            response.metadata.authoritative = true;
            response.metadata.recursion_available = true;
            if request.metadata.op_code == OpCode::Query {
                response.metadata.recursion_desired = request.metadata.recursion_desired;
                response.metadata.checking_disabled = request.metadata.checking_disabled;
            }
            response.add_query(question.clone());

            let answer = match question.query_type() {
                RecordType::A => {
                    overlay::lookup_overlay_host(&name, zone, &nodes).map(|ip| RData::A(A(ip)))
                }
                RecordType::PTR => overlay::parse_ipv4_ptr(&name)
                    .and_then(|ip| overlay::lookup_overlay_ptr(ip, zone, &nodes))
                    .map(Name::from_ascii)
                    .transpose()
                    .map_err(io::Error::other)?
                    .map(|name| RData::PTR(PTR(name))),
                _ => return Ok(response),
            };
            if let Some(answer) = answer {
                response.add_answer(Record::from_rdata(question.name().clone(), DNS_TTL, answer));
            } else {
                response.metadata.response_code = ResponseCode::NXDomain;
            }
            Ok(response)
        })
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let overlay = self.ensure_started(context).await?;
            let host = match (&metadata.host, metadata.dst_ip) {
                (host, _) if !host.is_empty() => host.clone(),
                (_, Some(ip)) => ip.to_string(),
                _ => String::new(),
            };
            let ip = overlay.resolve_ipv4(&host).await?;
            let target = SocketAddr::from((ip, metadata.dst_port));
            let stream = overlay
                .core
                .data_plane_tcp_connect(target, DEFAULT_TCP_TIMEOUT)
                .await
                .map_err(io::Error::other)?;
            Ok(with_remote_ip(
                Box::new(EasyTierStream(stream)),
                Some(IpAddr::V4(ip)),
            ))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let overlay = self.ensure_started(context).await?;
            let destination = overlay.udp_target(metadata).await?;
            let socket = overlay
                .core
                .data_plane_udp_bind(0, DEFAULT_TCP_TIMEOUT)
                .await
                .map_err(io::Error::other)?;
            Ok(TrackedDatagram::new(
                self,
                Box::new(EasyTierDatagram { socket, overlay }),
                destination,
                Default::default(),
                String::new(),
            ))
        })
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
}

struct EasyTierStream(DataPlaneTcpStream);

impl AsyncRead for EasyTierStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buffer)
    }
}

impl AsyncWrite for EasyTierStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct EasyTierDatagram {
    socket: DataPlaneUdpSocket,
    overlay: Overlay,
}

impl DatagramSocket for EasyTierDatagram {
    fn resolve_target<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> Option<BoxFuture<'a, io::Result<SocketAddr>>> {
        Some(Box::pin(async move {
            self.overlay.udp_target(&metadata.pure()).await
        }))
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(self.socket.send_to(payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(self.socket.recv_from(buffer))
    }
}

fn structured(name: &str, config: &StructureDecoder<'_>) -> Result<Config, String> {
    Ok(Config {
        network_name: string(config, "network-name")?,
        network_secret: string(config, "network-secret")?,
        hostname: string(config, "hostname")?,
        ipv4: string(config, "ipv4")?,
        dhcp: flag(config, "dhcp")?.unwrap_or_default(),
        peers: list(config, "peers")?,
        listeners: list(config, "listeners")?,
        no_listener: flag(config, "no-listener")?,
        mapped_listeners: list(config, "mapped-listeners")?,
        exit_nodes: list(config, "exit-nodes")?,
        proxy_networks: list(config, "proxy-networks")?,
        instance_name: match string(config, "instance-name")? {
            instance if instance.is_empty() => name.to_owned(),
            instance => instance,
        },
        accept_dns: flag(config, "accept-dns")?,
        enable_exit_node: flag(config, "enable-exit-node")?,
        enable_encryption: flag(config, "enable-encryption")?,
        encryption_algorithm: string(config, "encryption-algorithm")?,
        private_mode: flag(config, "private-mode")?,
        latency_first: flag(config, "latency-first")?,
        disable_p2p: flag(config, "disable-p2p")?,
        enable_kcp_proxy: flag(config, "enable-kcp-proxy")?,
        disable_kcp_input: flag(config, "disable-kcp-input")?,
        enable_quic_proxy: flag(config, "enable-quic-proxy")?,
        disable_quic_input: flag(config, "disable-quic-input")?,
        mtu: config
            .get_i64_opt("mtu")
            .map_err(|error| error.to_string())?
            .unwrap_or_default(),
        tld_dns_zone: string(config, "tld-dns-zone")?,
        secure_mode: flag(config, "secure-mode")?,
        local_private_key: string(config, "local-private-key")?,
        local_public_key: string(config, "local-public-key")?,
    })
}

fn string(config: &StructureDecoder<'_>, name: &str) -> Result<String, String> {
    config
        .get_string_opt(name)
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())
}

fn list(config: &StructureDecoder<'_>, name: &str) -> Result<Vec<String>, String> {
    config
        .get_string_slice_opt(name)
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())
}

fn flag(config: &StructureDecoder<'_>, name: &str) -> Result<Option<bool>, String> {
    config.get_bool_opt(name).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_id_has_one_winner_and_never_replaces_unreadable_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let first = std::thread::scope(|scope| {
            let tasks: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| load_instance_id(path).unwrap()))
                .collect();
            let id = load_instance_id(path).unwrap();
            for task in tasks {
                assert_eq!(task.join().unwrap(), id);
            }
            id
        });
        let file = path.join(INSTANCE_ID_FILE);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            format!("{first}\n")
        );
        for bad in [b"".as_slice(), &[0xff], &[b'0'; 129]] {
            std::fs::write(&file, bad).unwrap();
            assert!(load_instance_id(path).is_err());
            assert_eq!(std::fs::read(&file).unwrap(), bad);
        }
    }

    #[test]
    fn instance_ids_normalize_like_the_go_host() {
        assert_eq!(
            parse_instance_id(" 0123456789ABCDEF0123456789abcdef\n").unwrap(),
            "01234567-89ab-cdef-0123-456789abcdef"
        );
        assert_eq!(
            parse_instance_id("bogus").unwrap_err().to_string(),
            r#"invalid EasyTier instance ID "bogus""#
        );
    }
}
