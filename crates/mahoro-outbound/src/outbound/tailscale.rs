use std::collections::HashSet;
use std::fs::{File, TryLockError};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::safe_path::SafePath;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_net::dialer::TunDialMark;
use mahoro_net::interfaces::auto_detect::InterfaceMonitor;
use tailscale::netstack::{TcpStream, UdpSocket};
use tailscale::{Config, Device, DnsConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use url::Url;

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext, ProxyAdapter,
    ProxyType, TrackedDatagram, with_remote_ip,
};

mod doh;
mod split_dns;

const FIRST_EPHEMERAL_PORT: u16 = 49152;
const START_TIMEOUT: Duration = Duration::from_secs(30);

struct Profile {
    hostname: String,
    auth_key: String,
    control_url: Url,
    state_dir: String,
    udp: bool,
}

impl Profile {
    fn parse(map: &IndexMap<String, DynValue>) -> Result<Self, String> {
        let decoder = StructureDecoder::new_proxy_or_inbound(map);
        let string = |field| {
            decoder
                .get_string_opt(field)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let flag = |field| {
            decoder
                .get_bool_opt(field)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        for key in map.keys() {
            let normalized = key.replace('_', "-").to_ascii_lowercase();
            match normalized.as_str() {
                "name"
                | "type"
                | "hostname"
                | "auth-key"
                | "control-url"
                | "state-dir"
                | "udp"
                | "ip-version"
                | "ephemeral"
                | "accept-routes"
                | "exit-node"
                | "exit-node-allow-lan-access"
                | "dialer-proxy"
                | "interface-name"
                | "routing-mark"
                | "tfo"
                | "mptcp" => {}
                _ => {
                    return Err(format!(
                        "Tailscale option {key} is outside the private IPv4 profile"
                    ));
                }
            }
        }
        for field in ["dialer-proxy", "interface-name", "exit-node"] {
            if !string(field)?.is_empty() {
                return Err(format!(
                    "Tailscale {field} is outside the private IPv4 profile"
                ));
            }
        }
        for field in [
            "ephemeral",
            "accept-routes",
            "exit-node-allow-lan-access",
            "tfo",
            "mptcp",
        ] {
            if flag(field)? {
                return Err(format!(
                    "Tailscale {field} is outside the private IPv4 profile"
                ));
            }
        }
        if decoder
            .get_i64_opt("routing-mark")
            .map_err(|error| error.to_string())?
            .is_some_and(|mark| mark != 0)
        {
            return Err("Tailscale routing-mark is outside the private IPv4 profile".into());
        }
        if string("ip-version")? != "ipv4" {
            return Err("Tailscale requires explicit ip-version: ipv4 in this profile".into());
        }
        let control_url = Url::parse(&string("control-url")?)
            .map_err(|_| "Tailscale requires an explicit private HTTPS control-url".to_owned())?;
        if control_url.scheme() != "https"
            || !matches!(
                control_url.host(),
                Some(url::Host::Ipv4(address)) if address.is_private() || address.is_loopback()
            )
            || !control_url.username().is_empty()
            || control_url.password().is_some()
            || control_url.query().is_some()
            || control_url.fragment().is_some()
            || control_url.path() != "/"
        {
            return Err("Tailscale requires a private HTTPS IPv4 control-url origin".into());
        }
        let hostname = string("hostname")?;
        let auth_key = string("auth-key")?;
        let state_dir = string("state-dir")?;
        if hostname.is_empty() || auth_key.is_empty() || state_dir.is_empty() {
            return Err("Tailscale requires explicit hostname, auth-key and state-dir".into());
        }
        Ok(Self {
            hostname,
            auth_key,
            control_url,
            state_dir,
            udp: flag("udp")?,
        })
    }

    fn state_path(&self, home: &Path) -> Result<SafePath, String> {
        SafePath::new(home, Path::new(&self.state_dir))
    }
}

pub(super) struct Tailscale {
    name: String,
    profile: Arc<Profile>,
    state: SafePath,
    runtime: AsyncMutex<Option<Generation>>,
    delays: DelayStore,
}

enum Generation {
    Starting(Starting),
    Ready(Arc<RunningDevice>),
}

struct Starting(JoinHandle<io::Result<Arc<RunningDevice>>>);

impl Drop for Starting {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Tailscale {
    pub(super) fn validate(
        map: &IndexMap<String, DynValue>,
        home: Option<&Path>,
    ) -> Result<(), String> {
        let profile = Profile::parse(map)?;
        if let Some(home) = home {
            profile.state_path(home)?;
        }
        Ok(())
    }

    pub(super) fn from_config(
        name: String,
        map: &IndexMap<String, DynValue>,
        home: &Path,
    ) -> Result<Self, String> {
        let profile = Profile::parse(map)?;
        let state = profile.state_path(home)?;
        Ok(Self {
            name,
            profile: Arc::new(profile),
            state,
            runtime: AsyncMutex::default(),
            delays: DelayStore::default(),
        })
    }

    async fn running(&self, ctx: &DialContext) -> io::Result<Arc<RunningDevice>> {
        let options = ctx.dialer.default_options();
        if ctx.has_upstream_proxy()
            || options
                .interface_name
                .as_ref()
                .is_some_and(|name| !name.is_empty())
            || options.routing_mark.is_some_and(|mark| mark != 0)
            || options.disable_keepalive
            || options.keepalive_idle != 0
            || options.keepalive_interval != 0
            || options.fast_open
            || options.multipath
            || TunDialMark::is_active()
            || InterfaceMonitor::outbound_selection_active()
            || !ctx.custom_trust_certificates().is_empty()
        {
            return Err(unsupported(
                "Tailscale cannot apply the configured Mahoro underlay socket or certificate policy",
            ));
        }

        let mut active = self.runtime.lock().await;
        if let Some(Generation::Ready(runtime)) = &*active {
            return Ok(runtime.clone());
        }
        if active.is_none() {
            let profile = self.profile.clone();
            let state = self.state.clone();
            // A DNS or dial timeout can end its caller before registration completes.
            *active = Some(Generation::Starting(Starting(tokio::spawn(async move {
                RunningDevice::start(&profile, &state).await
            }))));
        }
        let Some(Generation::Starting(starting)) = active.as_mut() else {
            unreachable!("a starting Tailscale generation is installed before awaiting it");
        };
        let result = (&mut starting.0).await.map_err(io::Error::other);
        *active = None;
        let runtime = result??;
        *active = Some(Generation::Ready(runtime.clone()));
        Ok(runtime)
    }
}

struct RunningDevice {
    node: Option<(Device, File)>,
    doh: doh::Clients,
    peer_dns: Arc<mahoro_dns::WireCache>,
    ports: Arc<Mutex<Ports>>,
}

impl RunningDevice {
    async fn start(profile: &Profile, state: &SafePath) -> io::Result<Arc<Self>> {
        let state = state.checked_path().map_err(io::Error::other)?;
        let mut directories = tokio::fs::DirBuilder::new();
        directories.recursive(true).mode(0o700);
        directories.create(&state).await?;
        let directory_lock = File::open(&state)?;
        directory_lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                "Tailscale state directory is already in use",
            ),
            TryLockError::Error(error) => io::Error::new(
                error.kind(),
                format!("cannot lock Tailscale state directory: {error}"),
            ),
        })?;

        let keys = SafePath::new(&state, Path::new("keys.json")).map_err(io::Error::other)?;
        let mut options = Config::default_with_key_file(keys.path())
            .await
            .map_err(io::Error::other)?;
        options.control_server_url = profile.control_url.clone();
        options.requested_hostname = Some(profile.hostname.clone());
        options.ephemeral = false;
        options.accept_routes = false;
        options.accept_dns = true;

        let device = Device::new(&options, Some(profile.auth_key.clone()))
            .await
            .map_err(io::Error::other)?;
        let mut runtime = Self {
            node: Some((device, directory_lock)),
            doh: doh::Clients::default(),
            peer_dns: Arc::default(),
            ports: Arc::new(Mutex::new(Ports {
                next: FIRST_EPHEMERAL_PORT,
                active: HashSet::new(),
            })),
        };
        if let Err(error) = runtime
            .device()
            .wait_until_running(Some(START_TIMEOUT))
            .await
        {
            // Complete the failed generation before exposing the directory to another owner.
            if let Some((device, directory_lock)) = runtime.node.take() {
                let _ = tokio::spawn(Self::stop(device, directory_lock)).await;
            }
            return Err(io::Error::other(error));
        }
        Ok(Arc::new(runtime))
    }

    async fn stop(device: Device, directory_lock: File) {
        let _ = device.shutdown(Some(Duration::from_secs(3))).await;
        drop(directory_lock);
    }

    fn device(&self) -> &Device {
        &self.node.as_ref().expect("running device owns its state").0
    }

    async fn open_udp(self: &Arc<Self>) -> io::Result<LeasedUdp> {
        let local = self.device().ipv4_addr().await.map_err(io::Error::other)?;
        let port = PortLease::acquire(&self.ports)?;
        let running = self.clone();
        // Own the socket and lease through the actor's bind response even if the caller cancels.
        tokio::spawn(async move {
            let socket = running
                .device()
                .udp_bind((local, port.value).into())
                .await
                .map_err(io::Error::other)?;
            Ok(LeasedUdp {
                socket,
                _port: port,
            })
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn target(self: &Arc<Self>, metadata: &Metadata) -> io::Result<SocketAddr> {
        let address = if metadata.host.is_empty() {
            match metadata.dst_ip.map(|address| address.to_canonical()) {
                Some(IpAddr::V4(address)) => Some(address),
                _ => None,
            }
        } else if let Ok(address) = metadata.host.parse::<IpAddr>() {
            match address.to_canonical() {
                IpAddr::V4(address) => Some(address),
                IpAddr::V6(_) => None,
            }
        } else if !metadata.host.trim_end_matches('.').contains('.') {
            self.device()
                .resolve(&metadata.host)
                .await
                .map_err(io::Error::other)?
        } else {
            let mut name = Name::from_utf8(&metadata.host).map_err(io::Error::other)?;
            name.set_fqdn(true);
            // The outbound dialer owns a resolver separate from the public
            // nameserver. Scope cached answers to this device generation.
            let key = Query::query(name, RecordType::A);
            let (response, _) = self
                .peer_dns
                .exchange(&key, || {
                    let runtime = self.clone();
                    let mut request = Message::query();
                    request.add_query(key.clone());
                    async move { Ok(runtime.exchange_dns(&request).await?) }
                })
                .await
                .map_err(io::Error::other)?;
            if response.metadata.response_code != ResponseCode::NoError {
                return Err(io::Error::other(format!(
                    "Tailscale DNS returned {}",
                    response.metadata.response_code
                )));
            }
            response
                .answers
                .into_iter()
                .find_map(|record| match record.data {
                    RData::A(ip) if tailnet_ipv4(ip.0) => Some(ip.0),
                    _ => None,
                })
        };
        let address = address
            .filter(|address| tailnet_ipv4(*address))
            .ok_or_else(|| {
                unsupported("Tailscale destination requires an IPv4 tailnet peer in this profile")
            })?;
        Ok((address, metadata.dst_port).into())
    }

    async fn exchange_dns(self: &Arc<Self>, request: &Message) -> io::Result<Message> {
        let question = request
            .queries
            .first()
            .ok_or_else(|| io::Error::other("should have one question at least"))?;
        let kind = question.query_type();
        let magic_dns_type = matches!(kind, RecordType::A | RecordType::AAAA | RecordType::PTR);
        if question.query_class() != DNSClass::IN {
            return Err(unsupported("Tailscale DNS requires an IN question"));
        }
        if !magic_dns_type && !matches!(kind, RecordType::TXT | RecordType::MX | RecordType::SRV) {
            return Err(unsupported(
                "Tailscale DNS query type is outside the private IPv4 profile",
            ));
        }

        let device = self.device();
        let config = device
            .dns_config()
            .await
            .map_err(io::Error::other)?
            .filter(|config| config.magic_dns)
            .ok_or_else(|| io::Error::other("Tailscale DNS is not ready"))?;
        let fqdn = question.name().to_utf8();
        let host = fqdn.trim_end_matches('.').to_ascii_lowercase();
        let search_name = config.search_domains.iter().any(|domain| {
            !domain.is_empty()
                && (host == *domain
                    || host
                        .strip_suffix(domain)
                        .is_some_and(|prefix| prefix.ends_with('.')))
        });
        let peer_ptr = kind == RecordType::PTR && ipv4_ptr(&host).is_some_and(tailnet_ipv4);
        if !peer_ptr
            && (!search_name
                || self
                    .uses_search_split_route(&config, question.name(), &host)
                    .await?)
        {
            return self.forward_dns(&config, request, question).await;
        }
        if !magic_dns_type {
            return Err(unsupported(
                "Tailscale MagicDNS supports only IN A, AAAA and PTR in this profile",
            ));
        }
        let raw = device
            .query_dns(&fqdn, u16::from(kind))
            .await
            .map_err(io::Error::other)?;
        let mut response = Message::from_vec(&raw.response).map_err(io::Error::other)?;
        if !raw.resolvers_consulted.is_empty() || response.metadata.truncation {
            return Err(unsupported(
                "Tailscale DNS response exceeds the private IPv4 profile",
            ));
        }
        response.metadata.id = request.metadata.id;
        Ok(response)
    }

    async fn uses_search_split_route(
        &self,
        config: &DnsConfig,
        name: &Name,
        host: &str,
    ) -> io::Result<bool> {
        if split_dns::split_resolvers(config, name).is_none_or(|resolvers| resolvers.is_empty())
            || config.routes.iter().any(|(zone, resolvers)| {
                resolvers.is_empty()
                    && !config.https_routes.contains_key(zone)
                    && Name::from_ascii(zone).is_ok_and(|zone| zone.zone_of(name))
            })
            || config
                .extra_records
                .iter()
                .any(|record| record.name == host)
        {
            return Ok(false);
        }

        // The control's name for our node carries its MagicDNS suffix. The search
        // list can also contain unrelated domains that have an explicit split route.
        let device = self.device();
        let node = device.self_node().await.map_err(io::Error::other)?;
        let Some(zone) = node.tailnet.and_then(|zone| Name::from_ascii(zone).ok()) else {
            return Ok(false);
        };
        if zone.zone_of(name) {
            return Ok(false);
        }

        let mut owner = name.clone();
        while owner.num_labels() > 1 {
            let peer = device
                .peer_by_name(&owner.to_ascii())
                .await
                .map_err(io::Error::other)?;
            if peer.is_some_and(|peer| owner == *name || peer.resolves_subdomains()) {
                return Ok(false);
            }
            owner = owner.base_name();
        }
        Ok(true)
    }
}

impl Drop for RunningDevice {
    fn drop(&mut self) {
        if let Some((device, directory_lock)) = self.node.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(Self::stop(device, directory_lock));
        }
    }
}

impl ProxyAdapter for Tailscale {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Tailscale
    }

    fn support_udp(&self) -> bool {
        self.profile.udp
    }

    fn is_l3_protocol(&self, _metadata: &Metadata) -> bool {
        true
    }

    fn exchange_dns<'a>(
        &'a self,
        request: &'a Message,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Message>> {
        Box::pin(async move { self.running(ctx).await?.exchange_dns(request).await })
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let runtime = self.running(ctx).await?;
            let address = runtime.target(metadata).await?;
            let stream = runtime
                .device()
                .tcp_connect(address)
                .await
                .map_err(io::Error::other)?;
            Ok(with_remote_ip(
                Box::new(TailnetStream {
                    stream,
                    _runtime: runtime.clone(),
                }),
                Some(address.ip()),
            ))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            if !self.profile.udp {
                return Err(unsupported(
                    "UDP relay is disabled for this Tailscale proxy",
                ));
            }
            let runtime = self.running(ctx).await?;
            let destination = runtime.target(metadata).await?;
            Ok(TrackedDatagram {
                socket: Box::new(TailnetDatagram {
                    transport: runtime.open_udp().await?,
                    runtime: runtime.clone(),
                }),
                destination,
                direct_ip_preference: None,
                chain: vec![self.name.clone()],
                provider_chain: vec![self.provider_name().to_owned()],
                remote_destination: String::new(),
            })
        })
    }

    fn record_delay(&self, delay: u16) {
        self.delays.push(delay);
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
}

struct TailnetStream {
    stream: TcpStream,
    _runtime: Arc<RunningDevice>,
}

impl AsyncRead for TailnetStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for TailnetStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

struct LeasedUdp {
    socket: UdpSocket,
    _port: PortLease,
}

struct TailnetDatagram {
    transport: LeasedUdp,
    runtime: Arc<RunningDevice>,
}

impl DatagramSocket for TailnetDatagram {
    fn resolve_target<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> Option<BoxFuture<'a, io::Result<SocketAddr>>> {
        Some(Box::pin(async move {
            self.runtime.target(&metadata.pure()).await
        }))
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            if !matches!(target.ip(), IpAddr::V4(address) if tailnet_ipv4(address)) {
                return Err(unsupported("Tailscale UDP requires an IPv4 tailnet peer"));
            }
            self.transport
                .socket
                .send_to(target, payload)
                .await
                .map_err(io::Error::other)?;
            Ok(payload.len())
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let (source, count) = self
                .transport
                .socket
                .recv_from(buffer)
                .await
                .map_err(io::Error::other)?;
            Ok((count, source))
        })
    }
}

struct Ports {
    next: u16,
    active: HashSet<u16>,
}

struct PortLease {
    ports: Arc<Mutex<Ports>>,
    value: u16,
}

impl PortLease {
    fn acquire(ports: &Arc<Mutex<Ports>>) -> io::Result<Self> {
        let mut state = ports.lock().unwrap_or_else(PoisonError::into_inner);
        for _ in FIRST_EPHEMERAL_PORT..=u16::MAX {
            let value = state.next;
            state.next = value.checked_add(1).unwrap_or(FIRST_EPHEMERAL_PORT);
            if state.active.insert(value) {
                return Ok(Self {
                    ports: ports.clone(),
                    value,
                });
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "no Tailscale UDP ports are free",
        ))
    }
}

impl Drop for PortLease {
    fn drop(&mut self) {
        self.ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active
            .remove(&self.value);
    }
}

fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

fn tailnet_ipv4(address: Ipv4Addr) -> bool {
    let [first, second, _, _] = address.octets();
    first == 100 && (64..=127).contains(&second)
}

fn ipv4_ptr(name: &str) -> Option<Ipv4Addr> {
    let mut labels = name.strip_suffix(".in-addr.arpa")?.split('.');
    let [d, c, b, a] = [
        labels.next()?.parse().ok()?,
        labels.next()?.parse().ok()?,
        labels.next()?.parse().ok()?,
        labels.next()?.parse().ok()?,
    ];
    if labels.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::new(a, b, c, d))
}
