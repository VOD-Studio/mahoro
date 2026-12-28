use std::collections::HashSet;
use std::fs::{File, TryLockError};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};
use indexmap::IndexMap;
use mahoro_common::buffer_pool::UDP_RECEIVE_BUFFER_SIZE;
use mahoro_common::constant::DnsMode;
use mahoro_common::metadata::Metadata;
use mahoro_common::safe_path::SafePath;
use mahoro_common::structure::{DynValue, StructureDecoder};
use tailscale::netstack::{TcpStream, UdpSocket};
use tailscale::{Config, Device, DeviceState, ExitNodeSelector};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use url::Url;

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayStore, DialContext, DirectIpPreference,
    ProxyAdapter, ProxyType, TrackedDatagram, with_remote_ip,
};

mod doh;
mod local_dns;
#[cfg(feature = "embed")]
mod login;
mod split_dns;
mod underlay;

use underlay::TailscaleUnderlay;

const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
const DEFAULT_STATE_DIR: &str = "tailscale";
const FIRST_EPHEMERAL_PORT: u16 = 49152;
const START_TIMEOUT: Duration = Duration::from_secs(30);
const SERVICE_IPV4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
const SERVICE_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

fn parse_exit_node(raw: &str) -> Option<ExitNodeSelector> {
    if raw.is_empty() {
        return None;
    }
    if raw
        .strip_prefix("auto:")
        .is_some_and(|expr| !expr.is_empty())
    {
        return Some(ExitNodeSelector::Auto);
    }
    let selector = match raw.parse::<IpAddr>() {
        Ok(ip) => ExitNodeSelector::Ip(ip.to_canonical()),
        Err(_) => ExitNodeSelector::Name(raw.to_owned()),
    };
    Some(selector)
}

struct Profile {
    hostname: Option<String>,
    auth_key: Option<String>,
    advertise_tags: Vec<String>,
    control_url: Url,
    state_dir: String,
    ephemeral: bool,
    accept_routes: bool,
    exit_node: Option<ExitNodeSelector>,
    exit_node_allow_lan_access: bool,
    udp: bool,
    preference: DirectIpPreference,
    interface_name: Option<String>,
    routing_mark: Option<u32>,
}

fn check_tailscale_tag(tag: &str) -> Result<(), &'static str> {
    let Some(name) = tag.strip_prefix("tag:") else {
        return Err("tags must start with 'tag:'");
    };
    let Some(&first) = name.as_bytes().first() else {
        return Err("tag names must not be empty");
    };
    if !first.is_ascii_alphabetic() {
        return Err("tag names must start with a letter, after 'tag:'");
    }
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err("tag names can only contain numbers, letters, or dashes");
    }
    Ok(())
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
        let _ = string("dialer-proxy")?;
        let _ = flag("tfo")?;
        let _ = flag("mptcp")?;
        let interface_name = {
            let value = string("interface-name")?;
            (!value.is_empty()).then_some(value)
        };
        let routing_mark = decoder
            .get_i64_opt("routing-mark")
            .map_err(|error| error.to_string())?
            .filter(|&mark| mark != 0)
            .map(|mark| {
                u32::try_from(mark).map_err(|_| "invalid Tailscale routing-mark".to_owned())
            })
            .transpose()?;
        let raw_control_url = string("control-url")?;
        let control_url = ts_control::parse_http_url(if raw_control_url.is_empty() {
            DEFAULT_CONTROL_URL
        } else {
            &raw_control_url
        })
        .ok_or("invalid Tailscale control-url")?;
        let hostname = {
            let value = string("hostname")?;
            (!value.is_empty()).then_some(value)
        };
        let auth_key = {
            let value = string("auth-key")?;
            (!value.is_empty()).then_some(value)
        };
        let advertise_tags = decoder
            .get_string_slice_opt("advertise-tags")
            .map(Option::unwrap_or_default)
            .map_err(|error| error.to_string())?;
        for tag in &advertise_tags {
            if let Err(reason) = check_tailscale_tag(tag) {
                return Err(format!(
                    "invalid advertise-tags {}: {reason}",
                    mahoro_common::diagnostic::quote(tag)
                ));
            }
        }
        let state_dir = {
            let value = string("state-dir")?;
            if value.is_empty() {
                DEFAULT_STATE_DIR.to_owned()
            } else {
                value
            }
        };
        Ok(Self {
            hostname,
            auth_key,
            advertise_tags,
            control_url,
            state_dir,
            ephemeral: flag("ephemeral")?,
            accept_routes: flag("accept-routes")?,
            exit_node: parse_exit_node(&string("exit-node")?),
            exit_node_allow_lan_access: flag("exit-node-allow-lan-access")?,
            udp: flag("udp")?,
            preference: DirectIpPreference::from_config(&string("ip-version")?),
            interface_name,
            routing_mark,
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
    runtime: Arc<AsyncMutex<Option<Generation>>>,
    delays: DelayStore,
}

enum Generation {
    Starting(Starting),
    Started(Arc<RunningDevice>),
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
            runtime: Default::default(),
            delays: DelayStore::default(),
        })
    }

    async fn running(&self, ctx: &DialContext) -> io::Result<Arc<RunningDevice>> {
        let runtime = self.started(ctx).await?;
        // 登录与拨号共享设备，等待授权或首份路由时不占用创建锁。
        let mut state = runtime.device().watch_state();
        tokio::time::timeout(START_TIMEOUT, async {
            {
                let ready = state
                    .wait_for(|status| {
                        matches!(status, DeviceState::Running)
                            || Self::terminal(status)
                            || (!cfg!(feature = "embed")
                                && matches!(status, DeviceState::NeedsLogin(_)))
                    })
                    .await
                    .map_err(|_| io::ErrorKind::ConnectionAborted)?;
                match &*ready {
                    DeviceState::Running => {}
                    DeviceState::Failed(kind) => return Err(registration_error(*kind)),
                    _ => return Err(registration_error(io::ErrorKind::PermissionDenied)),
                }
            }
            if self.profile.accept_routes || self.profile.exit_node.is_some() {
                runtime.device().wait_for_routes().await;
            }
            Ok(())
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
        Ok(runtime)
    }

    fn terminal(state: &DeviceState) -> bool {
        matches!(
            state,
            tailscale::DeviceState::Failed(_) | tailscale::DeviceState::Expired
        )
    }

    async fn retire(active: &mut Option<Generation>) {
        if let Some(Generation::Started(previous)) = active.take()
            && let Some(mut previous) = Arc::into_inner(previous)
            && let Some((device, lock)) = previous.node.take()
        {
            let _ = tokio::spawn(RunningDevice::stop(device, lock)).await;
        }
    }

    fn retire_on_failure(
        slot: std::sync::Weak<AsyncMutex<Option<Generation>>>,
        runtime: &Arc<RunningDevice>,
    ) {
        // 所有登录请求都可能已经取消。终态仍须释放监听与目录锁，不能等下一次拨号。
        let mut state = runtime.device().watch_state();
        let generation = Arc::downgrade(runtime);
        let starter = tokio::task::id();
        tokio::spawn(async move {
            let _ = state.wait_for(Self::terminal).await;
            if let Some(slot) = slot.upgrade() {
                let mut active = slot.lock().await;
                let current = match &*active {
                    // 首个调用方被取消时，设备仍可能由启动任务的返回值持有。
                    Some(Generation::Starting(job)) => job.0.id() == starter,
                    Some(Generation::Started(device)) => generation.as_ptr() == Arc::as_ptr(device),
                    None => false,
                };
                if current {
                    Self::retire(&mut active).await;
                }
            }
        });
    }

    async fn started(&self, ctx: &DialContext) -> io::Result<Arc<RunningDevice>> {
        let mut active = self.runtime.lock().await;
        if let Some(Generation::Started(runtime)) = &*active
            && Self::terminal(&runtime.device().device_state())
        {
            Self::retire(&mut active).await;
        }
        if let Some(Generation::Started(runtime)) = &*active {
            runtime.underlay.refresh(ctx);
            return Ok(runtime.clone());
        }
        if active.is_none() {
            let profile = self.profile.clone();
            let state = self.state.clone();
            let underlay = TailscaleUnderlay::new(
                ctx,
                profile.interface_name.clone(),
                profile.routing_mark,
                profile.preference,
            );
            let has_upstream_proxy = ctx.has_upstream_proxy();
            let slot = Arc::downgrade(&self.runtime);
            // A DNS or dial timeout can end its caller before registration completes.
            *active = Some(Generation::Starting(Starting(tokio::spawn(async move {
                let runtime =
                    RunningDevice::start(&profile, &state, underlay, has_upstream_proxy).await?;
                Self::retire_on_failure(slot, &runtime);
                Ok(runtime)
            }))));
        }
        let Some(Generation::Starting(starting)) = active.as_mut() else {
            unreachable!("a starting Tailscale generation is installed before awaiting it");
        };
        let result = (&mut starting.0).await.map_err(io::Error::other);
        *active = None;
        let runtime = result??;
        *active = Some(Generation::Started(runtime.clone()));
        Ok(runtime)
    }
}

fn registration_error(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, "Tailscale registration failed")
}

struct RunningDevice {
    node: Option<(Device, File)>,
    underlay: Arc<TailscaleUnderlay>,
    doh: doh::Clients,
    peer_dns: Arc<mahoro_dns::WireCache>,
    preference: DirectIpPreference,
    ports: Arc<Mutex<Ports>>,
}

async fn lock_state_directory(state: &Path) -> io::Result<File> {
    let mut directories = tokio::fs::DirBuilder::new();
    directories.recursive(true);
    #[cfg(unix)]
    directories.mode(0o700);
    directories.create(state).await?;

    #[cfg(unix)]
    let lock = File::open(state)?;
    // Windows locks byte ranges in ordinary files. Keep the lock separate
    // from the key file, which the node can replace while persisting state.
    #[cfg(windows)]
    let lock = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ_WRITE: u32 = 0x3;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let path = SafePath::new(state, Path::new(".mahoro.lock")).map_err(io::Error::other)?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .share_mode(FILE_SHARE_READ_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path.path())?;
        if !lock.metadata()?.is_file() {
            return Err(io::Error::other("invalid Tailscale state lock file"));
        }
        lock
    };
    lock.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => io::Error::new(
            io::ErrorKind::WouldBlock,
            "Tailscale state directory is already in use",
        ),
        TryLockError::Error(error) => io::Error::new(
            error.kind(),
            format!("cannot lock Tailscale state directory: {error}"),
        ),
    })?;
    Ok(lock)
}

impl RunningDevice {
    async fn start(
        profile: &Profile,
        state: &SafePath,
        underlay: Arc<TailscaleUnderlay>,
        has_upstream_proxy: bool,
    ) -> io::Result<Arc<Self>> {
        if !has_upstream_proxy
            && matches!(
                (profile.preference, profile.control_url.host()),
                (DirectIpPreference::Ipv4Only, Some(url::Host::Ipv6(_)))
                    | (DirectIpPreference::Ipv6Only, Some(url::Host::Ipv4(_)))
            )
        {
            return Err(unsupported(
                "Tailscale control address conflicts with ip-version",
            ));
        }
        let state = state.checked_path().map_err(io::Error::other)?;
        let directory_lock = lock_state_directory(&state).await?;

        let keys = SafePath::new(&state, Path::new("keys.json")).map_err(io::Error::other)?;
        let mut options = Config::default_with_key_file(keys.path())
            .await
            .map_err(io::Error::other)?;
        options.control_server_url = profile.control_url.clone();
        options.requested_hostname = profile.hostname.clone();
        options.requested_tags = profile.advertise_tags.clone();
        options.ephemeral = profile.ephemeral;
        options.accept_routes = profile.accept_routes;
        options.exit_node_allow_lan_access = profile.exit_node_allow_lan_access;
        options.exit_node = profile.exit_node.clone();
        options.net_underlay = underlay.net_underlay();
        options.net_underlay.allow_http_key_fetch = profile.control_url.scheme() == "http";
        options.udp_binder = Some(underlay.udp_binder());
        #[cfg(feature = "embed")]
        crate::tailscale_network::configure(&mut options)?;

        let device = Device::new(&options, profile.auth_key.clone())
            .await
            .map_err(|_| io::Error::other("cannot start Tailscale device"))?;
        Ok(Arc::new(Self {
            node: Some((device, directory_lock)),
            underlay,
            doh: doh::Clients::default(),
            peer_dns: Arc::default(),
            preference: profile.preference,
            ports: Arc::new(Mutex::new(Ports {
                next: FIRST_EPHEMERAL_PORT,
                active: HashSet::new(),
            })),
        }))
    }

    fn installed_route_covers(&self, ip: IpAddr) -> bool {
        !is_service_ip(ip) && !ip.is_loopback() && self.device().installed_route_covers(ip)
    }

    fn destination_routable(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        allows(self.preference, ip)
            && if tailnet_ip(ip) {
                !is_service_ip(ip)
            } else {
                self.installed_route_covers(ip)
            }
    }

    async fn stop(device: Device, directory_lock: File) {
        let _ = device.shutdown(Some(Duration::from_secs(3))).await;
        drop(directory_lock);
    }

    fn device(&self) -> &Device {
        &self.node.as_ref().expect("running device owns its state").0
    }

    async fn open_udp(self: &Arc<Self>, remote: IpAddr) -> io::Result<LeasedUdp> {
        let local = if remote.is_ipv6() {
            IpAddr::V6(self.device().ipv6_addr().await.map_err(io::Error::other)?)
        } else {
            IpAddr::V4(self.device().ipv4_addr().await.map_err(io::Error::other)?)
        };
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
        let numeric = numeric_target(metadata);
        let address = if numeric.is_some() || metadata.host.is_empty() {
            numeric
        } else if !metadata.host.trim_end_matches('.').contains('.') {
            self.device()
                .peer_by_name(metadata.host.trim_end_matches('.'))
                .await
                .map_err(io::Error::other)?
                .and_then(|peer| {
                    peer.addresses
                        .iter()
                        .map(|prefix| prefix.addr().to_canonical())
                        .filter(|ip| allows(self.preference, *ip))
                        .min_by_key(|ip| {
                            ip.is_ipv6()
                                != matches!(self.preference, DirectIpPreference::PreferIpv6)
                        })
                })
        } else {
            let mut name = Name::from_utf8(&metadata.host).map_err(io::Error::other)?;
            name.set_fqdn(true);
            Some(self.lookup_peer(name).await?)
        };
        let address = match address {
            Some(ip) if self.destination_routable(ip) => ip,
            _ => {
                return Err(unsupported(
                    "Tailscale destination requires a routable tailnet address in the selected address family",
                ));
            }
        };
        Ok((address, metadata.dst_port).into())
    }

    async fn lookup_peer(self: &Arc<Self>, name: Name) -> io::Result<IpAddr> {
        let a = self.lookup_address(&name, RecordType::A);
        let aaaa = self.lookup_address(&name, RecordType::AAAA);
        match self.preference {
            DirectIpPreference::Ipv4Only => return a.await,
            DirectIpPreference::Ipv6Only => return aaaa.await,
            _ => {}
        }
        // The resolver built by NewResolverFromClient starts AAAA with A,
        // then waits up to 100 ms for a late IPv6 reply.
        tokio::pin!(a, aaaa);
        let (v4, v6) = tokio::select! {
            v4 = &mut a => (v4, tokio::time::timeout(Duration::from_millis(100), aaaa)
                .await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))),
            v6 = &mut aaaa => (a.await, v6),
        };
        if matches!(self.preference, DirectIpPreference::PreferIpv6) {
            v6.or(v4)
        } else {
            v4.or(v6)
        }
    }

    async fn lookup_address(self: &Arc<Self>, name: &Name, kind: RecordType) -> io::Result<IpAddr> {
        let key = Query::query(name.clone(), kind);
        // The outbound dialer owns a resolver separate from the public
        // nameserver. Scope cached answers to this device generation.
        let (response, _) = self
            .peer_dns
            .exchange_retrying(&key, || {
                let runtime = self.clone();
                let key = key.clone();
                move || {
                    let runtime = runtime.clone();
                    let mut request = Message::query();
                    request.add_query(key.clone());
                    async move { Ok(runtime.exchange_dns(&request).await?) }
                }
            })
            .await
            .map_err(io::Error::other)?;
        if response.metadata.response_code != ResponseCode::NoError {
            return Err(io::Error::other(format!(
                "Tailscale DNS returned {}",
                response.metadata.response_code
            )));
        }
        for record in response.answers {
            let candidate = match (kind, record.data) {
                (RecordType::A, RData::A(ip)) => Some(IpAddr::from(ip.0)),
                (RecordType::AAAA, RData::AAAA(ip)) => Some(IpAddr::from(ip.0)),
                _ => None,
            };
            if let Some(ip) = candidate
                && self.destination_routable(ip)
            {
                return Ok(ip.to_canonical());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no routable Tailscale address",
        ))
    }
    async fn exchange_dns(self: &Arc<Self>, request: &Message) -> io::Result<Message> {
        let question = request
            .queries
            .first()
            .ok_or_else(|| io::Error::other("should have one question at least"))?;
        if question.query_class() != DNSClass::IN || !local_dns::supported(question.query_type()) {
            return Err(unsupported("unsupported Tailscale DNS question"));
        }
        let config = self
            .device()
            .dns_config()
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("Tailscale DNS is not ready"))?;
        if let Some(answer) = self
            .local_dns(&config, question, request.metadata.id)
            .await?
        {
            return Ok(answer);
        }
        self.forward_dns(&config, request, question).await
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

    #[cfg(feature = "embed")]
    fn watch_tailscale_login<'a>(
        &'a self,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<crate::adapter::TailscaleLoginStream>> {
        Box::pin(async move {
            let runtime = self.started(ctx).await?;
            let device = runtime.device();
            Ok(login::watch(
                device.watch_state(),
                device.watch_browser_url(),
                self.profile.control_url.clone(),
                self.profile.auth_key.is_some(),
            ))
        })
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
            Ok(TrackedDatagram::new(
                self,
                Box::new(TailnetDatagram {
                    transport: runtime.open_udp(destination.ip()).await?,
                    runtime: runtime.clone(),
                }),
                destination,
                None,
                String::new(),
            ))
        })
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
            if !self.runtime.destination_routable(target.ip()) {
                return Err(unsupported(
                    "Tailscale UDP requires a routable destination in the selected address family",
                ));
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
            // tsnet wraps net.PacketConn, so the reference reads into a
            // fixed pool buffer after the overlay has reassembled the packet.
            let limit = buffer.len().min(UDP_RECEIVE_BUFFER_SIZE);
            let (source, count) = self
                .transport
                .socket
                .recv_from(&mut buffer[..limit])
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

fn numeric_target(metadata: &Metadata) -> Option<IpAddr> {
    // 切换 tailnet 后反查名称可能属于上一张网络，映射模式以连接原始地址为准。
    if metadata.host.is_empty()
        || (metadata.dns_mode == DnsMode::Mapping && metadata.dst_ip.is_some())
    {
        return metadata.dst_ip.map(|ip| ip.to_canonical());
    }
    metadata
        .host
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

fn allows(preference: DirectIpPreference, address: IpAddr) -> bool {
    !matches!(
        (preference, address),
        (DirectIpPreference::Ipv4Only, IpAddr::V6(_))
            | (DirectIpPreference::Ipv6Only, IpAddr::V4(_))
    )
}

fn is_service_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip == SERVICE_IPV4,
        IpAddr::V6(ip) => ip == SERVICE_IPV6,
    }
}

fn tailnet_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => tailnet_ipv4(ip),
        IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

fn tailnet_ipv4(address: Ipv4Addr) -> bool {
    let [first, second, _, _] = address.octets();
    first == 100 && (64..=127).contains(&second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_state_directory_has_one_owner_until_the_lock_is_released() {
        let home = std::env::temp_dir().join(format!("mahoro-node-{}", uuid::Uuid::new_v4()));
        let state = home.join("node");
        let owner = lock_state_directory(&state).await.unwrap();
        let other = lock_state_directory(&home.join("other")).await.unwrap();
        let error = lock_state_directory(&state).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(!state.join("keys.json").exists());
        drop(owner);
        drop(lock_state_directory(&state).await.unwrap());
        drop(other);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn mapping_prefers_the_original_ip_over_a_stale_tailnet_name() {
        for (ip, expected) in [
            ("100.64.0.12", "100.64.0.12"),
            ("::ffff:100.64.0.13", "100.64.0.13"),
            ("fd7a:115c:a1e0::7", "fd7a:115c:a1e0::7"),
        ] {
            let mut target = Metadata {
                host: "old.example.test".into(),
                dst_ip: Some(ip.parse().unwrap()),
                dns_mode: DnsMode::Mapping,
                ..Metadata::default()
            };
            assert_eq!(numeric_target(&target), Some(expected.parse().unwrap()));
            target.host = "100.100.100.100".into();
            assert_eq!(numeric_target(&target), Some(expected.parse().unwrap()));
            target.dst_ip = None;
            assert_eq!(numeric_target(&target), Some(SERVICE_IPV4.into()));
            target.host = "peer".into();
            assert_eq!(numeric_target(&target), None);
            target.dst_ip = Some(ip.parse().unwrap());
            for mode in [DnsMode::Normal, DnsMode::Hosts, DnsMode::FakeIp] {
                target.dns_mode = mode;
                assert_eq!(numeric_target(&target), None);
            }
            target.host.clear();
            assert_eq!(numeric_target(&target), Some(expected.parse().unwrap()));
        }
    }

    #[test]
    fn peer_addresses_stay_inside_the_private_overlay_prefixes() {
        for host in [
            "100.64.0.0",
            "100.127.255.255",
            "fd7a:115c:a1e0::",
            "fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff",
            "::ffff:100.64.0.1",
        ] {
            assert!(tailnet_ip(host.parse().unwrap()), "{host}");
        }
        for host in [
            "100.63.255.255",
            "100.128.0.0",
            "fd7a:115c:a1df:ffff:ffff:ffff:ffff:ffff",
            "fd7a:115c:a1e1::",
            "10.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!tailnet_ip(host.parse().unwrap()), "{host}");
        }
    }

    #[test]
    fn only_strict_ip_versions_exclude_the_other_family() {
        let v4 = "100.64.0.1".parse().unwrap();
        let v6 = "fd7a:115c:a1e0::1".parse().unwrap();
        for (version, expected) in [
            ("", (true, true)),
            ("dual", (true, true)),
            ("ipv4", (true, false)),
            ("ipv6", (false, true)),
            ("ipv4-prefer", (true, true)),
            ("ipv6-prefer", (true, true)),
        ] {
            let preference = DirectIpPreference::from_config(version);
            assert_eq!((allows(preference, v4), allows(preference, v6)), expected);
        }
    }

    #[test]
    fn exit_node_parser_matches_ip_hostname_and_auto_expressions() {
        assert_eq!(parse_exit_node(""), None);
        assert_eq!(parse_exit_node("auto:any"), Some(ExitNodeSelector::Auto));
        assert_eq!(parse_exit_node("auto:us"), Some(ExitNodeSelector::Auto));
        for name in ["auto:", "exit-peer.peers.mahoro.test."] {
            assert_eq!(
                parse_exit_node(name),
                Some(ExitNodeSelector::Name(name.into()))
            );
        }
        for ip in ["100.66.77.2", "::ffff:100.66.77.2", "fd7a:115c:a1e0:84::2"] {
            assert_eq!(
                parse_exit_node(ip),
                Some(ExitNodeSelector::Ip(
                    ip.parse::<IpAddr>().unwrap().to_canonical()
                ))
            );
        }
    }

    #[test]
    fn profile_accepts_defaults_and_underlay_options_while_rejecting_invalid_values() {
        let mut minimal = IndexMap::new();
        minimal.insert("name".into(), DynValue::String("Tail".into()));
        minimal.insert("type".into(), DynValue::String("tailscale".into()));
        let defaults = Profile::parse(&minimal).unwrap();
        assert_eq!(
            defaults.control_url.as_str(),
            "https://controlplane.tailscale.com/"
        );
        assert_eq!(defaults.state_dir, "tailscale");
        assert_eq!(defaults.hostname, None);
        assert_eq!(defaults.auth_key, None);
        assert!(defaults.advertise_tags.is_empty());
        assert_eq!(defaults.interface_name, None);
        assert_eq!(defaults.routing_mark, None);

        let mut full = minimal.clone();
        full.insert("hostname".into(), DynValue::String("client".into()));
        full.insert("auth-key".into(), DynValue::String("test-key".into()));
        full.insert(
            "advertise-tags".into(),
            DynValue::Seq(vec![
                DynValue::String("tag:mihomo".into()),
                DynValue::String("tag:edge-1".into()),
            ]),
        );
        full.insert(
            "control-url".into(),
            DynValue::String("http://control.tailscale.test:8080".into()),
        );
        full.insert("state-dir".into(), DynValue::String("state".into()));
        full.insert("ephemeral".into(), DynValue::Bool(true));
        full.insert("accept-routes".into(), DynValue::Bool(true));
        full.insert("exit-node".into(), DynValue::String("auto:any".into()));
        full.insert("exit-node-allow-lan-access".into(), DynValue::Bool(true));
        full.insert("dialer-proxy".into(), DynValue::String("DIRECT".into()));
        full.insert("interface-name".into(), DynValue::String("eth0".into()));
        full.insert("routing-mark".into(), DynValue::Int(73));
        full.insert("tfo".into(), DynValue::Bool(true));
        full.insert("mptcp".into(), DynValue::Bool(true));

        let parsed = Profile::parse(&full).unwrap();
        assert_eq!(parsed.hostname.as_deref(), Some("client"));
        assert_eq!(parsed.auth_key.as_deref(), Some("test-key"));
        assert_eq!(parsed.advertise_tags, ["tag:mihomo", "tag:edge-1"]);
        assert_eq!(
            parsed.control_url.as_str(),
            "http://control.tailscale.test:8080/"
        );
        assert_eq!(parsed.state_dir, "state");
        assert!(parsed.ephemeral);
        assert!(parsed.accept_routes);
        assert_eq!(parsed.exit_node, Some(ExitNodeSelector::Auto));
        assert!(parsed.exit_node_allow_lan_access);
        assert_eq!(parsed.interface_name.as_deref(), Some("eth0"));
        assert_eq!(parsed.routing_mark, Some(73));

        for (key, value) in [
            ("control-url", DynValue::String("ftp://example.com".into())),
            ("control-url", DynValue::String("not-a-url".into())),
            (
                "control-url",
                DynValue::String("https://u:p@control.test".into()),
            ),
            (
                "control-url",
                DynValue::String("https://bad\nhost.test".into()),
            ),
            ("routing-mark", DynValue::Int(-1)),
            (
                "advertise-tags",
                DynValue::Seq(vec![DynValue::String("mihomo".into())]),
            ),
            (
                "advertise-tags",
                DynValue::Seq(vec![DynValue::String("tag:".into())]),
            ),
            (
                "advertise-tags",
                DynValue::Seq(vec![DynValue::String("tag:1bad".into())]),
            ),
            (
                "advertise-tags",
                DynValue::Seq(vec![DynValue::String("tag:bad_tag".into())]),
            ),
        ] {
            let mut invalid = minimal.clone();
            invalid.insert(key.into(), value);
            assert!(Profile::parse(&invalid).is_err(), "{key} must be rejected");
        }
    }

    #[test]
    fn only_reserved_dns_service_addresses_are_excluded() {
        assert!(is_service_ip("100.100.100.100".parse().unwrap()));
        assert!(is_service_ip("fd7a:115c:a1e0::53".parse().unwrap()));
        assert!(!is_service_ip("100.66.77.1".parse().unwrap()));
    }
}
