//! Userspace WireGuard outbound, with the normal Mahoro routing and socket options.

mod awg;
mod dns;
mod socket;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::packet::{Ip, Ipv4, Ipv6, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use gotatun::x25519::{PublicKey, StaticSecret};
use ipnet::IpNet;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::{IpFamily, NameServer};
use mahoro_net::dialer::DialOptions;
use mahoro_tun::ip_stack::{IpDatagram, IpInput, IpStack, TcpCongestion, TcpStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex, OnceCell, mpsc};
use tokio::time::Instant;

use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, ProxyAdapter, ProxyType, TrackedDatagram, resolve_direct_udp_target,
};

use self::socket::{BindBackoff, Transport};

pub(super) struct WireGuard {
    name: String,
    private_key: StaticSecret,
    local_addresses: Vec<IpNet>,
    peers: Vec<PeerConfig>,
    reserved: [u8; 3],
    keepalive: Option<u16>,
    mtu: u16,
    congestion: Option<TcpCongestion>,
    awg: Option<awg::Config>,
    udp: bool,
    preference: DirectIpPreference,
    nameservers: Vec<NameServer>,
    refresh_interval: Option<Duration>,
    interface: Option<String>,
    routing_mark: Option<u32>,
    delays: DelayStore,
    backoff: Arc<BindBackoff>,
    runtime: OnceCell<Arc<Runtime>>,
}

struct PeerConfig {
    host: String,
    port: u16,
    public_key: PublicKey,
    preshared_key: Option<[u8; 32]>,
    allowed: Vec<IpNet>,
    reserved: [u8; 3],
}

impl WireGuard {
    pub(super) fn from_config(name: String, config: &StructureDecoder<'_>) -> Result<Self, String> {
        let nameservers = if flag(config, "remote-dns-resolve")? {
            list(config, "dns")?
                .iter()
                .map(|server| NameServer::parse(server).map_err(|error| error.to_string()))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        let refresh_interval = number(config, "refresh-server-ip-interval")?;
        let refresh_interval =
            (refresh_interval != 0).then(|| Duration::from_secs(refresh_interval.max(0) as u64));
        let congestion = tcp_congestion(config)?;
        let reserved = reserved(config)?.unwrap_or_default();
        let local_addresses = local_addresses(config)?;
        let private_key = StaticSecret::from(key(&string(config, "private-key")?, "private key")?);
        let peers = match config.get("peers") {
            Some(DynValue::Seq(peers)) if !peers.is_empty() => peers
                .iter()
                .enumerate()
                .map(|(index, peer)| {
                    let DynValue::Map(peer) = peer else {
                        return Err(format!("invalid WireGuard peer {index}"));
                    };
                    let peer = StructureDecoder::new_weak(peer);
                    let allowed = list(&peer, "allowed-ips")?;
                    if allowed.is_empty() {
                        return Err(format!("missing allowed_ips for peer {index}"));
                    }
                    let allowed = parse_networks(allowed)?;
                    PeerConfig::parse(&peer, allowed, reserved)
                })
                .collect::<Result<Vec<_>, _>>()?,
            None | Some(DynValue::Null | DynValue::Seq(_)) => {
                let default = local_addresses.iter().map(|address| {
                    if matches!(address, IpNet::V4(_)) {
                        "0.0.0.0/0"
                    } else {
                        "::/0"
                    }
                    .to_owned()
                });
                vec![PeerConfig::parse(
                    config,
                    parse_networks(default)?,
                    reserved,
                )?]
            }
            _ => return Err("invalid WireGuard peers".to_owned()),
        };
        let keepalive = u16::try_from(number(config, "persistent-keepalive")?)
            .map_err(|_| "invalid WireGuard persistent-keepalive".to_owned())?;
        let mtu = match number(config, "mtu")? {
            0 => 1408,
            mtu => u16::try_from(mtu)
                .ok()
                .filter(|mtu| *mtu >= 128)
                .ok_or_else(|| "invalid WireGuard MTU".to_owned())?,
        };
        let interface = string(config, "interface-name")?;
        let routing_mark = number(config, "routing-mark")? as u32;
        Ok(Self {
            name,
            private_key,
            local_addresses,
            peers,
            reserved,
            mtu,
            congestion,
            awg: awg::Config::parse(config, mtu)?,
            keepalive: (keepalive != 0).then_some(keepalive),
            udp: flag(config, "udp")?,
            preference: DirectIpPreference::from_config(&string(config, "ip-version")?),
            nameservers,
            refresh_interval,
            interface: (!interface.is_empty()).then_some(interface),
            routing_mark: (routing_mark != 0).then_some(routing_mark),
            delays: DelayStore::default(),
            backoff: Arc::new(BindBackoff::default()),
            runtime: OnceCell::new(),
        })
    }

    async fn ready(&self, context: &DialContext) -> io::Result<Arc<Runtime>> {
        let runtime = self.runtime.get_or_try_init(|| self.start(context)).await?;
        if let Some(interval) = self.refresh_interval
            && let Err(error) = self.refresh(context, runtime, interval).await
        {
            tracing::warn!(proxy = %self.name, %error, "WireGuard endpoint refresh failed");
        }
        Ok(runtime.clone())
    }

    async fn resolve_endpoints(&self, context: &DialContext) -> io::Result<Vec<socket::Endpoint>> {
        let mut endpoints = Vec::with_capacity(self.peers.len());
        for config in &self.peers {
            let metadata = Metadata {
                host: config.host.clone(),
                dst_port: config.port,
                ..Default::default()
            };
            let address = resolve_direct_udp_target(
                context.resolver.proxy_server(),
                &metadata,
                self.preference,
            )
            .await?;
            endpoints.push((address, config.reserved));
        }
        Ok(endpoints)
    }

    async fn refresh(
        &self,
        context: &DialContext,
        runtime: &Arc<Runtime>,
        interval: Duration,
    ) -> io::Result<()> {
        let Ok(mut updated_at) = runtime.endpoints_updated_at.clone().try_lock_owned() else {
            return Ok(());
        };
        if updated_at.elapsed() <= interval {
            return Ok(());
        }
        let endpoints = self.resolve_endpoints(context).await?;
        let previous = runtime.transport.endpoints()?;
        let changed: Vec<_> = self
            .peers
            .iter()
            .zip(&endpoints)
            .zip(&previous)
            .filter(|((_, endpoint), previous)| endpoint != previous)
            .map(|((peer, &(endpoint, _)), _)| (peer.public_key, endpoint))
            .collect();
        if changed.is_empty() {
            *updated_at = Instant::now();
            return Ok(());
        }
        let binding = runtime.transport.prepare_refresh(endpoints).await?;
        let runtime = runtime.clone();
        // Finish the peer and socket update together if the initiating connection is cancelled.
        tokio::spawn(async move {
            match &runtime.device {
                RuntimeDevice::WireGuard(device) => device
                    .write(async |device| {
                        for (public_key, endpoint) in changed {
                            device
                                .modify_peer(&public_key, |peer| peer.set_endpoint(Some(endpoint)))
                                .await;
                        }
                        runtime.transport.install(binding);
                    })
                    .await
                    .map_err(io::Error::other)?,
                RuntimeDevice::Amnezia { .. } => runtime.transport.install(binding),
            }
            *updated_at = Instant::now();
            Ok(())
        })
        .await
        .map_err(io::Error::other)?
    }

    async fn start(&self, context: &DialContext) -> io::Result<Arc<Runtime>> {
        let endpoints = self.resolve_endpoints(context).await?;
        let (stack, input, output) =
            IpStack::open(&self.local_addresses, self.mtu, self.congestion)?;
        let mut options: DialOptions = context.dialer.default_options().clone();
        if self.interface.is_some() {
            options.interface_name.clone_from(&self.interface);
        }
        if self.routing_mark.is_some() {
            options.routing_mark = self.routing_mark;
        }
        let transport = Transport::new(
            context,
            endpoints.clone(),
            options,
            self.backoff.clone(),
            self.awg.is_none().then_some(self.reserved),
        );
        let device = if let Some(awg) = &self.awg {
            RuntimeDevice::Amnezia {
                _worker: awg
                    .start(
                        &self.private_key,
                        &self.peers,
                        self.keepalive,
                        transport.clone(),
                        input,
                        output,
                    )
                    .await?,
            }
        } else {
            let mut peers = Vec::with_capacity(self.peers.len());
            for (config, (endpoint, _)) in self.peers.iter().zip(endpoints) {
                let mut peer = Peer::new(config.public_key).with_endpoint(endpoint);
                peer.preshared_key = config.preshared_key;
                peer.keepalive = self.keepalive;
                for network in &config.allowed {
                    peer.allowed_ips.push(
                        network
                            .trunc()
                            .to_string()
                            .parse()
                            .map_err(io::Error::other)?,
                    );
                }
                peers.push(peer);
            }
            let device = DeviceBuilder::new()
                .with_udp(transport.clone())
                .with_ip_pair(
                    IpWrite(input),
                    IpRead {
                        output,
                        mtu: self.mtu,
                    },
                )
                .with_private_key(self.private_key.clone())
                .with_peers(peers)
                .build()
                .await
                .map_err(io::Error::other)?;
            RuntimeDevice::WireGuard(device)
        };
        let ipv6 = self
            .local_addresses
            .iter()
            .any(|addr| addr.addr().to_canonical().is_ipv6());
        Ok(Arc::new_cyclic(|runtime| Runtime {
            device,
            stack,
            transport,
            endpoints_updated_at: Arc::new(Mutex::new(Instant::now())),
            dns: (!self.nameservers.is_empty()).then(|| {
                dns::RemoteDns::new(
                    &context.resolver,
                    self.nameservers.clone(),
                    runtime.clone(),
                    self.udp,
                    ipv6,
                    self.preference,
                )
            }),
        }))
    }

    async fn connect_tcp(
        &self,
        runtime: &Arc<Runtime>,
        metadata: &Metadata,
        context: &DialContext,
    ) -> io::Result<(TcpStream, SocketAddr)> {
        if let Some(dns) = &runtime.dns
            && !metadata.host.is_empty()
        {
            let addresses = dns.tcp_addresses(metadata).await?;
            let preference = self
                .preference
                .preferred()
                .map(|family| family == IpFamily::V6);
            return context
                .dialer
                .dial_tcp_with(&addresses, preference, |address| {
                    let runtime = runtime.clone();
                    async move { Ok((runtime.stack.connect_tcp(address).await?, address)) }
                })
                .await;
        }
        let address =
            resolve_direct_udp_target(&context.resolver, metadata, self.preference).await?;
        Ok((runtime.stack.connect_tcp(address).await?, address))
    }
}

impl PeerConfig {
    fn parse(
        config: &StructureDecoder<'_>,
        allowed: Vec<IpNet>,
        default_reserved: [u8; 3],
    ) -> Result<Self, String> {
        let host = string(config, "server")?;
        let port = u16::try_from(number(config, "port")?)
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| "missing valid WireGuard peer port".to_owned())?;
        if host.is_empty() {
            return Err("missing WireGuard peer server".to_owned());
        }
        let public_key = PublicKey::from(key(&string(config, "public-key")?, "peer public key")?);
        let preshared = string(config, "pre-shared-key")?;
        let preshared_key = (!preshared.is_empty())
            .then(|| key(&preshared, "pre shared key"))
            .transpose()?;
        Ok(Self {
            host,
            port,
            public_key,
            preshared_key,
            allowed,
            reserved: reserved(config)?.unwrap_or(default_reserved),
        })
    }
}

fn string(config: &StructureDecoder<'_>, name: &str) -> Result<String, String> {
    config
        .get_string_opt(name)
        .map(|value| value.unwrap_or_default())
        .map_err(|error| error.to_string())
}

fn tcp_congestion(config: &StructureDecoder<'_>) -> Result<Option<TcpCongestion>, String> {
    let config = match config.get("ip-stack") {
        Some(DynValue::Map(stack)) => StructureDecoder::new_weak(stack),
        None | Some(DynValue::Null) => return Ok(Some(TcpCongestion::Cubic)),
        _ => return Err("invalid IP stack configuration".to_owned()),
    };
    let mode = string(&config, "mode")?.to_lowercase();
    if !matches!(mode.as_str(), "" | "auto" | "mips" | "gvisor") {
        return Err(format!(
            "invalid IP stack mode {mode:?}; expected auto, gvisor, or mips"
        ));
    }
    if mode == "gvisor" && !mahoro_tun::feature_tags().contains(&"with_gvisor") {
        return Err("gVisor IP stack requires the with_gvisor build tag".to_owned());
    }
    let controller = string(&config, "congestion-controller")?.to_lowercase();
    let congestion = match controller.as_str() {
        "" | "cubic" => TcpCongestion::Cubic,
        "reno" => TcpCongestion::Reno,
        "bbr" => TcpCongestion::Bbr,
        "bbr3" => TcpCongestion::Bbr3,
        _ => {
            return Err(format!(
                "invalid IP stack congestion controller {controller:?}; expected cubic, reno, bbr, or bbr3"
            ));
        }
    };
    // The reference gVisor stack uses its own TCP defaults regardless of this setting.
    Ok((mode != "gvisor").then_some(congestion))
}

fn list(config: &StructureDecoder<'_>, name: &str) -> Result<Vec<String>, String> {
    config
        .get_string_slice_opt(name)
        .map(|value| value.unwrap_or_default())
        .map_err(|error| error.to_string())
}

fn number(config: &StructureDecoder<'_>, name: &str) -> Result<i64, String> {
    config
        .get_i64_opt(name)
        .map(|value| value.unwrap_or_default())
        .map_err(|error| error.to_string())
}

fn flag(config: &StructureDecoder<'_>, name: &str) -> Result<bool, String> {
    config
        .get_bool_opt(name)
        .map(|value| value.unwrap_or_default())
        .map_err(|error| error.to_string())
}

fn reserved(config: &StructureDecoder<'_>) -> Result<Option<[u8; 3]>, String> {
    let bytes = config
        .get_u16_slice_opt("reserved")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    if bytes.is_empty() {
        return Ok(None);
    }
    let [a, b, c] = bytes.as_slice() else {
        return Err(format!(
            "invalid reserved value, required 3 bytes, got {}",
            bytes.len()
        ));
    };
    Ok(Some([*a as u8, *b as u8, *c as u8]))
}

fn key(value: &str, label: &str) -> Result<[u8; 32], String> {
    STANDARD
        .decode(value.replace(['\n', '\r'], ""))
        .map_err(|_| format!("decode {label}: invalid base64"))?
        .try_into()
        .map_err(|_| format!("decode {label}: expected 32 bytes"))
}

fn local_addresses(config: &StructureDecoder<'_>) -> Result<Vec<IpNet>, String> {
    let mut locals = Vec::new();
    for (field, width) in [("ip", 32), ("ipv6", 128)] {
        let mut addr = string(config, field)?;
        if addr.is_empty() {
            continue;
        }
        if !addr.contains('/') {
            addr.push_str(&format!("/{width}"));
        }
        let addr = addr
            .parse()
            .map_err(|error| format!("{field} address parse error: {error}"))?;
        locals.push(addr);
    }
    if locals.is_empty() {
        return Err("missing local address".to_owned());
    }
    Ok(locals)
}

fn parse_networks(values: impl IntoIterator<Item = String>) -> Result<Vec<IpNet>, String> {
    values
        .into_iter()
        .map(|value| {
            value
                .parse()
                .map_err(|error| format!("invalid WireGuard allowed IP {value:?}: {error}"))
        })
        .collect()
}

impl ProxyAdapter for WireGuard {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::WireGuard
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    fn is_l3_protocol(&self, _: &Metadata) -> bool {
        true
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let runtime = self.ready(context).await?;
            let (io, target) = self.connect_tcp(&runtime, metadata, context).await?;
            Ok(crate::adapter::with_remote_ip(
                Box::new(WireGuardStream {
                    io,
                    _runtime: runtime,
                }),
                Some(target.ip()),
            ))
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            let runtime = self.ready(context).await?;
            let destination = match &runtime.dns {
                Some(dns) => dns.udp_target(metadata).await?,
                None => {
                    resolve_direct_udp_target(&context.resolver, metadata, self.preference).await?
                }
            };
            let socket = runtime.stack.bind_udp().await?;
            Ok(TrackedDatagram {
                socket: Box::new(WireGuardDatagram { socket, runtime }),
                destination,
                direct_ip_preference: None,
                chain: vec![self.name.clone()],
                provider_chain: vec![String::new()],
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

struct Runtime {
    // Dropping the device stops its workers before closing the link.
    device: RuntimeDevice,
    stack: IpStack,
    transport: Transport,
    endpoints_updated_at: Arc<Mutex<Instant>>,
    dns: Option<dns::RemoteDns>,
}

enum RuntimeDevice {
    WireGuard(Device<(Transport, IpWrite, IpRead)>),
    Amnezia { _worker: tokio::task::JoinSet<()> },
}

struct IpWrite(IpInput);

impl IpSend for IpWrite {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        self.0.send(packet.into_bytes().to_vec()).await
    }
}

struct IpRead {
    output: mpsc::Receiver<Vec<u8>>,
    mtu: u16,
}

impl IpRecv for IpRead {
    async fn recv<'a>(
        &'a mut self,
        _: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let bytes = self
            .output
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let packet = Packet::copy_from(bytes.as_slice());
        let ip: Packet<Ip> = if bytes.first().is_some_and(|byte| byte >> 4 == 4) {
            Packet::<Ipv4>::try_from(packet).map(Into::into)
        } else {
            Packet::<Ipv6>::try_from(packet).map(Into::into)
        }
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        Ok(std::iter::once(ip))
    }

    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(self.mtu)
    }
}

struct WireGuardStream {
    io: TcpStream,
    _runtime: Arc<Runtime>,
}

impl AsyncRead for WireGuardStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buffer)
    }
}

impl AsyncWrite for WireGuardStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buffer)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct WireGuardDatagram {
    socket: IpDatagram,
    runtime: Arc<Runtime>,
}

impl DatagramSocket for WireGuardDatagram {
    fn resolve_target<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> Option<BoxFuture<'a, io::Result<SocketAddr>>> {
        let dns = self.runtime.dns.as_ref()?;
        Some(Box::pin(
            async move { dns.udp_target(&metadata.pure()).await },
        ))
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
