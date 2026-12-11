//! EasyTier host capabilities over Mahoro's dialer (`component/easytier/platform.go`).
//!
//! EasyTier's bind-device, socket-mark and reuse options are ignored so hole punching can bind
//! local UDP ports; the proxy's interface, routing mark and dialer-proxy stay in charge. Internal
//! TCP reservations bind locally even when a dialer-proxy carries peer traffic.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};

use anyhow::{anyhow, bail};
use async_trait::async_trait;
use easytier_core::connectivity::composite::{ConnectorEnvironment, ConnectorRuntime};
use easytier_core::connectivity::transport::ConnectedByteStream;
use easytier_core::events::{CoreEvent, CoreEventSink};
use easytier_core::host::dns::{DnsQuery, DnsRecordResolver, DnsResolver, DnsSrvRecord};
use easytier_core::host::packet::{HostPacket, PacketSink};
use easytier_core::socket::tcp::{
    TcpBindOptions, TcpConnectOptions, TcpListenOptions, TcpListenPurpose, TcpSocketPurpose,
    VirtualTcpListener, VirtualTcpListenerFactory, VirtualTcpSocket, VirtualTcpSocketFactory,
};
use easytier_core::socket::udp::{
    PreferredIpv6Source, UdpBindOptions, VirtualUdpSocket, VirtualUdpSocketFactory,
};
use easytier_core::socket::{IpVersion, SocketContext};
use easytier_proto::peer_rpc::GetIpListResponse;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use mahoro_common::constant::LogLevel;
use mahoro_dns::resolver::IpFamily;
use mahoro_net::dialer::DialOptions;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinSet;

use crate::adapter::{BoxedStream, DatagramSocket, PooledDialContext};

const LISTEN_BACKLOG: i32 = 1024;
const RELAY_QUEUE: usize = 128;
const STARTUP_EVENT_QUEUE: usize = 256;

/// Sockets, DNS and connector facts for one EasyTier instance.
pub(super) struct Host {
    context: PooledDialContext,
    options: DialOptions,
}

impl Host {
    pub(super) fn new(context: PooledDialContext, options: DialOptions) -> Self {
        Self { context, options }
    }

    fn proxied(&self) -> bool {
        self.context.context().has_upstream_proxy()
    }
}

#[async_trait]
impl VirtualTcpSocketFactory for Host {
    type Socket = HostTcpSocket;

    async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<HostTcpSocket> {
        if options.purpose == TcpSocketPurpose::FakeTcp {
            bail!("easytier: FakeTCP is not supported");
        }
        let remote = options.remote_addr;
        let context = self.context.context();
        if let Some(stream) = context
            .dial_via_proxy(&remote.ip().to_string(), remote.port())
            .await?
        {
            return Ok(HostTcpSocket {
                stream,
                local: unspecified(remote),
                peer: remote,
            });
        }
        let connection = context.dialer.dial_tcp(remote, Some(&self.options)).await?;
        Ok(HostTcpSocket {
            local: connection.local_addr()?,
            stream: Box::new(connection),
            peer: remote,
        })
    }
}

#[async_trait]
impl VirtualTcpListenerFactory for Host {
    type Listener = HostTcpListener;

    async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<HostTcpListener>> {
        if options.bind.context.netns.is_some() {
            bail!("easytier: network namespaces are not supported");
        }
        let proxied = self.proxied();
        if proxied
            && matches!(
                options.purpose,
                TcpListenPurpose::DirectConnect | TcpListenPurpose::ManualConnect
            )
        {
            bail!("easytier: TCP listeners are unavailable through a proxy or custom dialer");
        }
        let reuse = options.bind.reuse_port || options.bind.reuse_addr == Some(true);
        let (address, only_v6) = tcp_listen_address(&options.bind);
        let socket_options = (!proxied).then_some(&self.options);
        let listener = listen_tcp(address, only_v6, reuse, socket_options)?;
        Ok(Arc::new(HostTcpListener { listener }))
    }
}

#[async_trait]
impl VirtualUdpSocketFactory for Host {
    type Socket = HostUdpSocket;

    async fn bind_udp(&self, options: UdpBindOptions) -> anyhow::Result<Arc<HostUdpSocket>> {
        let (address, only_v6) = udp_bind_address(&options);
        if self.proxied() {
            return Ok(Arc::new(HostUdpSocket::Relayed(Box::new(Relays::new(
                self.context.clone(),
                address,
            )))));
        }
        let socket = bind_udp(address, only_v6, &self.options)?;
        Ok(Arc::new(HostUdpSocket::Direct {
            dual_stack: address.is_ipv6() && !only_v6,
            socket,
        }))
    }
}

#[async_trait]
impl ConnectorRuntime for Host {
    async fn connect_byte_stream(
        &self,
        url: &url::Url,
    ) -> anyhow::Result<ConnectedByteStream<HostTcpSocket>> {
        bail!("unsupported runtime byte stream: {url}")
    }

    async fn local_addr_for_remote(
        &self,
        remote_addr: SocketAddr,
        _context: SocketContext,
    ) -> anyhow::Result<SocketAddr> {
        let local = unspecified(remote_addr);
        if self.proxied() {
            return Ok(local);
        }
        let socket = bind_udp(local, remote_addr.is_ipv6(), &self.options)?;
        socket.connect(remote_addr).await?;
        Ok(socket.local_addr()?)
    }

    async fn collect_ip_addrs(&self, _context: &SocketContext) -> GetIpListResponse {
        GetIpListResponse::default()
    }

    async fn preferred_ipv6_source(
        &self,
        _ip: Ipv6Addr,
        _context: SocketContext,
    ) -> Option<PreferredIpv6Source> {
        None
    }
}

/// The outbound reports no local addresses or mapped listeners, like mihomo's empty snapshot.
impl ConnectorEnvironment for Host {
    fn socket_context(&self) -> SocketContext {
        SocketContext::default()
    }

    fn mapped_listeners(&self) -> Vec<url::Url> {
        Vec::new()
    }

    fn is_local_ip(&self, _ip: &IpAddr) -> bool {
        false
    }
}

#[async_trait]
impl DnsResolver for Host {
    async fn resolve(&self, query: DnsQuery) -> anyhow::Result<Vec<IpAddr>> {
        if let Ok(ip) = query.host.parse::<IpAddr>() {
            return Ok(vec![ip.to_canonical()]);
        }
        let context = self.context.context();
        let resolver = context.resolver.proxy_server();
        let result = match query.context.ip_version {
            IpVersion::V4 => {
                resolver
                    .resolve_real_ip_family(&query.host, IpFamily::V4)
                    .await
            }
            IpVersion::V6 => {
                resolver
                    .resolve_real_ip_family(&query.host, IpFamily::V6)
                    .await
            }
            IpVersion::Both => resolver.resolve_real_ip(&query.host).await,
        }
        .map_err(|error| anyhow!("{error}"))?;
        Ok(result.ips.iter().map(IpAddr::to_canonical).collect())
    }
}

#[async_trait]
impl DnsRecordResolver for Host {
    async fn resolve_txt(&self, query: DnsQuery) -> anyhow::Result<String> {
        let reply = self.exchange(&query.host, RecordType::TXT).await?;
        reply
            .answers
            .iter()
            .find_map(|record| match &record.data {
                RData::TXT(txt) => Some(
                    txt.txt_data
                        .iter()
                        .map(|part| String::from_utf8_lossy(part))
                        .collect(),
                ),
                _ => None,
            })
            .ok_or_else(|| {
                anyhow!(
                    "easytier: DNS TXT query for {:?} returned no records",
                    query.host
                )
            })
    }

    async fn resolve_srv(&self, query: DnsQuery) -> anyhow::Result<Vec<DnsSrvRecord>> {
        let reply = self.exchange(&query.host, RecordType::SRV).await?;
        let records: Vec<_> = reply
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::SRV(srv) => Some(DnsSrvRecord {
                    priority: srv.priority,
                    weight: srv.weight,
                    port: srv.port,
                    target: srv.target.to_utf8(),
                }),
                _ => None,
            })
            .collect();
        if records.is_empty() {
            bail!(
                "easytier: DNS SRV query for {:?} returned no records",
                query.host
            );
        }
        Ok(records)
    }
}

impl Host {
    async fn exchange(&self, host: &str, record_type: RecordType) -> anyhow::Result<Message> {
        let fqdn = if host.ends_with('.') {
            host.to_owned()
        } else {
            format!("{host}.")
        };
        let mut request = Message::new(rand::random(), MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(Name::from_utf8(&fqdn)?, record_type));
        let context = self.context.context();
        let reply = context
            .resolver
            .proxy_server()
            .exchange_upstream(&request)
            .await
            .map_err(|error| anyhow!("{error}"))?;
        let code = reply.metadata.response_code;
        if code != ResponseCode::NoError {
            bail!(
                "easytier: DNS query for {host:?} returned {}",
                rcode_name(code)
            );
        }
        Ok(reply)
    }
}

/// miekg/dns `RcodeToString` names.
fn rcode_name(code: ResponseCode) -> &'static str {
    match u16::from(code) {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        16 => "BADSIG",
        17 => "BADKEY",
        18 => "BADTIME",
        19 => "BADMODE",
        20 => "BADNAME",
        21 => "BADALG",
        22 => "BADTRUNC",
        23 => "BADCOOKIE",
        _ => "",
    }
}

/// Drops raw IP packets: the outbound uses the core's user-space stack, not a TUN device.
pub(super) struct DiscardPackets;

#[async_trait]
impl PacketSink for DiscardPackets {
    async fn write_packet(&self, _packet: HostPacket) -> anyhow::Result<()> {
        Ok(())
    }
}

/// Logs core events the way mihomo prints the EasyTier Go host's event stream.
pub(super) struct EventLog {
    name: String,
    context: PooledDialContext,
    pending: StdMutex<Option<Vec<(LogLevel, String)>>>,
}

impl EventLog {
    pub(super) fn new(name: String, context: PooledDialContext) -> Self {
        Self {
            name,
            context,
            pending: StdMutex::new(Some(Vec::new())),
        }
    }

    pub(super) fn started(&self, id: &str) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.context.log(
            LogLevel::Info,
            format!("[EasyTier]({}) instance {id} running", self.name),
        );
        // The Go host drains queued core events after stating that the instance is running.
        for (level, message) in pending.take().into_iter().flatten() {
            self.context.log(level, message);
        }
    }
}

impl CoreEventSink for EventLog {
    fn emit(&self, event: CoreEvent) {
        let level = if matches!(event, CoreEvent::PeerAdded(_) | CoreEvent::PeerRemoved(_)) {
            LogLevel::Info
        } else {
            LogLevel::Debug
        };
        let kind = event_kind(&event);
        let message = format!("[EasyTier]({}) {kind}: {event:?}", self.name);
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pending) = pending.as_mut() {
            if pending.len() < STARTUP_EVENT_QUEUE {
                pending.push((level, message));
            }
        } else {
            self.context.log(level, message);
        }
    }
}

fn event_kind(event: &CoreEvent) -> &'static str {
    match event {
        CoreEvent::PeerAdded(_) => "peer_added",
        CoreEvent::PeerRemoved(_) => "peer_removed",
        CoreEvent::PeerConnAdded(_) => "peer_connection_added",
        CoreEvent::PeerConnRemoved(_) => "peer_connection_removed",
        CoreEvent::CredentialChanged => "credential_changed",
        CoreEvent::ManualConnecting { .. } => "connecting",
        CoreEvent::ManualConnectError { .. } => "connect_error",
        CoreEvent::ListenerPlanFailed { .. } => "listener_plan_failed",
        CoreEvent::ListenerAdded { .. } => "listener_added",
        CoreEvent::ListenerRemoved { .. } => "listener_removed",
        CoreEvent::ListenerAddFailed { .. } => "listener_add_failed",
        CoreEvent::ListenerAcceptFailed { .. } => "listener_accept_failed",
        CoreEvent::ListenerSocketAccepted { .. } => "listener_socket_accepted",
        CoreEvent::ListenerAcceptedSocketHandleFailed { .. } => "listener_socket_handle_failed",
        CoreEvent::TunnelAccepted { .. } => "tunnel_accepted",
        CoreEvent::TunnelAdmissionFailed { .. } => "tunnel_admission_failed",
        CoreEvent::UdpPortMappingEstablished { .. } => "udp_port_mapping_established",
        CoreEvent::ProxyCidrsUpdated { .. } => "proxy_cidrs_updated",
        CoreEvent::PublicIpv6LeaseChanged { .. } => "public_ipv6_lease_changed",
        CoreEvent::PublicIpv6RoutesChanged { .. } => "public_ipv6_routes_changed",
        CoreEvent::VpnPortalStarted(_) => "vpn_portal_started",
        CoreEvent::VpnPortalClientConnected { .. } => "vpn_portal_client_connected",
        CoreEvent::VpnPortalClientDisconnected { .. } => "vpn_portal_client_disconnected",
        CoreEvent::GatewayPortForwardAdded(_) => "gateway_port_forward_added",
    }
}

/// A TCP stream dialed or accepted for the EasyTier underlay.
pub(super) struct HostTcpSocket {
    stream: BoxedStream,
    local: SocketAddr,
    peer: SocketAddr,
}

impl VirtualTcpSocket for HostTcpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }
}

impl AsyncRead for HostTcpSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for HostTcpSocket {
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

pub(super) struct HostTcpListener {
    listener: TcpListener,
}

#[async_trait]
impl VirtualTcpListener for HostTcpListener {
    type Socket = HostTcpSocket;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    async fn accept(&self) -> io::Result<(HostTcpSocket, SocketAddr)> {
        let (stream, peer) = self.listener.accept().await?;
        let peer = canonical(peer);
        let local = canonical(stream.local_addr()?);
        Ok((
            HostTcpSocket {
                stream: Box::new(stream),
                local,
                peer,
            },
            peer,
        ))
    }
}

/// A UDP socket bound on the host, or relayed through the dialer-proxy one peer at a time.
pub(super) enum HostUdpSocket {
    Direct { socket: UdpSocket, dual_stack: bool },
    Relayed(Box<Relays>),
}

#[async_trait]
impl VirtualUdpSocket for HostUdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Direct { socket, .. } => socket.local_addr().map(canonical),
            Self::Relayed(relays) => Ok(relays.local),
        }
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Direct { socket, dual_stack } => {
                let target = match addr {
                    SocketAddr::V4(v4) if *dual_stack => {
                        SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0).into()
                    }
                    _ => addr,
                };
                socket.send_to(data, target).await
            }
            Self::Relayed(relays) => relays.send_to(data, addr).await,
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Self::Direct { socket, .. } => loop {
                match socket.recv_from(buf).await {
                    // Windows reports ICMP port-unreachable on the next receive.
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                    received => return received.map(|(len, from)| (len, canonical(from))),
                }
            },
            Self::Relayed(relays) => relays.recv_from(buf).await,
        }
    }
}

/// UDP through a named upstream: one relay per peer address, merged into one receive queue.
pub(super) struct Relays {
    context: PooledDialContext,
    local: SocketAddr,
    sockets: Mutex<HashMap<SocketAddr, Arc<dyn DatagramSocket>>>,
    incoming: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    sender: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    workers: std::sync::Mutex<JoinSet<()>>,
}

impl Relays {
    fn new(context: PooledDialContext, local: SocketAddr) -> Self {
        let (sender, incoming) = mpsc::channel(RELAY_QUEUE);
        Self {
            context,
            local,
            sockets: Mutex::default(),
            incoming: Mutex::new(incoming),
            sender,
            workers: std::sync::Mutex::default(),
        }
    }

    async fn relay(&self, target: SocketAddr) -> io::Result<Arc<dyn DatagramSocket>> {
        let mut sockets = self.sockets.lock().await;
        if let Some(socket) = sockets.get(&target) {
            return Ok(socket.clone());
        }
        let socket: Arc<dyn DatagramSocket> = self
            .context
            .context()
            .dial_datagram_via_proxy(target)
            .await?
            .map(Arc::from)
            .ok_or_else(|| io::Error::other("EasyTier upstream did not open a UDP relay"))?;
        let receiver = socket.clone();
        let sender = self.sender.clone();
        self.workers.lock().unwrap().spawn(async move {
            let mut buffer = vec![0; 65_535];
            while let Ok((len, from)) = receiver.recv_from(&mut buffer).await {
                if sender.send((buffer[..len].to_vec(), from)).await.is_err() {
                    break;
                }
            }
        });
        sockets.insert(target, socket.clone());
        Ok(socket)
    }

    async fn send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<usize> {
        let socket = self.relay(target).await?;
        match socket.send_to(data, target).await {
            Ok(sent) => Ok(sent),
            Err(error) => {
                self.sockets.lock().await.remove(&target);
                Err(error)
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (payload, from) = self
            .incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let len = payload.len().min(buf.len());
        buf[..len].copy_from_slice(&payload[..len]);
        Ok((len, from))
    }
}

/// Go's `tcpNetwork` with the listen address: (address, IPV6_V6ONLY).
fn tcp_listen_address(bind: &TcpBindOptions) -> (SocketAddr, bool) {
    let v6_only = bind.only_v6 || bind.context.ip_version == IpVersion::V6;
    match bind.local_addr {
        Some(local) if local.is_ipv4() => (local, false),
        Some(local) => (local, v6_only),
        None if v6_only => ((Ipv6Addr::UNSPECIFIED, 0).into(), true),
        None if bind.context.ip_version == IpVersion::V4 => {
            ((Ipv4Addr::UNSPECIFIED, 0).into(), false)
        }
        None => ((Ipv6Addr::UNSPECIFIED, 0).into(), false),
    }
}

/// Go's `udpBind`: (address, IPV6_V6ONLY).
fn udp_bind_address(options: &UdpBindOptions) -> (SocketAddr, bool) {
    match options.local_addr {
        Some(local) => (local, local.is_ipv6()),
        None if options.only_v6 || options.context.ip_version == IpVersion::V6 => {
            ((Ipv6Addr::UNSPECIFIED, 0).into(), true)
        }
        None if options.context.ip_version == IpVersion::V4 => {
            ((Ipv4Addr::UNSPECIFIED, 0).into(), false)
        }
        None => ((Ipv6Addr::UNSPECIFIED, 0).into(), false),
    }
}

fn listen_tcp(
    address: SocketAddr,
    only_v6: bool,
    reuse: bool,
    options: Option<&DialOptions>,
) -> io::Result<TcpListener> {
    let socket = new_socket(address, only_v6, Type::STREAM, Protocol::TCP)?;
    // Go listeners always set SO_REUSEADDR on Unix; reuse adds SO_REUSEPORT.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    if reuse {
        #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
        socket.set_reuse_port(true)?;
        #[cfg(windows)]
        socket.set_reuse_address(true)?;
    }
    if let Some(options) = options {
        apply_socket_options(&socket, options, address)?;
    }
    socket.bind(&address.into())?;
    socket.listen(LISTEN_BACKLOG)?;
    TcpListener::from_std(socket.into())
}

fn bind_udp(address: SocketAddr, only_v6: bool, options: &DialOptions) -> io::Result<UdpSocket> {
    let socket = new_socket(address, only_v6, Type::DGRAM, Protocol::UDP)?;
    apply_socket_options(&socket, options, address)?;
    socket.bind(&address.into())?;
    UdpSocket::from_std(socket.into())
}

fn new_socket(
    address: SocketAddr,
    only_v6: bool,
    kind: Type,
    protocol: Protocol,
) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, Some(protocol))?;
    if address.is_ipv6() {
        socket.set_only_v6(only_v6)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Applies the proxy's interface and routing mark, as mihomo's listen config does.
#[allow(unused_variables)]
fn apply_socket_options(
    socket: &Socket,
    options: &DialOptions,
    address: SocketAddr,
) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        if let Some(mark) = options.routing_mark.filter(|mark| *mark != 0) {
            socket.set_mark(mark)?;
        }
        if let Some(interface) = options
            .interface_name
            .as_deref()
            .filter(|interface| !interface.is_empty())
            && !address.ip().is_loopback()
        {
            socket.bind_device(Some(interface.as_bytes()))?;
        }
    }
    Ok(())
}

fn unspecified(remote: SocketAddr) -> SocketAddr {
    match remote {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    }
}

fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_bind_keeps_the_requested_port_and_family() {
        let mut options = UdpBindOptions {
            local_addr: Some("0.0.0.0:45678".parse().unwrap()),
            ..UdpBindOptions::default()
        };
        assert_eq!(
            udp_bind_address(&options),
            ("0.0.0.0:45678".parse().unwrap(), false)
        );
        options.local_addr = Some("[::]:45678".parse().unwrap());
        assert_eq!(
            udp_bind_address(&options),
            ("[::]:45678".parse().unwrap(), true)
        );
        options.local_addr = None;
        assert_eq!(
            udp_bind_address(&options),
            ("[::]:0".parse().unwrap(), false)
        );
        options.context.ip_version = IpVersion::V4;
        assert_eq!(
            udp_bind_address(&options),
            ("0.0.0.0:0".parse().unwrap(), false)
        );
    }

    #[test]
    fn tcp_listen_follows_the_requested_family() {
        let bind = TcpBindOptions::default();
        assert_eq!(
            tcp_listen_address(&bind),
            ("[::]:0".parse().unwrap(), false)
        );
        let bind = TcpBindOptions::default().with_only_v6(true);
        assert_eq!(tcp_listen_address(&bind), ("[::]:0".parse().unwrap(), true));
        let bind =
            TcpBindOptions::default().with_local_addr(Some("0.0.0.0:11010".parse().unwrap()));
        assert_eq!(
            tcp_listen_address(&bind),
            ("0.0.0.0:11010".parse().unwrap(), false)
        );
    }

    #[test]
    fn rcode_names_match_miekg() {
        assert_eq!(rcode_name(ResponseCode::NXDomain), "NXDOMAIN");
        assert_eq!(rcode_name(ResponseCode::ServFail), "SERVFAIL");
    }
}
