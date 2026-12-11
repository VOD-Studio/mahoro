//! MASQUE proxy adapters.

mod l4;
mod quic;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::StructureDecoder;
use mahoro_dns::resolver::{DnsResolver, NameServer};
use mahoro_dns::upstream::{DnsDatagram, DnsIo, DnsStream, UpstreamRouter};
use mahoro_net::dialer::DialOptions;
use mahoro_tls::masque::H2Client;
use mahoro_transport::h2stream::Http2Stream;
use mahoro_transport::masque::{
    H3IpControl, H3IpDatagrams, connect_h2, connect_h3_ip, receive_packet, send_packet,
};
use mahoro_tun::ip_stack::{IpDatagram, IpStack, TcpCongestion, TcpStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use url::Url;

use self::quic::MasqueQuic;
use super::ip_stack_config::{local_addresses, tcp_congestion};
use super::resolve_target_addrs;
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DelayStore, DialContext,
    DirectIpPreference, PooledDialContext, ProxyAdapter, ProxyType, TrackedDatagram,
    resolve_direct_udp_target, with_remote_ip,
};

const DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";
const DEFAULT_URI: &str = "https://cloudflareaccess.com";

struct Route {
    server: String,
    port: u16,
    preference: DirectIpPreference,
    nameservers: Vec<NameServer>,
    interface: Option<String>,
    routing_mark: Option<u32>,
}

impl Route {
    fn new(server: String, port: u16, fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let nameservers = if flag(fields, "remote-dns-resolve")? {
            fields
                .get_string_slice_opt("dns")
                .map_err(|error| error.to_string())?
                .unwrap_or_default()
                .iter()
                .map(|value| NameServer::parse(value).map_err(|error| error.to_string()))
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        let routing_mark = number(fields, "routing-mark")? as u32;
        Ok(Self {
            server,
            port,
            preference: DirectIpPreference::from_config(
                &text(fields, "ip-version")?.unwrap_or_default(),
            ),
            nameservers,
            interface: text(fields, "interface-name")?.filter(|value| !value.is_empty()),
            routing_mark: (routing_mark != 0).then_some(routing_mark),
        })
    }

    fn dial_options(&self, context: &DialContext) -> DialOptions {
        let mut options = context.dialer.default_options().clone();
        if let Some(interface) = &self.interface {
            options.interface_name = Some(interface.clone());
        }
        if self.routing_mark.is_some() {
            options.routing_mark = self.routing_mark;
        }
        options
    }

    async fn dial_tcp(
        &self,
        context: &DialContext,
        options: &DialOptions,
    ) -> io::Result<BoxedStream> {
        if let Some(stream) = context.dial_via_proxy(&self.server, self.port).await? {
            return Ok(stream);
        }
        let addresses = addresses(
            context.resolver.proxy_server(),
            &self.server,
            None,
            self.port,
            self.preference,
        )
        .await?;
        let stream = if let Some(preferred) = self.preference.preferred() {
            context
                .dialer
                .dial_tcp_preferred(
                    &addresses,
                    preferred == mahoro_dns::resolver::IpFamily::V6,
                    Some(options),
                )
                .await?
        } else {
            context
                .dialer
                .dial_tcp_dual_stack(&addresses, Some(options))
                .await?
        };
        Ok(Box::new(stream))
    }
}

fn text(fields: &StructureDecoder<'_>, key: &str) -> Result<Option<String>, String> {
    fields
        .get_string_opt(key)
        .map_err(|error| error.to_string())
}

fn flag(fields: &StructureDecoder<'_>, key: &str) -> Result<bool, String> {
    fields
        .get_bool_opt(key)
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())
}

fn number(fields: &StructureDecoder<'_>, key: &str) -> Result<i64, String> {
    fields
        .get_i64_opt(key)
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())
}

fn configure_tls<T>(
    fields: &StructureDecoder<'_>,
    default_sni: &str,
    build: impl FnOnce(&[u8], &[u8], String, bool) -> Result<T, String>,
) -> Result<T, String> {
    let key = |field, label| {
        STANDARD
            .decode(
                text(fields, field)?
                    .unwrap_or_default()
                    .replace(['\r', '\n'], ""),
            )
            .map_err(|error| format!("failed to decode {label}: {error}"))
    };
    let sni = text(fields, "sni")?
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| default_sni.to_owned());
    build(
        &key("private-key", "private key")?,
        &key("public-key", "public key")?,
        sni,
        flag(fields, "skip-cert-verify")?,
    )
}

pub(super) fn from_config(
    name: String,
    server: String,
    port: u16,
    fields: &StructureDecoder<'_>,
) -> Result<Arc<dyn ProxyAdapter>, String> {
    let timeout = u64::try_from(number(fields, "handshake-timeout")?)
        .map_err(|_| "masque handshake timeout must be non-negative".to_owned())?;
    let congestion = tcp_congestion(fields)?;
    let transport = match text(fields, "network")?.as_deref() {
        Some("h3-l4proxy") => {
            return Ok(Arc::new(l4::MasqueL4::from_config(
                name, server, port, fields,
            )?));
        }
        Some("h2") => IpTransport::H2(configure_tls(fields, DEFAULT_SNI, H2Client::new)?),
        _ => IpTransport::H3(MasqueQuic::from_config(fields, DEFAULT_SNI)?),
    };
    let locals = local_addresses(fields)?;
    let mtu = match number(fields, "mtu")? {
        0 => 1280,
        value => u16::try_from(value)
            .ok()
            .filter(|value| *value >= 128)
            .ok_or_else(|| "invalid MASQUE MTU".to_owned())?,
    };
    Ok(Arc::new(Masque {
        name,
        route: Route::new(server, port, fields)?,
        transport,
        uri: text(fields, "uri")?
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_URI.to_owned()),
        locals,
        mtu,
        congestion,
        udp: flag(fields, "udp")?,
        handshake_timeout: (timeout != 0).then(|| Duration::from_secs(timeout)),
        active: Mutex::default(),
        delays: DelayStore::default(),
    }))
}

struct Masque {
    name: String,
    route: Route,
    transport: IpTransport,
    uri: String,
    locals: Vec<IpNet>,
    mtu: u16,
    congestion: Option<TcpCongestion>,
    udp: bool,
    handshake_timeout: Option<Duration>,
    active: Mutex<Option<Arc<Link>>>,
    delays: DelayStore,
}

enum IpTransport {
    H2(H2Client),
    H3(MasqueQuic),
}

enum IpLink {
    H2(Box<Http2Stream>),
    H3(Box<(H3IpControl, H3IpDatagrams)>),
}

impl Masque {
    async fn ready(&self, context: &DialContext) -> io::Result<Arc<Link>> {
        let mut active = self.active.lock().await;
        if let Some(link) = active.as_ref()
            && link.context.matches(context)
            && !link.worker.is_finished()
        {
            return Ok(link.clone());
        }
        let route = &self.route;
        let options = route.dial_options(context);
        let timeout = self.handshake_timeout.unwrap_or(options.connect_timeout);
        let link = tokio::time::timeout(timeout, async {
            match &self.transport {
                IpTransport::H2(tls) => {
                    let authority = connect_authority(&self.uri)?;
                    let tcp = route.dial_tcp(context, &options).await?;
                    let stream = connect_h2(tls.connect(tcp).await?, &authority).await?;
                    Ok::<_, io::Error>(IpLink::H2(Box::new(stream)))
                }
                IpTransport::H3(quic) => {
                    let (endpoint, connection) = quic.connect(route, context, true).await?;
                    let link = connect_h3_ip(endpoint, connection, &self.uri).await?;
                    Ok(IpLink::H3(Box::new(link)))
                }
            }
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;

        let (stack, input, mut output) = IpStack::open(&self.locals, self.mtu, self.congestion)?;
        let stack = Arc::new(stack);
        let dns = (!route.nameservers.is_empty()).then(|| {
            context.resolver.for_routed_nameservers(
                route.nameservers.clone(),
                Arc::new(TunnelRoute {
                    stack: Arc::downgrade(&stack),
                    bootstrap: context.resolver.clone(),
                }),
                self.locals.iter().any(|prefix| prefix.addr().is_ipv6()),
            )
        });
        let worker = tokio::spawn(async move {
            match link {
                IpLink::H2(stream) => {
                    let (mut read, mut write) = tokio::io::split(stream);
                    tokio::select! {
                        _ = async { while let Ok(packet) = receive_packet(&mut read).await {
                            if input.send(packet).await.is_err() { break; }
                        } } => {},
                        _ = async { while let Some(mut packet) = output.recv().await {
                            if send_packet(&mut write, &mut packet).await.is_err() { break; }
                        } } => {},
                    }
                }
                IpLink::H3(link) => {
                    let (mut control, datagrams) = *link;
                    tokio::select! {
                        _ = control.wait_closed() => {},
                        _ = async { while let Ok(packet) = datagrams.receive_packet().await {
                            if input.send(packet).await.is_err() { break; }
                        } } => {},
                        _ = async { while let Some(mut packet) = output.recv().await {
                            match datagrams.send_packet(&mut packet).await {
                                Ok(Some(icmp)) => { if input.send(icmp).await.is_err() { break; } },
                                Ok(None) => {},
                                Err(_) => break,
                            }
                        } } => {},
                    }
                }
            }
        });
        let next = Arc::new(Link {
            stack,
            dns,
            worker,
            context: PooledDialContext::new(context),
        });
        *active = Some(next.clone());
        Ok(next)
    }
}

fn connect_authority(uri: &str) -> io::Result<String> {
    if uri.contains('{') {
        return Err(io::Error::other(
            "connect-ip: IP flow forwarding not supported",
        ));
    }
    let url = Url::parse(uri).map_err(io::Error::other)?;
    let host = url
        .host_str()
        .ok_or_else(|| io::Error::other("connect-ip: missing URI host"))?;
    // Url normalizes default ports and host spelling. CONNECT uses the original authority.
    if let Some((_, tail)) = uri.split_once("://") {
        let authority = tail.split(['/', '?', '#']).next().unwrap_or_default();
        let authority = authority.rsplit('@').next().unwrap_or_default();
        let (original_host, port) = authority
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
            .unwrap_or((authority, ""));
        let host = if original_host.is_empty()
            || !original_host.is_ascii()
            || original_host.contains(['%', '\\'])
        {
            host
        } else {
            original_host
        };
        if port.is_empty() {
            // Go uses URL.Hostname here, which strips IPv6 brackets.
            let host = host
                .strip_prefix('[')
                .and_then(|literal| literal.strip_suffix(']'))
                .unwrap_or(host);
            return Ok(format!("{host}:443"));
        }
        return Ok(format!("{host}:{port}"));
    }
    Ok(format!("{host}:{}", url.port().unwrap_or(443)))
}

async fn addresses(
    resolver: &DnsResolver,
    host: &str,
    ip: Option<IpAddr>,
    port: u16,
    preference: DirectIpPreference,
) -> io::Result<Vec<SocketAddr>> {
    if ip.is_none()
        && host.parse::<IpAddr>().is_err()
        && let Some(family) = preference.only()
    {
        return Ok(resolver
            .resolve_real_ip_family(host, family)
            .await
            .map_err(io::Error::other)?
            .ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }
    resolve_target_addrs(host, ip, port, resolver).await
}

struct Link {
    stack: Arc<IpStack>,
    dns: Option<DnsResolver>,
    worker: JoinHandle<()>,
    context: PooledDialContext,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl ProxyAdapter for Masque {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        ProxyType::Masque
    }
    fn support_udp(&self) -> bool {
        self.udp
    }
    fn is_l3_protocol(&self, _: &Metadata) -> bool {
        true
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

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        context: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let link = self.ready(context).await?;
            let ip = metadata
                .dst_ip
                .filter(|_| link.dns.is_none() || metadata.host.is_empty());
            let addresses = addresses(
                link.dns.as_ref().unwrap_or(&context.resolver),
                &metadata.host,
                ip,
                metadata.dst_port,
                self.route.preference,
            )
            .await?;
            let prefer_v6 = self
                .route
                .preference
                .preferred()
                .map(|family| family == mahoro_dns::resolver::IpFamily::V6);
            let (io, target) = context
                .dialer
                .dial_tcp_with(&addresses, prefer_v6, |target| {
                    let link = link.clone();
                    async move { Ok((link.stack.connect_tcp(target).await?, target)) }
                })
                .await?;
            Ok(with_remote_ip(
                Box::new(StackStream { io, _link: link }),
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
            let link = self.ready(context).await?;
            let destination =
                resolve_datagram(&link, &context.resolver, metadata, self.route.preference).await?;
            let socket = link.stack.bind_udp().await?;
            Ok(TrackedDatagram {
                socket: Box::new(StackDatagram {
                    socket,
                    link,
                    resolver: context.resolver.clone(),
                    preference: self.route.preference,
                }),
                destination,
                direct_ip_preference: None,
                chain: vec![self.name.clone()],
                provider_chain: vec![self.provider_name().to_owned()],
                remote_destination: String::new(),
            })
        })
    }
}

async fn resolve_datagram(
    link: &Link,
    resolver: &DnsResolver,
    metadata: &Metadata,
    preference: DirectIpPreference,
) -> io::Result<SocketAddr> {
    if let Some(remote) = &link.dns {
        let mut target = metadata.pure();
        if !target.host.is_empty() {
            target.dst_ip = None;
        }
        return resolve_direct_udp_target(remote, &target, preference).await;
    }
    resolve_direct_udp_target(resolver, metadata, preference).await
}

struct StackStream {
    io: TcpStream,
    _link: Arc<Link>,
}

impl AsyncRead for StackStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for StackStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct StackDatagram {
    socket: IpDatagram,
    link: Arc<Link>,
    resolver: Arc<DnsResolver>,
    preference: DirectIpPreference,
}

impl DatagramSocket for StackDatagram {
    fn resolve_target<'a>(
        &'a self,
        metadata: &'a Metadata,
    ) -> Option<BoxFuture<'a, io::Result<SocketAddr>>> {
        Some(Box::pin(resolve_datagram(
            &self.link,
            &self.resolver,
            metadata,
            self.preference,
        )))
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

struct TunnelRoute {
    stack: Weak<IpStack>,
    bootstrap: Arc<DnsResolver>,
}

impl std::fmt::Debug for TunnelRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelRoute").finish_non_exhaustive()
    }
}

impl UpstreamRouter for TunnelRoute {
    fn connect<'a>(
        &'a self,
        _: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let stack = self.stack.upgrade().ok_or(io::ErrorKind::NotConnected)?;
            let target = match ip.or_else(|| host.parse().ok()) {
                Some(ip) => SocketAddr::new(ip, port),
                None => self
                    .bootstrap
                    .bootstrap_addr(host, port)
                    .await
                    .map_err(io::Error::other)?,
            };
            Ok(Box::new(stack.connect_tcp(target).await?) as Box<dyn DnsStream>)
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        peer: SocketAddr,
    ) -> DnsIo<'a, Box<dyn DnsDatagram>> {
        Box::pin(async move {
            let stack = self.stack.upgrade().ok_or(io::ErrorKind::NotConnected)?;
            Ok(Box::new(TunnelDatagram {
                socket: stack.bind_udp().await?,
                peer,
            }) as Box<dyn DnsDatagram>)
        })
    }
}

struct TunnelDatagram {
    socket: IpDatagram,
    peer: SocketAddr,
}

impl DnsDatagram for TunnelDatagram {
    fn peer(&self) -> SocketAddr {
        self.peer
    }
    fn send<'a>(&'a self, packet: &'a [u8]) -> DnsIo<'a, ()> {
        Box::pin(async move { self.socket.send_to(packet, self.peer).await.map(|_| ()) })
    }
    fn recv<'a>(&'a self, packet: &'a mut [u8]) -> DnsIo<'a, usize> {
        Box::pin(async move {
            loop {
                let (size, peer) = self.socket.recv_from(packet).await?;
                if peer == self.peer {
                    return Ok(size);
                }
            }
        })
    }
}
