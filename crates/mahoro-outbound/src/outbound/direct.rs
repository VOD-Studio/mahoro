//! Direct outbound (`DIRECT` / `COMPATIBLE`) and shared datagram relay primitives.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::task::{Context, Poll};

use mahoro_common::buffer_pool::UDP_RECEIVE_BUFFER_SIZE;
use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_dns::resolver::{IpFamily, QueryInitiator, with_query_initiator};
use mahoro_net::dialer::{DialOptions, TcpConnection};
use mahoro_net::interfaces::{canonical_socket_address, scoped_ipv6_socket};
use mahoro_net::loopback::{LoopbackDetector, LoopbackRegistration, LoopbackRejection};
use mahoro_transport::mkcp;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

use super::resolve_target_addrs;
use crate::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayStore, DialContext, DirectIpPreference,
    OwnedDatagram, ProxyAdapter, ProxyType, RawDatagram, TrackedDatagram, UdpResolution,
    with_pending_handshake, with_remote_ip,
};

/// Direct outbound (`DIRECT`).
#[derive(Debug)]
pub struct DirectAdapter {
    name: String,
    kind: ProxyType,
    config: DirectConfig,
    delays: DelayStore,
    loopback: Option<LoopbackDetector>,
}

#[derive(Debug, Default)]
pub(super) struct DirectConfig {
    pub(super) interface: Option<String>,
    pub(super) routing_mark: Option<u32>,
    pub(super) ip_preference: DirectIpPreference,
}

impl DirectAdapter {
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(
            "DIRECT".to_owned(),
            ProxyType::Direct,
            DirectConfig::default(),
        )
    }

    pub fn compatible() -> Self {
        Self::with_config(
            "COMPATIBLE".to_owned(),
            ProxyType::Compatible,
            DirectConfig::default(),
        )
    }

    pub(super) fn with_config(name: String, kind: ProxyType, config: DirectConfig) -> Self {
        Self {
            name,
            kind,
            config,
            delays: DelayStore::new(),
            loopback: LoopbackDetector::from_environment(),
        }
    }

    fn socket_options(&self, ctx: &DialContext, skip_interface: bool) -> Option<DialOptions> {
        let defaults = ctx.dialer.default_options();
        if self.config.interface.is_none()
            && self.config.routing_mark.is_none()
            && !(skip_interface && defaults.interface_name.is_some())
        {
            return None;
        }
        let mut options = defaults.clone();
        options.routing_mark = self.config.routing_mark.or(options.routing_mark);
        options.interface_name = if skip_interface {
            None
        } else {
            self.config.interface.clone().or(options.interface_name)
        };
        Some(options)
    }

    async fn tcp_targets(
        &self,
        metadata: &Metadata,
        ctx: &DialContext,
    ) -> io::Result<Vec<SocketAddr>> {
        let direct = ctx.resolver.direct();
        let ip = metadata.dst_ip.filter(|_| {
            direct.is_none()
                || metadata.host.is_empty()
                || metadata.inbound_type == InboundType::Inner
        });
        let resolver = direct.unwrap_or(&ctx.resolver);
        let preference = self.config.ip_preference;
        let addrs = if let Some(family) = preference.only() {
            let host = ip.map_or_else(|| metadata.host.clone(), |ip| ip.to_string());
            resolver
                .resolve_real_ip_family(&host, family)
                .await
                .map_err(io::Error::other)?
                .socket_addrs(metadata.dst_port)
                .map(canonical_socket_address)
                .collect()
        } else if ip.is_none() && !metadata.host.is_empty() {
            resolver
                .resolve_real_ip(&metadata.host)
                .await
                .map_err(io::Error::other)?
                .socket_addrs(metadata.dst_port)
                .collect()
        } else {
            resolve_target_addrs(&metadata.host, ip, metadata.dst_port, resolver).await?
        };
        if ip.is_some()
            && let Some(scope) = metadata.scoped_destination()
        {
            return Ok(vec![scoped_ipv6_socket(
                scope.address,
                &scope.zone,
                metadata.dst_port,
            )]);
        }
        Ok(addrs)
    }
}

impl Default for DirectAdapter {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) struct DirectDatagram {
    // Release loopback tracking before the underlying socket closes.
    pub(super) _registration: Option<LoopbackRegistration<u16>>,
    pub(super) socket: UdpSocket,
    pub(super) dual_stack: bool,
}

impl DirectDatagram {
    fn raw(&self) -> RawDatagram<'_> {
        RawDatagram {
            socket: &self.socket,
            dual_stack: self.dual_stack,
        }
    }
}

impl RawDatagram<'_> {
    /// Finish framing a received packet while the initialized portion of the
    /// worker scratch is still available. Only the returned value may escape.
    pub async fn recv_with<T>(self, consume: impl FnOnce(SocketAddr, &[u8]) -> T) -> io::Result<T> {
        thread_local! {
            static SCRATCH: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
        }
        let mut consume = Some(consume);
        std::future::poll_fn(|cx| {
            // Return scratch before Pending (the task may migrate), and don't
            // hold a TLS borrow while running a potentially reentrant consumer.
            SCRATCH.with(|slot| {
                let mut storage = slot.take();
                if storage.is_empty() {
                    storage = vec![0; UDP_RECEIVE_BUFFER_SIZE];
                }
                let mut buf = ReadBuf::new(&mut storage);
                let result = self.socket.poll_recv_from(cx, &mut buf).map_ok(|peer| {
                    let consume = consume.take().expect("completed UDP receive");
                    consume(canonical_socket_address(peer), buf.filled())
                });
                slot.set(storage);
                result
            })
        })
        .await
    }

    pub async fn send_to(self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let target = match target {
            SocketAddr::V4(addr) if self.dual_stack => {
                SocketAddrV6::new(addr.ip().to_ipv6_mapped(), addr.port(), 0, 0).into()
            }
            _ => target,
        };
        self.socket.send_to(payload, target).await
    }
}

impl DatagramSocket for DirectDatagram {
    fn raw_datagram(&self) -> Option<RawDatagram<'_>> {
        Some(self.raw())
    }

    fn recv_owned(&self) -> Option<BoxFuture<'_, io::Result<OwnedDatagram>>> {
        Some(Box::pin(
            self.raw().recv_with(|peer, data| (data.to_vec(), peer)),
        ))
    }

    fn recv_buffer_size(&self) -> usize {
        UDP_RECEIVE_BUFFER_SIZE
    }

    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(self.raw().send_to(payload, target))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            let limit = buffer.len().min(self.recv_buffer_size());
            let (len, source) = self.socket.recv_from(&mut buffer[..limit]).await?;
            Ok((len, canonical_socket_address(source)))
        })
    }
}

pub(super) struct DatagramRelay {
    pub(super) socket: Box<dyn DatagramSocket>,
    pub(super) address: SocketAddr,
}

impl DatagramRelay {
    pub(super) async fn bind(address: SocketAddr, ctx: &DialContext) -> io::Result<Self> {
        let socket = match ctx.dial_datagram_via_proxy(address).await? {
            Some(socket) => socket,
            None => {
                let local = match address {
                    SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
                };
                Box::new(DirectDatagram {
                    socket: ctx.dialer.bind_udp_for(local, address, None)?,
                    dual_stack: false,
                    _registration: None,
                })
            }
        };
        Ok(Self { socket, address })
    }

    pub(super) async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.socket.send_to(packet, self.address).await?;
        Ok(())
    }

    pub(super) async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let (size, peer) = self.socket.recv_from(buffer).await?;
            if peer == self.address {
                return Ok(size);
            }
        }
    }
}

impl mkcp::Datagram for DatagramRelay {
    fn send<'a>(&'a self, payload: &'a [u8]) -> BoxFuture<'a, io::Result<usize>> {
        self.socket.send_to(payload, self.address)
    }

    fn recv<'a>(&'a self, buffer: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(DatagramRelay::recv(self, buffer))
    }
}

pub(crate) struct DirectStream {
    _registration: LoopbackRegistration<SocketAddr>,
    stream: TcpConnection,
}

impl DirectStream {
    pub(crate) fn as_tcp_stream(&self) -> Option<&tokio::net::TcpStream> {
        self.stream.as_tcp_stream()
    }
}

impl AsyncRead for DirectStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for DirectStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

fn reject_loopback(metadata: &Metadata) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        LoopbackRejection(metadata.remote_address()),
    )
}

impl ProxyAdapter for DirectAdapter {
    fn name(&self) -> &str {
        &self.name
    }
    fn proxy_type(&self) -> ProxyType {
        self.kind
    }
    fn support_udp(&self) -> bool {
        true
    }
    fn is_l3_protocol(&self, _metadata: &Metadata) -> bool {
        true
    }
    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            if let (Some(detector), Some(ip)) = (&self.loopback, metadata.src_ip)
                && detector
                    .is_tcp_loopback(
                        SocketAddr::new(ip, metadata.src_port),
                        metadata
                            .in_ip
                            .map(|ip| SocketAddr::new(ip, metadata.in_port)),
                    )
                    .await?
            {
                return Err(reject_loopback(metadata));
            }
            let addrs =
                with_query_initiator(QueryInitiator::Direct, self.tcp_targets(metadata, ctx))
                    .await?;
            let preference = self.config.ip_preference;
            let pending = self
                .loopback
                .as_ref()
                .map(|detector| detector.begin_tcp(&addrs));
            let options = self.socket_options(ctx, false);
            let tcp = if let Some(family) = preference.preferred() {
                ctx.dialer
                    .dial_tcp_preferred(&addrs, family == IpFamily::V6, options.as_ref())
                    .await?
            } else {
                ctx.dialer
                    .dial_tcp_concurrent(&addrs, options.as_ref())
                    .await?
            };
            ctx.capture_brutal_socket(&tcp);
            if let (Some(detector), Ok(addr)) = (&self.loopback, tcp.local_addr()) {
                let peer = tcp.peer_addr().ip().to_canonical();
                let pending_handshake = tcp.needs_handshake();
                let tracked = DirectStream {
                    _registration: detector.register_tcp(addr),
                    stream: tcp,
                };
                drop(pending);
                if pending_handshake {
                    return Ok(with_pending_handshake(Box::new(tracked), Some(peer)));
                }
                return Ok(with_remote_ip(Box::new(tracked), Some(peer)));
            }
            Ok(Box::new(tcp) as BoxedStream)
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            if let (Some(detector), Some(ip)) = (&self.loopback, metadata.src_ip)
                && detector.is_udp_loopback(SocketAddr::new(ip, metadata.src_port))?
            {
                return Err(reject_loopback(metadata));
            }
            let resolution = UdpResolution::Direct(self.config.ip_preference);
            let target = resolution.resolve(&ctx.resolver, metadata).await?;
            let options = self.socket_options(ctx, target.ip().is_loopback());
            let bind_socket = || -> io::Result<(tokio::net::UdpSocket, bool)> {
                match ctx.dialer.bind_udp_for(
                    (Ipv6Addr::UNSPECIFIED, 0).into(),
                    target,
                    options.as_ref(),
                ) {
                    Ok(socket) => Ok((socket, true)),
                    Err(_) if target.is_ipv4() => Ok((
                        ctx.dialer.bind_udp_for(
                            (Ipv4Addr::UNSPECIFIED, 0).into(),
                            target,
                            options.as_ref(),
                        )?,
                        false,
                    )),
                    Err(err) => Err(err),
                }
            };
            let (socket, dual_stack) = {
                let first = bind_socket()?;
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                if metadata.src_port != 0
                    && first
                        .0
                        .local_addr()
                        .is_ok_and(|addr| addr.port() == metadata.src_port)
                {
                    // Keep the colliding socket open while rebinding so the kernel cannot
                    // assign the session's source port again and cause a TUN UDP self-loop.
                    let _conflict = first;
                    bind_socket()?
                } else {
                    first
                }
                #[cfg(not(any(target_os = "macos", target_os = "ios")))]
                {
                    first
                }
            };
            let registration = self.loopback.as_ref().and_then(|detector| {
                socket
                    .local_addr()
                    .ok()
                    .map(|addr| detector.register_udp(addr.port()))
            });
            Ok(TrackedDatagram::new(
                self,
                Box::new(DirectDatagram {
                    _registration: registration,
                    socket,
                    dual_stack,
                }),
                target,
                resolution,
                String::new(),
            ))
        })
    }
    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
}

#[tokio::test]
async fn direct_udp_preserves_final_addresses_but_not_rule_lookups() {
    use mahoro_common::constant::DnsMode;
    use mahoro_common::metadata::ScopedIpv6;
    use mahoro_dns::resolver::{DnsResolver, NameServer, ResolverConfig};

    let resolver = DnsResolver::new(ResolverConfig::default()).with_direct(
        vec![NameServer::parse("rcode://name_error").unwrap()],
        false,
    );
    let direct = UdpResolution::Direct(DirectIpPreference::DualStack);
    let target: SocketAddr = "192.0.2.1:1234".parse().unwrap();
    let mut metadata = Metadata {
        host: "retained.test".into(),
        dst_ip: Some(target.ip()),
        dst_port: target.port(),
        ..Default::default()
    };
    for mode in [DnsMode::Mapping, DnsMode::Hosts] {
        metadata.dns_mode = mode;
        assert_eq!(direct.resolve(&resolver, &metadata).await.unwrap(), target);
    }
    metadata.dns_mode = DnsMode::FakeIp;
    assert!(direct.resolve(&resolver, &metadata).await.is_err());
    assert_eq!(
        UdpResolution::default()
            .resolve(&resolver, &metadata)
            .await
            .unwrap(),
        target
    );

    let address: Ipv6Addr = "fe80::1".parse().unwrap();
    metadata.dst_ip = Some(address.into());
    metadata.dst_ip_scope = Some(ScopedIpv6 {
        address,
        zone: "42".into(),
    });
    for policy in [direct, UdpResolution::Main(DirectIpPreference::Ipv4Only)] {
        assert_eq!(
            policy.resolve(&resolver, &metadata).await.unwrap(),
            "[fe80::1%42]:1234".parse().unwrap()
        );
    }
}
