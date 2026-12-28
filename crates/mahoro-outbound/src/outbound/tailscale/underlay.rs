//! Physical Tailscale underlay transport backed by Mahoro's dialer, resolver,
//! proxy chaining (`dialer-proxy`), socket options, and trust store.
//!
//! Overlay peer sockets stay on the Tailscale netstack; only underlay control,
//! DERP, netcheck, magicsock UDP, and non-overlay split/DoH DNS traverse this
//! module.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use mahoro_dns::resolver::{DnsError, IpFamily};
use mahoro_net::dialer::DialOptions;
use mahoro_net::interfaces::{canonical_socket_address, scoped_socket_address};
use tailscale::{
    BoundUdpSocket, BoxAsyncStream, NetUnderlay, PacketSocket, RootCertStore, UdpSocketBinder,
    UnderlayTcpDialer,
};

use crate::adapter::{
    BoxedStream, DatagramSocket, DialContext, DirectIpPreference, PooledDialContext,
};

const EXTRA_CA_PEM_ENV: &str = "TS_RS_EXTRA_CA_PEM";

pub(super) struct TailscaleUnderlay {
    context: Mutex<PooledDialContext>,
    interface_name: Option<String>,
    routing_mark: Option<u32>,
    preference: DirectIpPreference,
    roots: Arc<RootCertStore>,
}

impl TailscaleUnderlay {
    pub(super) fn new(
        context: &DialContext,
        interface_name: Option<String>,
        routing_mark: Option<u32>,
        preference: DirectIpPreference,
    ) -> Arc<Self> {
        let roots = build_root_cert_store(context.custom_trust_certificates());
        Arc::new(Self {
            context: Mutex::new(PooledDialContext::new(context)),
            interface_name: interface_name.filter(|name| !name.is_empty()),
            routing_mark: routing_mark.filter(|&mark| mark != 0),
            preference,
            roots,
        })
    }

    pub(super) fn refresh(&self, context: &DialContext) {
        *self.context.lock().unwrap_or_else(PoisonError::into_inner) =
            PooledDialContext::new(context);
    }

    fn context(&self) -> DialContext {
        self.context
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .context()
    }

    fn dial_options(&self, context: &DialContext) -> DialOptions {
        let mut options = context.dialer.default_options().clone();
        if let Some(name) = &self.interface_name {
            options.interface_name = Some(name.clone());
        }
        if let Some(mark) = self.routing_mark {
            options.routing_mark = Some(mark);
        }
        options
    }

    pub(super) fn root_cert_store(&self) -> Arc<RootCertStore> {
        self.roots.clone()
    }

    pub(super) fn net_underlay(self: &Arc<Self>) -> NetUnderlay {
        NetUnderlay {
            tcp_dialer: Some(Arc::new(TailscaleTcpDialer(self.clone()))),
            root_cert_store: Some(self.roots.clone()),
            allow_http_key_fetch: false,
        }
    }

    pub(super) fn udp_binder(self: &Arc<Self>) -> Arc<dyn UdpSocketBinder> {
        Arc::new(TailscaleUdpBinder(self.clone()))
    }

    pub(super) async fn dial_tcp_host_port(
        &self,
        host: &str,
        port: u16,
    ) -> io::Result<(BoxAsyncStream, SocketAddr)> {
        let host = unbracket_host(host);
        let context = self.context();
        if let Some(proxy) = context.dial_via_proxy(host, port).await? {
            let peer = if let Ok(ip) = host.parse::<IpAddr>() {
                SocketAddr::new(ip.to_canonical(), port)
            } else if let Some(ip) = proxy.as_ref().remote_ip() {
                SocketAddr::new(ip.to_canonical(), port)
            } else {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            };
            return Ok((Box::new(proxy), peer));
        }

        let scoped = scoped_socket_address(host, port);
        let plain = scoped.map(|s| s.ip().to_string());
        let lookup_host = plain.as_deref().unwrap_or(host);
        let resolved = context
            .resolver
            .resolve_proxy_host(lookup_host, self.preference.only())
            .await
            .map_err(lookup_error)?;
        let addresses: Vec<_> = match scoped {
            Some(socket) => vec![socket],
            None => resolved
                .socket_addrs(port)
                .map(canonical_socket_address)
                .collect(),
        };
        let options = self.dial_options(&context);
        let stream = match self.preference.preferred() {
            Some(family) => {
                context
                    .dialer
                    .dial_tcp_preferred(&addresses, family == IpFamily::V6, Some(&options))
                    .await?
            }
            None => {
                context
                    .dialer
                    .dial_tcp_dual_stack(&addresses, Some(&options))
                    .await?
            }
        };
        let peer = canonical_socket_address(stream.peer_addr());
        Ok((Box::new(stream), peer))
    }

    pub(super) async fn dial_tcp_addr(&self, addr: SocketAddr) -> io::Result<BoxedStream> {
        let addr = canonical_socket_address(addr);
        let context = self.context();
        if let Some(proxy) = context
            .dial_via_proxy(&addr.ip().to_string(), addr.port())
            .await?
        {
            return Ok(proxy);
        }
        let options = self.dial_options(&context);
        Ok(Box::new(
            context.dialer.dial_tcp(addr, Some(&options)).await?,
        ))
    }

    pub(super) async fn dial_tcp_addrs(&self, addrs: &[SocketAddr]) -> io::Result<BoxedStream> {
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no Tailscale bootstrap addresses to dial",
            ));
        }
        let context = self.context();
        if context.has_upstream_proxy() {
            let mut last_error = io::Error::new(
                io::ErrorKind::NotConnected,
                "all Tailscale upstream dial attempts failed",
            );
            for &addr in addrs {
                let addr = canonical_socket_address(addr);
                match context
                    .dial_via_proxy(&addr.ip().to_string(), addr.port())
                    .await
                {
                    Ok(Some(stream)) => return Ok(stream),
                    Ok(None) => break,
                    Err(error) => last_error = error,
                }
            }
            return Err(last_error);
        }

        let filtered: Vec<SocketAddr> = addrs
            .iter()
            .copied()
            .map(canonical_socket_address)
            .filter(|addr| match self.preference.only() {
                Some(IpFamily::V4) => addr.is_ipv4(),
                Some(IpFamily::V6) => addr.is_ipv6(),
                None => true,
            })
            .collect();
        if filtered.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no Tailscale DoH bootstrap addresses match ip-version",
            ));
        }
        let options = self.dial_options(&context);
        let stream = match self.preference.preferred() {
            Some(family) => {
                context
                    .dialer
                    .dial_tcp_preferred(&filtered, family == IpFamily::V6, Some(&options))
                    .await?
            }
            None => {
                context
                    .dialer
                    .dial_tcp_dual_stack(&filtered, Some(&options))
                    .await?
            }
        };
        Ok(Box::new(stream))
    }

    pub(super) async fn exchange_udp(
        &self,
        server: SocketAddr,
        query: &[u8],
        max_len: usize,
    ) -> io::Result<Vec<u8>> {
        let server = canonical_socket_address(server);
        let context = self.context();
        if let Some(proxy) = context.dial_datagram_via_proxy(server).await? {
            proxy.send_to(query, server).await?;
            // Leave headroom for proxy framing (e.g. SOCKS5 UDP headers decoded in place).
            let mut buffer = vec![0u8; max_len.saturating_add(32)];
            loop {
                let (count, source) = match proxy.recv_from(&mut buffer).await {
                    Ok(received) => received,
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(error) => return Err(error),
                };
                if canonical_socket_address(source) == server {
                    buffer.truncate(count);
                    return Ok(buffer);
                }
            }
        }
        let options = self.dial_options(&context);
        let socket = context.dialer.connect_udp(server, Some(&options)).await?;
        socket.send(query).await?;
        let mut buffer = vec![0u8; max_len];
        let count = socket.recv(&mut buffer).await?;
        buffer.truncate(count);
        Ok(buffer)
    }
}

fn build_root_cert_store(custom_certs: &[String]) -> Arc<RootCertStore> {
    let mut roots = mahoro_tls::ca::global_trust_roots(custom_certs);
    if let Ok(path) = std::env::var(EXTRA_CA_PEM_ENV)
        && !path.is_empty()
        && let Ok(bytes) = std::fs::read(&path)
    {
        let _ = mahoro_tls::ca::add_certificates_to_store(&mut roots, &bytes);
    }
    Arc::new(roots)
}

fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn lookup_error(error: DnsError) -> io::Error {
    match error {
        DnsError::Ipv6Disabled => io::Error::other("dns resolve failed: ipv6 disabled"),
        other => io::Error::other(other),
    }
}

struct TailscaleTcpDialer(Arc<TailscaleUnderlay>);

impl UnderlayTcpDialer for TailscaleTcpDialer {
    fn resolve_ipv4(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = io::Result<Ipv4Addr>> + Send + '_>> {
        Box::pin(async move {
            let context = self.0.context();
            if context.has_upstream_proxy()
                || matches!(self.0.preference, DirectIpPreference::Ipv6Only)
            {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
            let addresses = context
                .resolver
                .resolve_proxy_host(&host, Some(IpFamily::V4))
                .await
                .map_err(lookup_error)?;
            addresses
                .socket_addrs(0)
                .find_map(|address| match address.ip() {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                })
                .ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
        })
    }

    fn dial_tcp<'a>(
        &'a self,
        host: String,
        port: u16,
    ) -> Pin<
        Box<dyn std::future::Future<Output = io::Result<(BoxAsyncStream, SocketAddr)>> + Send + 'a>,
    > {
        Box::pin(async move { self.0.dial_tcp_host_port(&host, port).await })
    }
}

struct TailscaleUdpBinder(Arc<TailscaleUnderlay>);

impl UdpSocketBinder for TailscaleUdpBinder {
    fn bind_udp<'a>(
        &'a self,
        addr: SocketAddr,
        _reuse_port: bool,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<BoundUdpSocket>> + Send + 'a>> {
        Box::pin(async move {
            let context = self.0.context();
            if context.has_upstream_proxy() {
                let target = SocketAddr::new(addr.ip().to_canonical(), 0);
                let socket = context
                    .dial_datagram_via_proxy(target)
                    .await?
                    .ok_or_else(|| io::Error::other("Tailscale upstream proxy unavailable"))?;
                return Ok(BoundUdpSocket::Packet(Arc::new(ProxyPacketSocket {
                    socket,
                    local: addr,
                })));
            }
            let options = self.0.dial_options(&context);
            let socket = context.dialer.bind_udp(addr, Some(&options))?;
            Ok(BoundUdpSocket::Os(socket))
        })
    }
}

struct ProxyPacketSocket {
    socket: Box<dyn DatagramSocket>,
    local: SocketAddr,
}

impl PacketSocket for ProxyPacketSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<usize>> + Send + 'a>> {
        let target = canonical_socket_address(target);
        Box::pin(async move { self.socket.send_to(buf, target).await })
    }

    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>>
    {
        Box::pin(async move {
            if buf.len() >= usize::from(u16::MAX) {
                let (count, source) = self.socket.recv_from(buf).await?;
                return Ok((count, canonical_socket_address(source)));
            }
            // Proxy adapters such as SOCKS5 decode their UDP header in place.
            let mut scratch = vec![0u8; buf.len().saturating_add(32).min(usize::from(u16::MAX))];
            let (count, source) = self.socket.recv_from(&mut scratch).await?;
            let copied = count.min(buf.len());
            buf[..copied].copy_from_slice(&scratch[..copied]);
            Ok((copied, canonical_socket_address(source)))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use mahoro_common::metadata::Metadata;
    use mahoro_dns::hosts::HostsTable;
    use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
    use mahoro_net::dialer::Dialer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::Mutex as AsyncMutex;

    use super::*;
    use crate::adapter::{BoxFuture, ProxyDialer};

    const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBNTCB6KADAgECAhQvz/67saVgFiqRh+rffewFCgTWmzAFBgMrZXAwITEfMB0G
A1UEAwwWY29udHJvbC50YWlsc2NhbGUudGVzdDAeFw0yNjEyMTQwOTI4MTFaFw0z
NjEyMTEwOTI4MTFaMCExHzAdBgNVBAMMFmNvbnRyb2wudGFpbHNjYWxlLnRlc3Qw
KjAFBgMrZXADIQBXRtmXlXWJwPNEWOmG1QE4BB+IK31a6fPiD/SFnj2fmaMyMDAw
HQYDVR0OBBYEFH9qS9Deyzmg5T12th1KRgjmh33qMA8GA1UdEwEB/wQFMAMBAf8w
BQYDK2VwA0EA8BIy8n6of6ahq3SpKLDrQ1CZkvfr7lwIiefWmiN65jjuKSmYTZDI
saj3XuR/9zPJMlvlFXiQBoPGSgL8EwV4CA==
-----END CERTIFICATE-----
";

    struct LoopbackProxy {
        custom_certs: Vec<String>,
        udp_echo: SocketAddr,
    }

    impl ProxyDialer for LoopbackProxy {
        fn custom_trust_certificates(&self) -> &[String] {
            &self.custom_certs
        }

        fn dial<'a>(
            &'a self,
            name: &'a str,
            metadata: Metadata,
            _: &'a DialContext,
        ) -> BoxFuture<'a, io::Result<BoxedStream>> {
            assert_eq!(name, "outer");
            Box::pin(async move {
                let (client, mut server) = tokio::io::duplex(64);
                let reply = format!("{}:{}", metadata.host, metadata.dst_port);
                server.write_all(reply.as_bytes()).await?;
                server.shutdown().await?;
                Ok(Box::new(client) as BoxedStream)
            })
        }

        fn dial_datagram<'a>(
            &'a self,
            name: &'a str,
            _target: SocketAddr,
            _: &'a DialContext,
        ) -> BoxFuture<'a, io::Result<Box<dyn DatagramSocket>>> {
            assert_eq!(name, "outer");
            let peer = self.udp_echo;
            Box::pin(async move {
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                Ok(Box::new(FakeUdpRelay {
                    socket,
                    last_target: AsyncMutex::new(peer),
                }) as Box<dyn DatagramSocket>)
            })
        }
    }

    struct FakeUdpRelay {
        socket: UdpSocket,
        last_target: AsyncMutex<SocketAddr>,
    }

    impl DatagramSocket for FakeUdpRelay {
        fn send_to<'a>(
            &'a self,
            payload: &'a [u8],
            target: SocketAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            Box::pin(async move {
                *self.last_target.lock().await = target;
                self.socket.send_to(payload, target).await
            })
        }

        fn recv_from<'a>(
            &'a self,
            buffer: &'a mut [u8],
        ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
            Box::pin(async move { self.socket.recv_from(buffer).await })
        }
    }

    #[test]
    fn custom_trust_certificates_are_included_in_underlay_root_store() {
        let baseline = build_root_cert_store(&[]);
        let with_custom = build_root_cert_store(&[TEST_CA_PEM.to_owned()]);
        assert_eq!(with_custom.len(), baseline.len() + 1);
    }

    #[tokio::test]
    async fn control_dial_never_bypasses_a_missing_proxy() {
        let control = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let context = DialContext::new(
            Arc::new(Dialer::default()),
            Arc::new(DnsResolver::new(ResolverConfig::default())),
        )
        .via_test_proxy("missing");
        let underlay = TailscaleUnderlay::new(&context, None, None, DirectIpPreference::DualStack);
        let addr = control.local_addr().unwrap();
        let hook = underlay.net_underlay().tcp_dialer.unwrap();
        tokio::select! {
            result = hook.dial_tcp(addr.ip().to_string(), addr.port()) => assert!(result.is_err()),
            _ = control.accept() => panic!("control connected directly"),
        }
    }
    #[tokio::test]
    async fn tcp_and_udp_underlay_route_through_dialer_proxy_and_direct_hosts() {
        let udp_server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let udp_addr = udp_server.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            for _ in 0..2 {
                let (n, from) = udp_server.recv_from(&mut buf).await.unwrap();
                udp_server.send_to(&buf[..n], from).await.unwrap();
            }
        });

        let tcp_server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let tcp_addr = tcp_server.local_addr().unwrap();
        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp_server.accept().await.unwrap();
            stream.write_all(b"direct-ok").await.unwrap();
        });

        let mut hosts = HostsTable::new(false);
        hosts
            .insert_str("control.tailscale.test", "127.0.0.1")
            .unwrap();
        let resolver = Arc::new(DnsResolver::new(ResolverConfig {
            hosts: Arc::new(hosts),
            use_hosts: true,
            ..Default::default()
        }));
        let dialer = Arc::new(Dialer::default());
        let proxy: Arc<dyn ProxyDialer> = Arc::new(LoopbackProxy {
            custom_certs: Vec::new(),
            udp_echo: udp_addr,
        });

        // Direct underlay resolves hostname via proxy_server resolver and binds direct UDP.
        let direct_ctx = DialContext::new(dialer.clone(), resolver.clone());
        let direct_underlay =
            TailscaleUnderlay::new(&direct_ctx, None, None, DirectIpPreference::DualStack);
        let (mut direct_stream, peer) = direct_underlay
            .dial_tcp_host_port("control.tailscale.test", tcp_addr.port())
            .await
            .unwrap();
        assert_eq!(peer, tcp_addr);
        let mut received = Vec::new();
        direct_stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"direct-ok");

        let direct_reply = direct_underlay
            .exchange_udp(udp_addr, b"direct-udp", 64)
            .await
            .unwrap();
        assert_eq!(direct_reply, b"direct-udp");

        // Proxied underlay routes both TCP and UDP through dialer-proxy.
        let proxy_ctx = DialContext::new(dialer, resolver)
            .with_proxy_dialer(proxy)
            .via_test_proxy("outer");
        let proxy_underlay =
            TailscaleUnderlay::new(&proxy_ctx, None, None, DirectIpPreference::DualStack);
        let (mut proxied_stream, _) = proxy_underlay
            .dial_tcp_host_port("control.tailscale.test", 8443)
            .await
            .unwrap();
        received.clear();
        proxied_stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"control.tailscale.test:8443");

        let binder = proxy_underlay.udp_binder();
        let bound = binder
            .bind_udp(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)), false)
            .await
            .unwrap();
        assert!(matches!(bound, BoundUdpSocket::Packet(_)));
        bound.send_to(b"proxied-udp", udp_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = bound.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], from), (&b"proxied-udp"[..], udp_addr));

        tcp_task.await.unwrap();
        udp_task.await.unwrap();
    }
}
