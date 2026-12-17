//! Physical ZeroTier sockets use the application dialer. The virtual IP stack
//! is reserved for destinations reached through the joined network.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use getifs::Flags;
use mahoro_dns::resolver::{DnsError, IpFamily};
use mahoro_net::dialer::{DialOptions, apply_listener_socket_options};
use mahoro_net::interfaces::{canonical_socket_address, scoped_socket_address};
use mahoro_zerotier_transport::{Datagram, Dialer, Interface, Stream, relay_address};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::adapter::{DatagramSocket, DialContext, DirectIpPreference, PooledDialContext};

pub(super) fn interfaces() -> io::Result<Vec<Interface>> {
    Ok(mahoro_net::interfaces::interfaces()?
        .entries()
        .iter()
        .map(|item| Interface {
            name: item.name.clone(),
            up: item.flags.contains(Flags::UP),
            loopback: item.flags.contains(Flags::LOOPBACK),
            addresses: item.addresses.iter().map(|prefix| prefix.addr()).collect(),
        })
        .collect())
}

pub(super) fn dialer(
    context: &DialContext,
    interface: Option<String>,
    routing_mark: Option<u32>,
    preference: DirectIpPreference,
) -> Arc<dyn Dialer> {
    let mut options = context.dialer.default_options().clone();
    if let Some(name) = interface.filter(|name| !name.is_empty()) {
        options.interface_name = Some(name);
    }
    if let Some(mark) = routing_mark.filter(|mark| *mark != 0) {
        options.routing_mark = Some(mark);
    }
    Arc::new(PhysicalDialer {
        context: PooledDialContext::new(context),
        options,
        preference,
    })
}

struct PhysicalDialer {
    context: PooledDialContext,
    options: DialOptions,
    preference: DirectIpPreference,
}

fn listen(local: SocketAddr, options: &DialOptions) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(local), Type::DGRAM, Some(Protocol::UDP))?;
    // Each port has separate udp4 and udp6 socket handles in the node.
    if local.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    if options.reuse_addr {
        socket.set_reuse_address(true)?;
    }
    // Unlike an omitted local address, an explicit wildcard reaches Go's
    // socket controls and skips interface binding and SO_MARK on Linux.
    apply_listener_socket_options(&socket, options, Some(local), None)?;
    socket.bind(&local.into())?;
    UdpSocket::from_std(socket.into())
}

fn lookup_error(error: DnsError) -> io::Error {
    match error {
        DnsError::Ipv6Disabled => io::Error::other("dns resolve failed: ipv6 disabled"),
        other => io::Error::other(other),
    }
}

#[async_trait]
impl Dialer for PhysicalDialer {
    async fn listen_packet(&self, local: SocketAddr) -> io::Result<Arc<dyn Datagram>> {
        Ok(Arc::new(listen(local, &self.options)?))
    }

    async fn connect_udp(&self, remote: SocketAddr) -> io::Result<Arc<dyn Datagram>> {
        let context = self.context.context();
        let remote = canonical_socket_address(remote);
        if let Some(proxy) = context.dial_datagram_via_proxy(remote).await? {
            return Ok(Arc::new(BoundProxy {
                socket: proxy,
                remote,
            }));
        }
        if let Some(family) = self.preference.only() {
            // Literal lookup checks both explicit ip-version and global IPv6.
            context
                .resolver
                .proxy_server()
                .resolve_real_ip_family(&remote.ip().to_string(), family)
                .await
                .map_err(lookup_error)?;
        }
        let socket = context
            .dialer
            .connect_udp(remote, Some(&self.options))
            .await?;
        Ok(Arc::new(Connected { socket, remote }))
    }

    async fn dial_tcp(&self, address: &str) -> io::Result<Box<dyn Stream>> {
        let (host, port) = relay_address(address)?;
        let context = self.context.context();
        if let Some(proxy) = context.dial_via_proxy(host, port).await? {
            return Ok(Box::new(proxy));
        }
        let resolver = context.resolver.proxy_server();
        let scoped = scoped_socket_address(host, port);
        let plain = scoped.map(|s| s.ip().to_string());
        let host = plain.as_deref().unwrap_or(host);
        let resolved = match self.preference.only() {
            Some(family) => resolver.resolve_real_ip_family(host, family).await,
            None => resolver.resolve_real_ip(host).await,
        }
        .map_err(lookup_error)?;
        let addresses: Vec<_> = match scoped {
            Some(socket) => vec![socket],
            None => resolved
                .socket_addrs(port)
                .map(canonical_socket_address)
                .collect(),
        };
        let opts = Some(&self.options);
        let stream = match self.preference.preferred() {
            Some(family) => {
                context
                    .dialer
                    .dial_tcp_preferred(&addresses, family == IpFamily::V6, opts)
                    .await?
            }
            None => context.dialer.dial_tcp_dual_stack(&addresses, opts).await?,
        };
        Ok(Box::new(stream))
    }
}

struct Connected {
    socket: UdpSocket,
    remote: SocketAddr,
}

#[async_trait]
impl Datagram for Connected {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        Ok((self.socket.recv(buf).await?, self.remote))
    }
    async fn send_to(&self, data: &[u8], _: SocketAddr) -> io::Result<usize> {
        self.socket.send(data).await
    }
    fn set_read_buffer(&self, n: usize) -> io::Result<()> {
        self.socket.set_read_buffer(n)
    }
    fn set_write_buffer(&self, n: usize) -> io::Result<()> {
        self.socket.set_write_buffer(n)
    }
}

// The named proxy returns a general packet connection. Mimic BindPacketConn
// by pinning both reads and writes to the destination chosen at dial time.
struct BoundProxy {
    socket: Box<dyn DatagramSocket>,
    remote: SocketAddr,
}

#[async_trait]
impl Datagram for BoundProxy {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
    }
    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (size, _) = self.socket.recv_from(buf).await?;
        Ok((size, self.remote))
    }
    async fn send_to(&self, data: &[u8], _: SocketAddr) -> io::Result<usize> {
        self.socket.send_to(data, self.remote).await
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{BoxFuture, BoxedStream, ProxyDialer};
    use mahoro_common::metadata::Metadata;
    use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
    use mahoro_net::dialer::Dialer as NetworkDialer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn context() -> DialContext {
        DialContext::new(
            Arc::new(NetworkDialer::new(DialOptions::default())),
            Arc::new(DnsResolver::new(ResolverConfig::default())),
        )
    }

    #[test]
    fn snapshot_preserves_names_flags_and_addresses() {
        let system = mahoro_net::interfaces::interfaces().unwrap();
        let direct = interfaces().unwrap();
        assert_eq!(system.entries().len(), direct.len());
        for (source, out) in system.entries().iter().zip(&direct) {
            assert_eq!(out.name, source.name);
            assert_eq!(out.up, source.flags.contains(Flags::UP));
            assert_eq!(out.loopback, source.flags.contains(Flags::LOOPBACK));
            assert!(
                out.addresses
                    .iter()
                    .copied()
                    .eq(source.addresses.iter().map(|prefix| prefix.addr()))
            );
        }
    }

    #[tokio::test]
    async fn listen_keeps_explicit_udp_families_and_loopback_policy() -> io::Result<()> {
        let physical = dialer(&context(), None, None, DirectIpPreference::DualStack);
        let primary = physical.listen_packet("0.0.0.0:0".parse().unwrap()).await?;
        let port = primary.local_addr()?.port();
        let v6 = physical
            .listen_packet(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)))
            .await?;
        assert_eq!(v6.local_addr()?.port(), port);
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let peer = UdpSocket::bind(address).await?;
            let remote = peer.local_addr()?;
            let client = physical.connect_udp(remote).await?;
            client.set_read_buffer(1 << 20)?;
            client.set_write_buffer(1 << 20)?;
            client.send_to(b"out", remote).await?;
            let mut data = [0u8; 32];
            let (size, src) = peer.recv_from(&mut data).await?;
            assert_eq!(&data[..size], b"out");
            peer.send_to(b"in", src).await?;
            assert_eq!(client.recv_from(&mut data).await?, (2, remote));
            assert_eq!(&data[..2], b"in");
        }
        let relay = TcpListener::bind("127.0.0.1:0").await?;
        let mut tcp = physical
            .dial_tcp(&format!("[127.0.0.1]:{}", relay.local_addr()?.port()))
            .await?;
        let (mut accepted, _) = relay.accept().await?;
        tcp.write_all(&[42]).await?;
        assert_eq!(accepted.read_u8().await?, 42);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn wildcard_and_loopback_skip_mark_and_interface() {
        let options = DialOptions {
            interface_name: Some("missing_00".into()),
            routing_mark: Some(817),
            ..Default::default()
        };
        for address in ["0.0.0.0:0", "[::]:0", "127.0.0.1:0"] {
            let socket = listen(address.parse().unwrap(), &options).unwrap();
            let socket = socket2::SockRef::from(&socket);
            assert_eq!(socket.mark().unwrap(), 0);
            assert_eq!(socket.device().unwrap(), None);
        }
    }

    #[tokio::test]
    async fn direct_dial_checks_address_family_before_connecting() {
        let remote = "[::1]:9".parse().unwrap();
        for (preference, message) in [
            (
                DirectIpPreference::Ipv4Only,
                "dns resolve failed: ip version error",
            ),
            (
                DirectIpPreference::Ipv6Only,
                "dns resolve failed: ipv6 disabled",
            ),
        ] {
            let direct = dialer(&context(), None, None, preference);
            let udp = direct.connect_udp(remote).await.err().unwrap();
            assert_eq!(udp.to_string(), message);
            let tcp = direct.dial_tcp("[::1]:9").await.err().unwrap();
            assert_eq!(tcp.to_string(), message);
        }
    }

    struct Proxy;
    struct Tunnel(SocketAddr);

    impl ProxyDialer for Proxy {
        fn dial<'a>(
            &'a self,
            name: &'a str,
            metadata: Metadata,
            _: &'a DialContext,
        ) -> BoxFuture<'a, io::Result<BoxedStream>> {
            assert_eq!(name, "outer");
            assert_eq!(metadata.host, "relay.invalid");
            assert_eq!(metadata.dst_port, 4321);
            Box::pin(async move {
                let (stream, mut peer) = tokio::io::duplex(16);
                peer.write_all(&[17]).await?;
                Ok(Box::new(stream) as BoxedStream)
            })
        }

        fn dial_datagram<'a>(
            &'a self,
            name: &'a str,
            target: SocketAddr,
            _: &'a DialContext,
        ) -> BoxFuture<'a, io::Result<Box<dyn DatagramSocket>>> {
            assert_eq!(name, "outer");
            assert_eq!(target, "[::1]:9993".parse().unwrap());
            Box::pin(async move { Ok(Box::new(Tunnel(target)) as Box<dyn DatagramSocket>) })
        }
    }

    impl DatagramSocket for Tunnel {
        fn send_to<'a>(
            &'a self,
            data: &'a [u8],
            target: SocketAddr,
        ) -> BoxFuture<'a, io::Result<usize>> {
            assert_eq!(target, self.0);
            Box::pin(async move { Ok(data.len()) })
        }
        fn recv_from<'a>(
            &'a self,
            data: &'a mut [u8],
        ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
            Box::pin(async move {
                data[0] = 18;
                Ok((1, "127.0.0.1:2".parse().unwrap()))
            })
        }
    }

    #[tokio::test]
    async fn named_proxy_pins_datagrams_and_receives_unresolved_relay_names() -> io::Result<()> {
        let ctx = context()
            .with_proxy_dialer(Arc::new(Proxy))
            .via_proxy(&Arc::from("outer"));
        let physical = dialer(&ctx, None, None, DirectIpPreference::Ipv4Only);
        let peer = "[::1]:9993".parse().unwrap();
        let udp = physical.connect_udp(peer).await?;
        assert_eq!(udp.send_to(b"zt", "127.0.0.1:2".parse().unwrap()).await?, 2);
        let mut data = [0; 1];
        assert_eq!(udp.recv_from(&mut data).await?, (1, peer));
        assert_eq!(data, [18]);
        let mut tcp = physical.dial_tcp("relay.invalid:4321").await?;
        assert_eq!(tcp.read_u8().await?, 17);
        drop(ctx);
        let error = physical.connect_udp(peer).await.err().unwrap();
        assert_eq!(error.to_string(), "proxyName[outer] not found");
        Ok(())
    }
}
