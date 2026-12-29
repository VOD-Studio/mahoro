//! The IP stack belongs to a single set of managed addresses and MTU.
//! Route updates are visible to existing packet sockets without replacing the stack.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock, Weak};
use std::task::{Context, Poll};

use mahoro_dns::resolver::{DnsResolver, NameServer, ResolverConfig};
use mahoro_dns::upstream::{DnsDatagram, DnsIo, DnsStream, UpstreamRouter};
use mahoro_net::interfaces::canonical_socket_address;
use mahoro_tun::ip_stack::{IpDatagram, IpInput, IpStack, TcpCongestion, TcpStream};
use mahoro_zerotier::config::Config;
use mahoro_zerotier::iplink::RouteTable;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use crate::adapter::{BoxFuture, BoxedStream, DatagramSocket, with_remote_ip};

pub(crate) struct Device {
    active: RwLock<Option<Active>>,
    stopped: CancellationToken,
}

struct Active {
    stack: Arc<IpStack>,
    input: IpInput,
    routes: RouteTable,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "ZeroTier stack is not ready")
}

fn replaced() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "ZeroTier stack changed while packet connection was active",
    )
}

impl Device {
    pub(crate) fn open(
        config: &Config,
        congestion: Option<TcpCongestion>,
    ) -> io::Result<(Arc<Self>, mpsc::Receiver<Vec<u8>>)> {
        let routes = RouteTable::new(&config.link).map_err(io::Error::other)?;
        let link = routes.config();
        let mtu = u16::try_from(link.mtu).map_err(io::Error::other)?;
        // The single-address backend stores one network per family. Keep all
        // controller assignments by selecting the multi-address backend when
        // this configuration needs it.
        let congestion = congestion.or_else(|| {
            let addresses = &link.assigned;
            (addresses.len() > 2
                || (addresses.len() == 2
                    && addresses[0].addr().is_ipv4() == addresses[1].addr().is_ipv4()))
            .then_some(TcpCongestion::Cubic)
        });
        let (stack, input, output) = IpStack::open(&link.assigned, mtu, congestion)?;
        let active = Active {
            stack: Arc::new(stack),
            input,
            routes,
        };
        Ok((
            Arc::new(Self {
                active: RwLock::new(Some(active)),
                stopped: CancellationToken::new(),
            }),
            output,
        ))
    }

    pub(crate) fn update(&self, config: &Config) -> io::Result<()> {
        let routes = RouteTable::new(&config.link).map_err(io::Error::other)?;
        let mut guard = self.active.write().unwrap();
        let active = guard.as_mut().ok_or_else(closed)?;
        let previous = active.routes.config();
        let next = routes.config();
        if previous.network_id != next.network_id
            || previous.mtu != next.mtu
            || previous.assigned.len() != next.assigned.len()
            || !previous
                .assigned
                .iter()
                .all(|addr| next.assigned.contains(addr))
        {
            return Err(io::Error::other(
                "ZeroTier stack changed while validating destination",
            ));
        }
        active.routes = routes;
        Ok(())
    }

    pub(crate) fn input(&self, packet: Vec<u8>) -> io::Result<()> {
        let guard = self.active.read().unwrap();
        guard.as_ref().ok_or_else(closed)?.input.try_send(packet)
    }

    pub(crate) fn close(&self) {
        self.stopped.cancel();
        self.active.write().unwrap().take();
    }

    fn stack_for(&self, target: SocketAddr) -> io::Result<Arc<IpStack>> {
        let guard = self.active.read().unwrap();
        let active = guard.as_ref().ok_or_else(closed)?;
        active
            .routes
            .validate_destination(target.ip())
            .map_err(io::Error::other)?;
        Ok(active.stack.clone())
    }

    pub(crate) async fn connect_tcp(&self, target: SocketAddr) -> io::Result<BoxedStream> {
        let target = canonical_socket_address(target);
        let stack = self.stack_for(target)?;
        let io = tokio::select! {
            biased;
            _ = self.stopped.cancelled() => return Err(closed()),
            result = stack.connect_tcp(target) => result?,
        };
        let socket = Stream {
            io,
            read_closed: Box::pin(self.stopped.clone().cancelled_owned()),
            write_closed: Box::pin(self.stopped.clone().cancelled_owned()),
        };
        Ok(with_remote_ip(Box::new(socket), Some(target.ip())))
    }

    pub(crate) async fn bind_udp(
        self: &Arc<Self>,
        target: SocketAddr,
    ) -> io::Result<Arc<dyn DatagramSocket>> {
        let stack = self.stack_for(target)?;
        let socket = tokio::select! {
            biased;
            _ = self.stopped.cancelled() => return Err(closed()),
            result = stack.bind_udp() => result?,
        };
        Ok(Arc::new(PacketSocket {
            device: Arc::downgrade(self),
            stopped: self.stopped.clone(),
            socket,
        }))
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.stopped.cancel();
    }
}

// Dropping a device stops its driver. Wake both halves of a split stream so a
// caller blocked on peer traffic cannot hang after an address or MTU change.
struct Stream {
    io: TcpStream,
    read_closed: Pin<Box<WaitForCancellationFutureOwned>>,
    write_closed: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        Pin::new(&mut self.io).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(closed()));
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

struct PacketSocket {
    device: Weak<Device>,
    stopped: CancellationToken,
    socket: IpDatagram,
}

impl DatagramSocket for PacketSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let target = canonical_socket_address(target);
            tokio::select! {
                biased;
                _ = self.stopped.cancelled() => Err(replaced()),
                result = async {
                    self.device.upgrade().ok_or_else(replaced)?.stack_for(target)?;
                    self.socket.send_to(payload, target).await
                } => result,
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move {
            tokio::select! {
                biased;
                _ = self.stopped.cancelled() => Err(replaced()),
                result = self.socket.recv_from(buffer) => result,
            }
        })
    }
}

impl Device {
    pub(crate) fn resolver(
        self: &Arc<Self>,
        nameservers: &[NameServer],
        ipv6: bool,
        ipv6_timeout: std::time::Duration,
    ) -> io::Result<DnsResolver> {
        if self.stopped.is_cancelled() {
            return Err(closed());
        }
        // The network's resolver gets its own cache and IPv6 policy. Only
        // server hostnames can require bootstrap resolution outside the link.
        let bootstrap = Arc::new(DnsResolver::new(ResolverConfig {
            ipv6,
            bootstrap_ipv6: ipv6,
            ipv6_timeout,
            ..Default::default()
        }));
        let route = Arc::new(DnsRoute {
            device: Arc::downgrade(self),
            bootstrap: bootstrap.clone(),
        });
        Ok(bootstrap.for_routed_nameservers(nameservers.to_vec(), route, ipv6))
    }
}

#[derive(Debug)]
struct DnsRoute {
    device: Weak<Device>,
    bootstrap: Arc<DnsResolver>,
}

impl UpstreamRouter for DnsRoute {
    fn connect<'a>(
        &'a self,
        _route: &'a str,
        host: &'a str,
        port: u16,
        ip: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>> {
        Box::pin(async move {
            let device = self.device.upgrade().ok_or_else(closed)?;
            let target = match ip.or_else(|| host.parse().ok()) {
                Some(ip) => SocketAddr::new(ip, port),
                None => self
                    .bootstrap
                    .bootstrap_addr(host, port)
                    .await
                    .map_err(io::Error::other)?,
            };
            Ok(Box::new(device.connect_tcp(target).await?) as Box<dyn DnsStream>)
        })
    }

    fn connect_datagram<'a>(
        &'a self,
        _route: &'a str,
        _host: &'a str,
        peer: SocketAddr,
    ) -> DnsIo<'a, Box<dyn DnsDatagram>> {
        Box::pin(async move {
            let device = self.device.upgrade().ok_or_else(closed)?;
            let peer = canonical_socket_address(peer);
            let socket = device.bind_udp(peer).await?;
            Ok(Box::new(DnsSocket { socket, peer }) as Box<dyn DnsDatagram>)
        })
    }
}

struct DnsSocket {
    socket: Arc<dyn DatagramSocket>,
    peer: SocketAddr,
}

impl DnsDatagram for DnsSocket {
    fn peer(&self) -> SocketAddr {
        self.peer
    }

    fn send<'a>(&'a self, packet: &'a [u8]) -> DnsIo<'a, ()> {
        Box::pin(async move {
            self.socket.send_to(packet, self.peer).await?;
            Ok(())
        })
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

#[cfg(test)]
mod tests {
    use mahoro_zerotier::iplink::{LinkConfig, NetworkRoute};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(3);

    fn config(id: u8) -> Config {
        Config {
            link: LinkConfig {
                network_id: 1,
                mtu: 1400,
                assigned: vec![
                    format!("10.5.0.{id}/24").parse().unwrap(),
                    format!("fd00::{id}/64").parse().unwrap(),
                ],
                ..Default::default()
            },
            ..Default::default()
        }
    }

    async fn packet(output: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
        timeout(TIMEOUT, output.recv()).await.unwrap().unwrap()
    }

    fn source_port(packet: &[u8]) -> u16 {
        let offset = if packet[0] >> 4 == 4 { 20 } else { 40 };
        u16::from_be_bytes([packet[offset], packet[offset + 1]])
    }

    #[tokio::test]
    async fn wildcard_sockets_exchange_both_families_on_the_virtual_link() {
        for congestion in [None, Some(TcpCongestion::Cubic)] {
            let (a, mut from_a) = Device::open(&config(1), congestion).unwrap();
            let (b, mut from_b) = Device::open(&config(2), congestion).unwrap();
            let client = a.bind_udp("10.5.0.2:9".parse().unwrap()).await.unwrap();
            let server = b.bind_udp("[fd00::1]:9".parse().unwrap()).await.unwrap();
            for (seed, peer, expected) in [
                ("10.5.0.1:9", "::ffff:10.5.0.2", "10.5.0.1"),
                ("[fd00::1]:9", "fd00::2", "fd00::1"),
            ] {
                server
                    .send_to(b"seed", seed.parse().unwrap())
                    .await
                    .unwrap();
                let port = source_port(&packet(&mut from_b).await);
                let target = SocketAddr::new(peer.parse().unwrap(), port);
                assert_eq!(client.send_to(b"request", target).await.unwrap(), 7);
                b.input(packet(&mut from_a).await).unwrap();
                let mut bytes = [0; 64];
                let (n, origin) = timeout(TIMEOUT, server.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(origin.ip().to_string(), expected);
                assert_eq!(&bytes[..n], b"request");
                server.send_to(b"reply", origin).await.unwrap();
                a.input(packet(&mut from_b).await).unwrap();
                let (n, origin) = timeout(TIMEOUT, client.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(origin, canonical_socket_address(target));
                assert_eq!(&bytes[..n], b"reply");
            }
        }
    }

    #[tokio::test]
    async fn route_changes_validate_new_connections_and_every_udp_send() {
        let (device, mut output) = Device::open(&config(1), Some(TcpCongestion::Cubic)).unwrap();
        let target = "10.99.1.12:9000".parse().unwrap();
        let denied = "destination 10.99.1.12 is outside ZeroTier managed routes";
        let socket = device
            .bind_udp("10.5.0.7:9".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(
            device.bind_udp(target).await.err().unwrap().to_string(),
            denied
        );
        assert_eq!(
            device.connect_tcp(target).await.err().unwrap().to_string(),
            denied
        );
        assert_eq!(
            socket
                .send_to(b"before", target)
                .await
                .unwrap_err()
                .to_string(),
            denied
        );
        assert!(output.try_recv().is_err());

        let mut routed = config(1);
        routed.link.assigned.reverse();
        routed.link.routes.push(NetworkRoute {
            target: "10.99.0.0/16".parse().unwrap(),
            via: Some("10.5.0.2".parse().unwrap()),
            flags: 0,
            metric: 0,
        });
        device.update(&routed).unwrap();
        device.bind_udp(target).await.unwrap();
        let mut changed = config(1);
        changed.link.mtu += 1;
        assert!(device.update(&changed).is_err());
        assert!(device.update(&config(3)).is_err());
        changed.link.assigned.clear();
        assert!(device.update(&changed).is_err());
        socket.send_to(b"via gateway", target).await.unwrap();
        let ip = packet(&mut output).await;
        assert_eq!(&ip[16..20], &[10, 99, 1, 12]);
        assert_eq!(&ip[28..], b"via gateway");
        device.update(&config(1)).unwrap();
        assert_eq!(
            socket
                .send_to(b"after", target)
                .await
                .unwrap_err()
                .to_string(),
            denied
        );
        assert!(output.try_recv().is_err());
    }

    #[tokio::test]
    async fn retiring_a_device_interrupts_tcp_and_udp_and_rejects_stale_sockets() {
        for congestion in [None, Some(TcpCongestion::Cubic)] {
            let (device, mut output) = Device::open(&config(1), congestion).unwrap();
            let target = "10.5.0.2:443".parse().unwrap();
            let socket = device.bind_udp(target).await.unwrap();
            let pending = tokio::spawn({
                let device = device.clone();
                async move { device.connect_tcp(target).await }
            });
            let syn = packet(&mut output).await;
            assert_eq!(syn[9], 6);
            assert_eq!(syn[33] & 2, 2);
            let mut buf = [0; 1];
            let mut recv = socket.recv_from(&mut buf);
            assert!(futures_util::poll!(&mut recv).is_pending());
            device.close();
            device.close();
            assert_eq!(
                timeout(TIMEOUT, pending)
                    .await
                    .unwrap()
                    .unwrap()
                    .err()
                    .unwrap()
                    .kind(),
                io::ErrorKind::NotConnected
            );
            assert_eq!(
                timeout(TIMEOUT, recv).await.unwrap().unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
            assert_eq!(
                socket
                    .send_to(b"stale", target)
                    .await
                    .unwrap_err()
                    .to_string(),
                "ZeroTier stack changed while packet connection was active"
            );
            assert!(device.update(&config(1)).is_err());
            assert!(device.input(syn).is_err());
            assert!(device.bind_udp(target).await.is_err());
        }
    }

    #[tokio::test]
    async fn retired_stream_wakes_both_blocked_halves() {
        let (stream, _peer) = tokio::io::duplex(1);
        let stopped = CancellationToken::new();
        let stream = Stream {
            io: Box::new(stream),
            read_closed: Box::pin(stopped.clone().cancelled_owned()),
            write_closed: Box::pin(stopped.clone().cancelled_owned()),
        };
        let (mut read, mut write) = tokio::io::split(stream);
        write.write_all(b"x").await.unwrap();
        let mut read = Box::pin(read.read_u8());
        let mut write = Box::pin(write.write_all(b"y"));
        assert!(futures_util::poll!(&mut read).is_pending());
        assert!(futures_util::poll!(&mut write).is_pending());
        stopped.cancel();
        let (r, w) = tokio::join!(read, write);
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::NotConnected);
        assert_eq!(w.unwrap_err().kind(), io::ErrorKind::NotConnected);
    }
    #[tokio::test]
    async fn two_assigned_prefixes_keep_both_local_ipv4_addresses() {
        let mut multi = config(1);
        multi.link.assigned.push("10.20.0.1/24".parse().unwrap());
        let (device, mut output) = Device::open(&multi, None).unwrap();
        let socket = device
            .bind_udp("10.5.0.2:53".parse().unwrap())
            .await
            .unwrap();
        for subnet in [5, 20] {
            let peer = format!("10.{subnet}.0.2:53").parse().unwrap();
            socket.send_to(b"test", peer).await.unwrap();
            let ip = packet(&mut output).await;
            assert_eq!(&ip[12..16], &[10, subnet, 0, 1]);
            assert_eq!(&ip[16..20], &[10, subnet, 0, 2]);
        }
    }
    #[tokio::test]
    async fn controller_dns_queries_and_replies_use_the_virtual_device() {
        use mahoro_dns::resolver::IpFamily;
        let (device, mut from_client) =
            Device::open(&config(1), Some(TcpCongestion::Cubic)).unwrap();
        let (server, mut from_server) =
            Device::open(&config(2), Some(TcpCongestion::Cubic)).unwrap();
        let source = "10.5.0.1:9".parse().unwrap();
        let listener = server.bind_udp(source).await.unwrap();
        let other = server.bind_udp(source).await.unwrap();
        listener.send_to(b"seed", source).await.unwrap();
        let port = source_port(&packet(&mut from_server).await);
        let nameservers = [NameServer::parse(&format!("10.5.0.2:{port}")).unwrap()];
        let resolver = device.resolver(&nameservers, false, TIMEOUT).unwrap();
        assert!(nameservers[0].tag.is_none());
        assert!(
            resolver
                .resolve_real_ip_family("device.test", IpFamily::V6)
                .await
                .is_err()
        );
        assert!(from_client.try_recv().is_err());
        let query = tokio::spawn(async move {
            resolver
                .resolve_real_ip_family("device.test", IpFamily::V4)
                .await
        });
        server.input(packet(&mut from_client).await).unwrap();
        let mut request = [0; 512];
        let (size, origin) = timeout(TIMEOUT, listener.recv_from(&mut request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(origin.ip().to_string(), "10.5.0.1");
        let question = b"\x06device\x04test\x00\x00\x01\x00\x01";
        assert!(size >= 12 + question.len());
        assert_eq!(
            request[12..12 + question.len()].to_ascii_lowercase(),
            question
        );
        let mut answer = request[..12 + question.len()].to_vec();
        answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 5, 0, 3]);
        // A response from a different local port must be ignored.
        other.send_to(&answer, origin).await.unwrap();
        device.input(packet(&mut from_server).await).unwrap();
        *answer.last_mut().unwrap() = 42;
        listener.send_to(&answer, origin).await.unwrap();
        device.input(packet(&mut from_server).await).unwrap();
        let result = timeout(TIMEOUT, query).await.unwrap().unwrap().unwrap();
        assert_eq!(result.ips, ["10.5.0.42".parse::<IpAddr>().unwrap()]);
        device.close();
        assert!(device.resolver(&nameservers, false, TIMEOUT).is_err());
    }

    #[tokio::test]
    async fn dns_tcp_and_udp_use_the_same_destination_policy_and_release_the_device() {
        let (device, mut output) = Device::open(&config(1), None).unwrap();
        let route = DnsRoute {
            device: Arc::downgrade(&device),
            bootstrap: Arc::new(DnsResolver::new(ResolverConfig::default())),
        };
        let expected = "destination 10.19.0.1 is outside ZeroTier managed routes";
        let target = "10.19.0.1:53".parse().unwrap();
        let tcp = route.connect("outbound", "10.19.0.1", 53, None).await;
        let udp = route.connect_datagram("outbound", "", target).await;
        assert_eq!(tcp.err().unwrap().to_string(), expected);
        assert_eq!(udp.err().unwrap().to_string(), expected);
        assert!(output.try_recv().is_err());
        let connection = route
            .connect_datagram("outbound", "", "10.5.0.2:53".parse().unwrap())
            .await
            .unwrap();
        drop(device);
        assert!(route.device.upgrade().is_none());
        assert!(connection.send(b"retired").await.is_err());
    }
}
