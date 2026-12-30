//! Routes daemon-owned streams and datagrams through the active tunnel.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures_util::FutureExt;
use futures_util::future::{AbortHandle, abortable};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_common::notes::{Store, UdpDrop};
use mahoro_dns::resolver::DnsResolver;
#[cfg(feature = "embed")]
use mahoro_dns::resolver::isolated_request;
#[cfg(feature = "embed")]
use mahoro_outbound::adapter::{BoxedStream, DatagramSocket, ProxyType};
use mahoro_transport::socks5::SocksAddr;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
#[cfg(feature = "embed")]
use tokio_util::sync::CancellationToken;

use crate::config::split_tunnel_address;
#[cfg(feature = "embed")]
use crate::dial_retry::DialRetry;
use crate::tunnel::{ForwardingStatus, Tunnel};
use crate::udp::{UDP_QUEUE_CAPACITY, UdpPacket, UdpSessionLifetime, UdpWriteBack};
use crate::udp_dispatch::{UdpAssociationId, UdpDispatchKey, UdpDispatcher};

fn metadata(network: Network, host: &str, port: u16, proxy: &str) -> Metadata {
    let dst_ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    Metadata {
        network,
        inbound_type: InboundType::Inner,
        dst_ip,
        host: dst_ip.map_or_else(|| host.trim_end_matches('.').to_owned(), |_| String::new()),
        dst_port: port,
        process: "mihomo".to_owned(),
        special_proxy: proxy.to_owned(),
        skip_mitm: true,
        ..Default::default()
    }
}

#[cfg(feature = "embed")]
async fn cancellable<T>(
    cancel: &CancellationToken,
    dial: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(io::ErrorKind::Interrupted.into()),
        result = dial => {
            if cancel.is_cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            result
        }
    }
}

#[cfg(feature = "embed")]
async fn retry<T, F: Future<Output = io::Result<T>> + Send>(
    mut dial: impl FnMut() -> F,
) -> io::Result<T> {
    let mut retry = DialRetry::new();
    loop {
        if let Some(socket) = retry.attempt(dial(), |_| {}).await? {
            return Ok(socket);
        }
    }
}

#[cfg(feature = "embed")]
async fn route(
    tunnel: &Tunnel,
    mut target: Metadata,
) -> io::Result<(Metadata, crate::tunnel::MatchOutcome)> {
    if !target.valid() || target.dst_port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid inner destination",
        ));
    }
    if target
        .dst_ip
        .is_some_and(|ip| tunnel.resolver().is_unleased_fakeip(ip))
    {
        return Err(io::Error::other("fake DNS record missing"));
    }
    Tunnel::apply_dns_mapping(tunnel.resolver(), &mut target);
    let matched = tunnel.match_inbound(&mut target).await?;
    Ok((target, matched))
}

/// 按规则或指定代理直接拨号，不经业务暂停门禁。令牌只管连接阶段；成功后由调用方持有流。
#[cfg(feature = "embed")]
pub async fn dial_inner_tcp(
    tunnel: &Tunnel,
    host: &str,
    port: u16,
    proxy: &str,
    cancel: &CancellationToken,
) -> io::Result<BoxedStream> {
    cancellable(cancel, dial_tcp(tunnel, host, port, proxy)).await
}

#[cfg(feature = "embed")]
pub(crate) async fn dial_tcp(
    tunnel: &Tunnel,
    host: &str,
    port: u16,
    proxy: &str,
) -> io::Result<BoxedStream> {
    isolated_request(async {
        prepare_tcp(tunnel, host, port, proxy)
            .await?
            .open(None)
            .await
    })
    .await
}

/// 仅用于同一隧道内比较出口实例，不含节点名称或配置。
#[cfg(feature = "embed")]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct InnerNode {
    id: u128,
    pub direct: bool,
}

/// 已执行一次规则匹配，尚未拨号或登记连接。不能用于另一个目的地址。
#[cfg(feature = "embed")]
pub struct InnerTcpRoute<'a> {
    tunnel: &'a Tunnel,
    target: Metadata,
    hosts: Option<Box<Metadata>>,
    matched: crate::tunnel::MatchOutcome,
}

#[cfg(feature = "embed")]
async fn prepare_tcp<'a>(
    tunnel: &'a Tunnel,
    host: &str,
    port: u16,
    proxy: &str,
) -> io::Result<InnerTcpRoute<'a>> {
    let (mut target, matched) = route(tunnel, metadata(Network::Tcp, host, port, proxy)).await?;
    let hosts = tunnel.hosts_dial_target(&mut target).map(Box::new);
    Ok(InnerTcpRoute {
        tunnel,
        target,
        hosts,
        matched,
    })
}

#[cfg(feature = "embed")]
pub async fn prepare_inner_tcp<'a>(
    tunnel: &'a Tunnel,
    host: &str,
    port: u16,
    cancel: &CancellationToken,
) -> io::Result<InnerTcpRoute<'a>> {
    cancellable(
        cancel,
        isolated_request(prepare_tcp(tunnel, host, port, "")),
    )
    .await
}

#[cfg(feature = "embed")]
impl InnerTcpRoute<'_> {
    fn dial_target(&self) -> &Metadata {
        self.hosts.as_deref().unwrap_or(&self.target)
    }

    fn leaf(&self) -> Option<Arc<dyn mahoro_outbound::adapter::ProxyAdapter>> {
        let mut adapter = self.matched.adapter.clone();
        // 只为复用做有限展开，过深或循环的组仍由原拨号路径处理。
        for _ in 0..32 {
            match adapter.proxy_type() {
                ProxyType::Selector | ProxyType::UrlTest | ProxyType::Fallback => {
                    adapter = adapter.unwrap_member(self.dial_target())?;
                }
                ProxyType::Smart
                | ProxyType::LoadBalance
                | ProxyType::Relay
                | ProxyType::Reject
                | ProxyType::RejectDrop
                | ProxyType::Compatible
                | ProxyType::Pass
                | ProxyType::PassRule
                | ProxyType::Rematch
                | ProxyType::Dns => return None,
                _ => {
                    return (!adapter.id().is_nil() && adapter.dialer_proxy().is_none())
                        .then_some(adapter);
                }
            }
        }
        None
    }

    /// 动态分流或链式出站没有可在拨号前确认的唯一出口。
    #[must_use]
    pub fn node(&self) -> Option<InnerNode> {
        self.leaf().map(|adapter| InnerNode {
            id: adapter.id().as_u128(),
            direct: adapter.proxy_type() == ProxyType::Direct,
        })
    }

    /// 返回实际拨号目标，调用方据此排除已被映射回域名的 IP 探测。
    #[must_use]
    pub fn destination(&self) -> (&str, Option<IpAddr>) {
        let target = self.dial_target();
        (&target.host, target.dst_ip)
    }

    async fn open(self, expected: Option<InnerNode>) -> io::Result<BoxedStream> {
        let context = self.tunnel.dial_context();
        let dial = retry(|| {
            self.matched
                .adapter
                .dial_tracked(self.dial_target(), &context)
        })
        .await?;
        // 自动组可在拨号期间切换。只核对实际拨通的叶子，不绕过组的选择、失败记录或重试。
        if let Some(node) = expected
            && self.leaf().is_none_or(|leaf| {
                leaf.id().as_u128() != node.id
                    || dial.chain.first().is_none_or(|name| name != leaf.name())
                    || dial
                        .provider_chain
                        .first()
                        .is_some_and(|name| name != leaf.provider_name())
            })
        {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(self
            .tunnel
            .stats()
            .track_stream(dial, self.target, Some(self.matched)))
    }

    pub async fn dial(
        self,
        expected: Option<InnerNode>,
        cancel: &CancellationToken,
    ) -> io::Result<BoxedStream> {
        cancellable(cancel, isolated_request(self.open(expected))).await
    }
}

/// 取消覆盖规则解析和 UDP 建链。返回的地址已经过当前出站适配器解析，用于首次 send_to。
#[cfg(feature = "embed")]
pub async fn dial_inner_udp(
    tunnel: &Tunnel,
    host: &str,
    port: u16,
    proxy: &str,
    cancel: &CancellationToken,
) -> io::Result<(Box<dyn DatagramSocket>, SocketAddr)> {
    cancellable(
        cancel,
        isolated_request(async {
            let (mut target, matched) =
                route(tunnel, metadata(Network::Udp, host, port, proxy)).await?;
            if !matched.adapter.support_udp() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "proxy does not support UDP",
                ));
            }
            let context = tunnel.dial_context();
            let hosts = tunnel.hosts_dial_target(&mut target);
            let dial_target = hosts.as_ref().unwrap_or(&target);
            let dial = retry(|| matched.adapter.dial_datagram(dial_target, &context)).await?;
            let peer = dial.destination;
            Ok((
                tunnel.stats().track_datagram(dial, target, Some(matched)),
                peer,
            ))
        }),
    )
    .await
}

/// Opens a routed stream whose relay ends when the HTTP transport releases it.
pub fn connect_tcp(tunnel: &Arc<Tunnel>, host: &str, port: u16, proxy: &str) -> ScopedTcpStream {
    spawn_scoped(tunnel, metadata(Network::Tcp, host, port, proxy))
}

/// Opens an in-memory stream for a daemon-owned `host:port` destination.
pub fn connect_tcp_address(
    tunnel: &Arc<Tunnel>,
    address: &str,
    proxy: &str,
) -> io::Result<DuplexStream> {
    Ok(relay_tcp(tunnel, tcp_address_metadata(address, proxy)?))
}

/// Routes an internal TCP connection that closes when the returned stream is dropped.
pub fn connect_tcp_address_scoped(
    tunnel: &Arc<Tunnel>,
    address: &str,
    proxy: &str,
) -> io::Result<ScopedTcpStream> {
    Ok(spawn_scoped(tunnel, tcp_address_metadata(address, proxy)?))
}

fn spawn_scoped(tunnel: &Arc<Tunnel>, metadata: Metadata) -> ScopedTcpStream {
    let (stream, relay) = scoped_tcp_relay(tunnel.clone(), metadata);
    tokio::spawn(relay);
    stream
}

/// The caller drives the relay in its own executor. Dropping the client cancels
/// both directions, even if the remote peer never answers a half-close.
pub fn scoped_tcp_relay(
    tunnel: Arc<Tunnel>,
    metadata: Metadata,
) -> (ScopedTcpStream, impl Future<Output = ()>) {
    let (stream, relay) = tcp_relay(tunnel, metadata);
    let (relay, abort) = abortable(relay);
    let client = ScopedTcpStream {
        stream,
        abort: Some(abort),
    };
    (client, relay.map(drop))
}

pub struct ScopedTcpStream {
    stream: DuplexStream,
    abort: Option<AbortHandle>,
}

impl Drop for ScopedTcpStream {
    fn drop(&mut self) {
        if let Some(abort) = &self.abort {
            abort.abort();
        }
    }
}

impl ScopedTcpStream {
    /// Allows the routed connection to drain buffered bytes after a protocol handoff.
    pub fn finish_forwarding(&mut self) {
        self.abort = None;
    }
}

impl AsyncRead for ScopedTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ScopedTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

fn tcp_address_metadata(address: &str, proxy: &str) -> io::Result<Metadata> {
    let (host, port) = split_tunnel_address(address).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid internal TCP destination",
        )
    })?;
    Ok(metadata(
        Network::Tcp,
        host,
        port.parse().unwrap_or_default(),
        proxy,
    ))
}

/// Routes one end of a pipe with metadata supplied by the caller.
pub fn relay_tcp(tunnel: &Arc<Tunnel>, metadata: Metadata) -> DuplexStream {
    let (client, relay) = tcp_relay(tunnel.clone(), metadata);
    tokio::spawn(relay);
    client
}

fn tcp_relay(tunnel: Arc<Tunnel>, metadata: Metadata) -> (DuplexStream, impl Future<Output = ()>) {
    let (client, inbound) = tokio::io::duplex(32 * 1024);
    #[cfg(feature = "embed")]
    let generation = tunnel.admit_forwarding(metadata.inbound_type);
    let relay = async move {
        let work = tunnel.handle_tcp(inbound, metadata);
        #[cfg(feature = "embed")]
        if let Some(generation) = generation {
            let _ = generation.run(work).await;
        }
        #[cfg(not(feature = "embed"))]
        let _ = work.await;
    };
    (client, relay)
}

pub struct DatagramSender<R> {
    packets: mpsc::Sender<UdpPacket<R>>,
    resolver: Arc<DnsResolver>,
    dispatcher: Arc<UdpDispatcher>,
    forwarding: Arc<ForwardingStatus>,
    notes: Option<Arc<Store>>,
    key: UdpDispatchKey,
}

impl<R: Send + 'static> DatagramSender<R> {
    /// Enqueues an outbound datagram. A full queue drops the datagram, like a UDP socket.
    pub fn send(&self, target: &SocksAddr, payload: Vec<u8>, reply: R) -> io::Result<()> {
        if matches!(target, SocksAddr::Domain(domain, _) if domain.len() > u8::MAX as usize) {
            UdpDrop::InvalidTarget.record(self.notes.as_ref());
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid UDP target address",
            ));
        }
        if self.packets.is_closed() {
            UdpDrop::SessionClosed.record(self.notes.as_ref());
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let admitted = self.dispatcher.dispatch(self.key, || {
            let notes = self.notes.clone();
            let packets = self.packets.clone();
            let forwarding = self.forwarding.clone();
            let packet = UdpPacket {
                target: target
                    .routing_address()
                    .map_or_else(|| target.clone(), SocksAddr::from_socket_addr),
                payload,
                reply,
                resolver: self.resolver.clone(),
            };
            move || {
                if !forwarding.allows(InboundType::Inner) {
                    UdpDrop::AdmissionRejected.record(notes.as_ref());
                } else if let Err(error) = packets.try_send(packet) {
                    match error {
                        mpsc::error::TrySendError::Full(_) => UdpDrop::SessionFull,
                        mpsc::error::TrySendError::Closed(_) => UdpDrop::SessionClosed,
                    }
                    .record(notes.as_ref());
                }
            }
        });
        if !admitted {
            UdpDrop::DispatchRejected.record(self.notes.as_ref());
        }
        Ok(())
    }
}

pub struct DatagramReceiver<R> {
    replies: mpsc::Receiver<(R, SocketAddr, Vec<u8>)>,
    worker: JoinHandle<()>,
}

impl<R> DatagramReceiver<R> {
    pub async fn recv(&mut self) -> Option<(R, SocketAddr, Vec<u8>)> {
        self.replies.recv().await
    }
}

impl<R> Drop for DatagramReceiver<R> {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

/// Opens an internal datagram pipe. Each packet can start a fresh routed association.
pub fn connect_udp<R: Clone + Send + 'static>(
    tunnel: &Arc<Tunnel>,
    proxy: &str,
    on_upload: fn(&R),
) -> (DatagramSender<R>, DatagramReceiver<R>) {
    let (packets, mut inbound) = mpsc::channel::<UdpPacket<R>>(UDP_QUEUE_CAPACITY);
    let (write_back, replies) = mpsc::channel(UDP_QUEUE_CAPACITY);
    let resolver = tunnel.resolver().clone();
    let dispatcher = tunnel.udp_dispatcher().clone();
    let forwarding = tunnel.shared_forwarding_status();
    let notes = tunnel.notes().cloned();
    let tunnel = tunnel.clone();
    let proxy = proxy.to_owned();
    let worker = tokio::spawn(async move {
        while let Some(first) = inbound.recv().await {
            let metadata = match &first.target {
                SocksAddr::Domain(host, port) => metadata(Network::Udp, host, *port, &proxy),
                address => {
                    let address = address.to_socket_addr().expect("IP UDP target");
                    Metadata {
                        dst_ip: Some(address.ip().to_canonical()),
                        ..metadata(Network::Udp, "", address.port(), &proxy)
                    }
                }
            };
            let _ = tunnel
                .handle_udp_borrowed(
                    metadata,
                    first,
                    &mut inbound,
                    UdpSessionLifetime::Ingress,
                    on_upload,
                    |reply, source, data| {
                        let result = match write_back.try_send((reply, source, data.into_owned())) {
                            Ok(()) => Ok(UdpWriteBack::Accepted),
                            Err(mpsc::error::TrySendError::Full(_)) => Ok(UdpWriteBack::QueueFull),
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                Err(io::ErrorKind::BrokenPipe.into())
                            }
                        };
                        std::future::ready(result)
                    },
                )
                .await;
        }
    });
    (
        DatagramSender {
            packets,
            resolver,
            dispatcher,
            forwarding,
            notes,
            key: UdpDispatchKey::Association(UdpAssociationId::new()),
        },
        DatagramReceiver { replies, worker },
    )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::time::timeout;

    use super::*;
    use crate::config::RawConfig;

    #[tokio::test]
    async fn dropping_a_routed_http_stream_retires_the_tracker_without_a_peer_fin() {
        let tunnel = Tunnel::from_raw_config(
            &RawConfig {
                rules: vec!["MATCH,DIRECT".into()],
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        timeout(Duration::from_secs(3), async {
            let mut client = connect_tcp(&tunnel, "127.0.0.1", port, "");
            client.write_all(b"x").await.unwrap();
            let (mut peer, _) = server.accept().await.unwrap();
            assert_eq!(peer.read_u8().await.unwrap(), b'x');
            client.shutdown().await.unwrap();
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            peer.write_all(b"y").await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), b'y');
            assert_eq!(tunnel.stats().len(), 1);
            drop(client);
            while !tunnel.stats().is_empty() {
                tokio::task::yield_now().await;
            }
            drop(peer);
        })
        .await
        .expect("a held origin must not retain the discarded HTTP route");
    }

    #[tokio::test]
    async fn datagrams_share_a_route_and_return_their_reply_address() {
        let config = RawConfig {
            rules: vec!["PROCESS-NAME,mihomo,DIRECT".into(), "MATCH,REJECT".into()],
            ..Default::default()
        };
        let tunnel = Tunnel::from_raw_config(&config, None).expect("direct rules");
        let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (send, mut receive) = connect_udp(&tunnel, "", |_: &u8| {});
        let mut association = None;
        for (index, origin) in [(1, first), (2, second)] {
            let local = origin.local_addr().unwrap();
            send.send(&SocksAddr::from_socket_addr(local), vec![index], index)
                .unwrap();
            let mut buffer = [0; 1];
            let (len, peer) = timeout(Duration::from_secs(2), origin.recv_from(&mut buffer))
                .await
                .expect("tunnel forwarded the packet")
                .unwrap();
            if let Some(previous) = association.replace(peer) {
                assert_eq!(peer, previous);
            }
            assert_eq!((len, buffer), (1, [index]));
            origin.send_to(&[index + 16], peer).await.unwrap();
            assert_eq!(
                timeout(Duration::from_secs(2), receive.recv())
                    .await
                    .unwrap(),
                Some((index, local, vec![index + 16])),
            );
        }
        let first_id = tunnel.stats().snapshot().connections[0].id;
        assert!(tunnel.stats().close_connection(&first_id.to_string()));
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let local = peer.local_addr().unwrap();
        send.send(&SocksAddr::from_socket_addr(local), vec![3], 3)
            .unwrap();
        let mut buffer = [0; 1];
        let (len, remote) = timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((len, buffer), (1, [3]));
        peer.send_to(&[19], remote).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), receive.recv())
                .await
                .unwrap(),
            Some((3, local, vec![19])),
        );
        assert_ne!(tunnel.stats().snapshot().connections[0].id, first_id);
        drop(receive);
        timeout(Duration::from_secs(2), send.packets.closed())
            .await
            .expect("closing the read side shuts down the UDP worker");
    }
}
