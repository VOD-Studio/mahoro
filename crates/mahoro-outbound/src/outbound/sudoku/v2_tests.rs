use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

use indexmap::IndexMap;
use mahoro_common::metadata::Network;
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_net::dialer::Dialer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::*;
use crate::adapter::ProxyDialer;
use crate::outbound::parse_proxy;

const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const DEADLINE: Duration = Duration::from_secs(5);

struct Fixture {
    server: Arc<tsudoku::Server>,
    key: String,
}

impl Fixture {
    fn new() -> Self {
        let (private, _) = tsudoku::session::generate_key().unwrap();
        let (key, _) = tsudoku::session::generate_key().unwrap();
        let user = tsudoku::User {
            credential: tsudoku::session::credential(&key).unwrap(),
            name: "fixture".into(),
        };
        let server = Arc::new(tsudoku::Server::new(&private, &[user], 0.0).unwrap());
        Self { server, key }
    }

    fn proxy(
        &self,
        peer: SocketAddr,
        mode: &str,
        routed: bool,
        masked: bool,
    ) -> Arc<dyn ProxyAdapter> {
        let text = |s: &str| DynValue::String(s.to_owned());
        let mut config = IndexMap::from([
            ("name".into(), text("sudoku")),
            ("type".into(), text("sudoku")),
            ("server".into(), text(&peer.ip().to_string())),
            ("port".into(), DynValue::Int(peer.port().into())),
            ("conns".into(), DynValue::Int(1)),
            ("server-key".into(), text(self.server.server_public_key())),
            ("key".into(), text(&self.key)),
        ]);
        if !mode.is_empty() {
            config.insert("udp-mode".into(), text(mode));
        }
        if routed {
            config.insert("dialer-proxy".into(), text("front"));
        }
        if masked {
            config.insert("httpmask".into(), DynValue::Map(IndexMap::new()));
        }
        parse_proxy(&config).unwrap()
    }

    async fn native(&self) -> SocketAddr {
        let udp = UdpSocket::bind(LOOPBACK).await.unwrap();
        let addr = udp.local_addr().unwrap();
        let server = self.server.clone();
        tokio::spawn(async move {
            server
                .serve_udp(udp, |accepted| async move {
                    match accepted {
                        tsudoku::QuicAccepted::Udp { datagrams, .. } => {
                            while let Ok(packet) = datagrams.read_datagram().await {
                                datagrams.write_datagram(&packet).unwrap();
                            }
                        }
                        tsudoku::QuicAccepted::Tcp {
                            mut stream, target, ..
                        } => {
                            assert_eq!(target, SocksAddr::Ipv4(Ipv4Addr::LOCALHOST, 443));
                            let (mut reader, mut writer) = tokio::io::split(&mut stream);
                            let _ = tokio::io::copy(&mut reader, &mut writer).await;
                        }
                    }
                })
                .await
                .unwrap();
        });
        addr
    }

    async fn stream(&self, masked: bool) -> SocketAddr {
        let listener = TcpListener::bind(LOOPBACK).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = self.server.clone();
        tokio::spawn(async move {
            let session = if masked {
                let http = tsudoku::httpht::Server::new(server.server_public_key(), None);
                let handler = http.handle();
                tokio::spawn(async move {
                    while let Ok((tcp, remote)) = listener.accept().await {
                        let handler = handler.clone();
                        tokio::spawn(async move { handler.serve_io(tcp, Some(remote)).await });
                    }
                });
                let (stream, _) = http.accept().await.unwrap();
                let tsudoku::AcceptedConn::Session { acceptor, .. } =
                    server.accept_stream(stream).await
                else {
                    panic!("HTTPMask handshake")
                };
                acceptor
            } else {
                let (stream, _) = listener.accept().await.unwrap();
                let tsudoku::AcceptedConn::Session { acceptor, .. } =
                    server.accept_stream(stream).await
                else {
                    panic!("stream handshake")
                };
                acceptor
            };
            let mut acceptor = session;
            while let Ok(stream) = acceptor.accept().await {
                assert_eq!(stream.kind(), tsudoku::KIND_DATAGRAM);
                while let Ok(packet) = stream.read_datagram().await {
                    stream.write_datagram(&packet).unwrap();
                }
            }
        });
        addr
    }
}

// The advertised UDP address is a trap. Only the named hop can reach the
// loopback server on its actual port. Each dial owns a distinct relay socket.
struct Front {
    advertised: SocketAddr,
    actual: Option<SocketAddr>,
    udp: AtomicUsize,
    tcp: AtomicUsize,
    released: mpsc::UnboundedSender<()>,
}

impl Front {
    fn new(
        trap: &UdpSocket,
        actual: Option<SocketAddr>,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<()>) {
        let (released, rx) = mpsc::unbounded_channel();
        let front = Self {
            advertised: trap.local_addr().unwrap(),
            actual,
            udp: AtomicUsize::new(0),
            tcp: AtomicUsize::new(0),
            released,
        };
        (Arc::new(front), rx)
    }
}

impl ProxyDialer for Front {
    fn dial<'a>(
        &'a self,
        name: &'a str,
        metadata: Metadata,
        _: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            assert_eq!(name, "front");
            assert_eq!(metadata.dst_ip, Some(self.advertised.ip()));
            assert_eq!(metadata.dst_port, self.advertised.port());
            self.tcp.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(TcpStream::connect(self.actual.unwrap()).await?) as BoxedStream)
        })
    }

    fn dial_datagram<'a>(
        &'a self,
        name: &'a str,
        target: SocketAddr,
        _: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Box<dyn DatagramSocket>>> {
        Box::pin(async move {
            assert_eq!(name, "front");
            assert_eq!(target, self.advertised);
            self.udp.fetch_add(1, Ordering::Relaxed);
            let actual = self.actual.ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "front does not support UDP")
            })?;
            let socket = UdpSocket::bind(LOOPBACK).await?;
            socket.connect(actual).await?;
            Ok(Box::new(Relay {
                socket,
                target,
                released: self.released.clone(),
            }) as Box<dyn DatagramSocket>)
        })
    }
}

struct Relay {
    socket: UdpSocket,
    target: SocketAddr,
    released: mpsc::UnboundedSender<()>,
}

impl DatagramSocket for Relay {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        assert_eq!(target, self.target);
        Box::pin(self.socket.send(payload))
    }

    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(async move { Ok((self.socket.recv(buffer).await?, self.target)) })
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.released.send(());
    }
}

fn context() -> DialContext {
    DialContext::new(
        Arc::new(Dialer::default()),
        Arc::new(DnsResolver::new(ResolverConfig::default())),
    )
}

fn destination(network: Network) -> Metadata {
    Metadata {
        network,
        dst_ip: Some(Ipv4Addr::LOCALHOST.into()),
        dst_port: 443,
        ..Default::default()
    }
}

async fn udp_echo(proxy: &dyn ProxyAdapter, ctx: &DialContext) {
    let udp = proxy
        .dial_datagram(&destination(Network::Udp), ctx)
        .await
        .unwrap();
    let mut buf = [0; 2048];
    for (port, byte) in [(443, 1), (5353, 2)] {
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let packet = [byte; 1700];
        assert_eq!(
            udp.socket.send_to(&packet, target).await.unwrap(),
            packet.len()
        );
        let (size, reply) = udp.socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(reply, target);
        assert_eq!(&buf[..size], packet);
    }
}

async fn no_leak(trap: &UdpSocket, work: impl Future<Output = ()>) {
    let mut buf = [0];
    tokio::select! {
        biased;
        _ = trap.recv(&mut buf) => panic!("unexpected direct Sudoku UDP packet"),
        result = timeout(DEADLINE, work) => result.expect("Sudoku carrier deadline"),
    }
    assert_eq!(
        trap.try_recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn native_udp_and_forced_tcp_follow_the_front_and_release_it_on_redial() {
    let fixture = Fixture::new();
    let actual = fixture.native().await;
    let base = context();
    for mode in ["on", "force"] {
        let trap = UdpSocket::bind(LOOPBACK).await.unwrap();
        let proxy = fixture.proxy(trap.local_addr().unwrap(), mode, true, false);
        no_leak(&trap, async {
            let (first, mut released) = Front::new(&trap, Some(actual));
            let ctx = base.clone().with_proxy_dialer(first.clone());
            if mode == "force" {
                let mut stream = proxy
                    .dial_tcp(&destination(Network::Tcp), &ctx)
                    .await
                    .unwrap();
                stream.write_all(b"forced").await.unwrap();
                let mut buf = [0; 6];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"forced");
            }
            udp_echo(proxy.as_ref(), &ctx).await;
            assert_eq!(first.udp.load(Ordering::Relaxed), 1);
            assert_eq!(first.tcp.load(Ordering::Relaxed), 0);

            let (second, mut redial_released) = Front::new(&trap, Some(actual));
            let replacement = base.clone().with_proxy_dialer(second.clone());
            udp_echo(proxy.as_ref(), &replacement).await;
            assert_eq!(second.udp.load(Ordering::Relaxed), 1);
            assert_eq!(released.recv().await, Some(()));
            drop(proxy);
            assert_eq!(redial_released.recv().await, Some(()));
        })
        .await;
    }
}

#[tokio::test]
async fn unavailable_front_reports_udp_failure_without_direct_fallback() {
    let fixture = Fixture::new();
    let trap = UdpSocket::bind(LOOPBACK).await.unwrap();
    let (front, _) = Front::new(&trap, None);
    let ctx = context().with_proxy_dialer(front.clone());
    no_leak(&trap, async {
        let proxy = fixture.proxy(front.advertised, "", true, false);
        let err = proxy
            .dial_datagram(&destination(Network::Udp), &ctx)
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("front"));
        let proxy = fixture.proxy(front.advertised, "force", true, false);
        let err = proxy
            .dial_tcp(&destination(Network::Tcp), &ctx)
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert_eq!(front.udp.load(Ordering::Relaxed), 2);
    })
    .await;
}

#[tokio::test]
async fn direct_native_and_fronted_stream_modes_round_trip() {
    let fixture = Fixture::new();
    let direct = fixture.proxy(fixture.native().await, "", false, false);
    timeout(DEADLINE, udp_echo(direct.as_ref(), &context()))
        .await
        .unwrap();
    for (mode, masked) in [("off", false), ("on", true)] {
        let trap = UdpSocket::bind(LOOPBACK).await.unwrap();
        let (front, _) = Front::new(&trap, Some(fixture.stream(masked).await));
        let proxy = fixture.proxy(front.advertised, mode, true, masked);
        let ctx = context().with_proxy_dialer(front.clone());
        no_leak(&trap, udp_echo(proxy.as_ref(), &ctx)).await;
        assert_eq!(front.udp.load(Ordering::Relaxed), 0);
        assert!(front.tcp.load(Ordering::Relaxed) > 0);
    }
}
