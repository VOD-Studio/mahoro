#![cfg(feature = "embed")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hickory_proto::op::{Message, OpCode};
use hickory_proto::rr::{RData, Record, RecordType};
use mahoro_dns::hosts::HostsTable;
use mahoro_dns::resolver::{
    DnsResolver, NameServer, QueryInitiator, ResolverConfig, forwarding_request, isolated_request,
    with_query_initiator,
};
use mahoro_dns::upstream::{DnsDatagram, DnsIo, DnsStream, UpstreamRouter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(2);
const HOST: &str = "pending.example";
const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 37);

fn config(server: &TcpListener, scheme: &str) -> ResolverConfig {
    let addr = server.local_addr().unwrap();
    ResolverConfig {
        nameservers: vec![NameServer::parse(&format!("{scheme}://{addr}")).unwrap()],
        hosts: Arc::new(HostsTable::new(false)),
        timeout: Duration::from_secs(30),
        ..Default::default()
    }
}

async fn during<T>(query: impl Future, signal: impl Future<Output = T>) -> T {
    tokio::select! {
        biased;
        _ = query => panic!("query completed before server released it"),
        value = timeout(LIMIT, signal) => value.unwrap(),
    }
}

async fn accept(server: &TcpListener) -> (TcpStream, Message) {
    let (mut socket, _) = server.accept().await.unwrap();
    let mut bytes = vec![0; usize::from(socket.read_u16().await.unwrap())];
    socket.read_exact(&mut bytes).await.unwrap();
    (socket, Message::from_vec(&bytes).unwrap())
}

fn response(query: &Message) -> Vec<u8> {
    let mut reply = Message::response(query.metadata.id, OpCode::Query);
    let question = &query.queries[0];
    reply.add_query(question.clone());
    reply.add_answer(Record::from_rdata(
        question.name().clone(),
        60,
        RData::A(ANSWER.into()),
    ));
    reply.to_vec().unwrap()
}

async fn reply(socket: &mut TcpStream, query: &Message) {
    let wire = response(query);
    socket.write_u16(wire.len() as u16).await.unwrap();
    socket.write_all(&wire).await.unwrap();
}

async fn closed(mut socket: TcpStream) {
    let size = timeout(LIMIT, socket.read(&mut [0]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(size, 0);
}

#[tokio::test]
async fn cancelling_isolated_queries_does_not_cancel_or_join_the_ordinary_query() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver = DnsResolver::new(config(&server, "tcp"));
    let (tx, mut events) = tokio::sync::mpsc::unbounded_channel();
    resolver.set_query_observer(Some(Arc::new(move |event| {
        tx.send((event.initiator, event.cached)).unwrap();
    })));
    let mut ordinary = Box::pin(resolver.resolve_real_ip(HOST));
    let (mut shared, query) = during(&mut ordinary, accept(&server)).await;
    let mut first = Box::pin(isolated_request(resolver.resolve_real_ip(HOST)));
    let (one, _) = during(&mut first, accept(&server)).await;
    let second = isolated_request(forwarding_request(resolver.resolve_real_ip(HOST)));
    let (two, _) = during(second, accept(&server)).await;
    closed(two).await;
    drop(first);
    closed(one).await;
    reply(&mut shared, &query).await;
    assert_eq!(
        timeout(LIMIT, ordinary).await.unwrap().unwrap().ips,
        [ANSWER]
    );
    let lookup = with_query_initiator(QueryInitiator::Rule, resolver.resolve_real_ip(HOST));
    assert!(
        timeout(LIMIT, isolated_request(lookup))
            .await
            .unwrap()
            .unwrap()
            .from_cache
    );
    assert_eq!(events.try_recv().unwrap(), (QueryInitiator::Other, false));
    assert_eq!(events.try_recv().unwrap(), (QueryInitiator::Rule, true));
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn business_singleflight_lives_only_as_long_as_its_waiters() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver = DnsResolver::new(config(&server, "tcp"));
    let lookup = || Box::pin(forwarding_request(resolver.resolve_real_ip(HOST)));
    for complete in [false, true] {
        let mut first = lookup();
        let (mut upstream, query) = during(&mut first, accept(&server)).await;
        let mut second = lookup();
        during(&mut second, std::future::ready(())).await;
        drop(first);
        if complete {
            reply(&mut upstream, &query).await;
            let result = timeout(LIMIT, second).await.unwrap().unwrap();
            assert_eq!(result.ips, [ANSWER]);
            assert!(!result.from_cache);
            assert!(
                timeout(LIMIT, resolver.resolve_real_ip(HOST))
                    .await
                    .unwrap()
                    .unwrap()
                    .from_cache
            );
        } else {
            drop(second);
        }
        closed(upstream).await;
    }
}

#[tokio::test]
async fn dropping_the_dial_stops_every_bootstrap_family_and_racing_upstream() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config(&server, "tcp");
    cfg.default_nameservers = vec![cfg.nameservers[0].clone(); 2];
    cfg.nameservers = vec![NameServer::parse("tcp://upstream.example:53").unwrap()];
    cfg.bootstrap_ipv6 = true;
    let resolver = DnsResolver::new(cfg);
    for isolated in [true, false] {
        let query = async {
            let lookup = resolver.resolve_real_ip(HOST);
            if isolated {
                isolated_request(lookup).await
            } else {
                forwarding_request(lookup).await
            }
        };
        let sockets = during(query, async {
            let mut sockets = Vec::new();
            let mut v4 = 0;
            for _ in 0..4 {
                let (socket, query) = accept(&server).await;
                let question = &query.queries[0];
                assert_eq!(question.name().to_ascii(), "upstream.example.");
                match question.query_type() {
                    RecordType::A => v4 += 1,
                    RecordType::AAAA => (),
                    other => panic!("unexpected bootstrap lookup {other}"),
                }
                sockets.push(socket);
            }
            assert_eq!(v4, 2);
            sockets
        })
        .await;
        for socket in sockets {
            closed(socket).await;
        }
    }
}

async fn http_request(socket: &mut TcpStream) -> Message {
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        data.push(socket.read_u8().await.unwrap());
    }
    let line = std::str::from_utf8(&data).unwrap();
    let value = line
        .split_once("?dns=")
        .unwrap()
        .1
        .split_once(' ')
        .unwrap()
        .0;
    Message::from_vec(&URL_SAFE_NO_PAD.decode(value).unwrap()).unwrap()
}

async fn http_reply(socket: &mut TcpStream) {
    let wire = response(&http_request(socket).await);
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        wire.len()
    );
    socket.write_all(headers.as_bytes()).await.unwrap();
    socket.write_all(&wire).await.unwrap();
}

#[tokio::test]
async fn isolated_doh_uses_a_private_connection_and_leaves_the_shared_pool_usable() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver = DnsResolver::new(config(&server, "http"));
    let (ordinary, mut pooled) = timeout(LIMIT, async {
        tokio::join!(resolver.resolve_real_ip("warm.example"), async {
            let (mut socket, _) = server.accept().await.unwrap();
            http_reply(&mut socket).await;
            socket
        })
    })
    .await
    .unwrap();
    assert_eq!(ordinary.unwrap().ips, [ANSWER]);
    let (isolated, completed) = timeout(LIMIT, async {
        tokio::join!(isolated_request(resolver.resolve_real_ip(HOST)), async {
            let (mut socket, _) = server.accept().await.unwrap();
            http_reply(&mut socket).await;
            socket
        })
    })
    .await
    .unwrap();
    assert_eq!(isolated.unwrap().ips, [ANSWER]);
    closed(completed).await;
    let private = during(isolated_request(resolver.resolve_real_ip(HOST)), async {
        let (mut socket, _) = server.accept().await.unwrap();
        assert_eq!(
            http_request(&mut socket).await.queries[0].name().to_ascii(),
            "pending.example."
        );
        socket
    })
    .await;
    closed(private).await;
    let (business, ()) = timeout(LIMIT, async {
        tokio::join!(
            forwarding_request(resolver.resolve_real_ip(HOST)),
            http_reply(&mut pooled)
        )
    })
    .await
    .unwrap();
    assert_eq!(business.unwrap().ips, [ANSWER]);
}

#[derive(Debug)]
struct Route(mpsc::UnboundedSender<()>);

struct Socket {
    udp: UdpSocket,
    released: mpsc::UnboundedSender<()>,
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = self.released.send(());
    }
}

impl DnsDatagram for Socket {
    fn peer(&self) -> SocketAddr {
        self.udp.peer_addr().unwrap()
    }

    fn send<'a>(&'a self, packet: &'a [u8]) -> DnsIo<'a, ()> {
        Box::pin(async move { self.udp.send(packet).await.map(|_| ()) })
    }

    fn recv<'a>(&'a self, packet: &'a mut [u8]) -> DnsIo<'a, usize> {
        Box::pin(self.udp.recv(packet))
    }
}

impl UpstreamRouter for Route {
    fn connect<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: u16,
        _: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>> {
        panic!("QUIC must not fall back to TCP")
    }

    fn connect_datagram<'a>(
        &'a self,
        route: &'a str,
        _: &'a str,
        addr: SocketAddr,
    ) -> DnsIo<'a, Box<dyn DnsDatagram>> {
        assert_eq!(route, "routed");
        Box::pin(async move {
            let udp = UdpSocket::bind("127.0.0.1:0").await?;
            udp.connect(addr).await?;
            Ok(Box::new(Socket {
                udp,
                released: self.0.clone(),
            }) as Box<dyn DnsDatagram>)
        })
    }
}

#[tokio::test]
async fn cancelling_quic_handshake_releases_the_routed_socket() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    for uri in [
        format!("quic://{addr}#routed"),
        format!("https://{addr}/dns-query#routed&h3=true"),
    ] {
        let resolver = DnsResolver::new(ResolverConfig {
            nameservers: vec![NameServer::parse(&uri).unwrap()],
            hosts: Arc::new(HostsTable::new(false)),
            timeout: Duration::from_secs(30),
            ..Default::default()
        });
        let (tx, mut released) = mpsc::unbounded_channel();
        resolver.set_upstream_router(Arc::new(Route(tx)));
        let mut buf = [0; 2048];
        let (size, _) = during(
            isolated_request(resolver.resolve_real_ip(HOST)),
            server.recv_from(&mut buf),
        )
        .await
        .unwrap();
        assert!(size >= 1200);
        assert_eq!(timeout(LIMIT, released.recv()).await.unwrap(), Some(()));
    }
}
