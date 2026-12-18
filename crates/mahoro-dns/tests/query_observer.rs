#![cfg(feature = "embed")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use mahoro_common::constant::DnsMode;
use mahoro_dns::fakeip::{DEFAULT_FAKEIP_RANGE_V4, DEFAULT_FAKEIP_RANGE_V6, FakeIpPool};
use mahoro_dns::fallback::DnsFallback;
use mahoro_dns::hosts::HostsTable;
use mahoro_dns::resolver::{
    DnsResolver, IpFamily, NameServer, QueryInitiator, ResolverConfig, with_query_initiator,
};
use mahoro_dns::server::relay_dns_packet;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 42);
const IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 42);

async fn receive(socket: &UdpSocket) -> (Message, SocketAddr) {
    let mut buf = [0; 1024];
    let (count, peer) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    (Message::from_vec(&buf[..count]).unwrap(), peer)
}

async fn send(socket: &UdpSocket, query: Message, peer: SocketAddr, code: ResponseCode) {
    let mut response = Message::response(query.metadata.id, OpCode::Query);
    response.metadata.response_code = code;
    let question = &query.queries[0];
    response.add_query(question.clone());
    if code == ResponseCode::NoError {
        let data = match question.query_type() {
            RecordType::AAAA => RData::AAAA(IPV6.into()),
            _ => RData::A(IPV4.into()),
        };
        response.add_answer(Record::from_rdata(question.name().clone(), 60, data));
    }
    socket
        .send_to(&response.to_vec().unwrap(), peer)
        .await
        .unwrap();
}

async fn upstream(code: ResponseCode) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (query, peer) = receive(&socket).await;
            send(&socket, query, peer, code).await;
        }
    });
    addr
}

fn server(addr: SocketAddr) -> NameServer {
    NameServer::parse(&format!("udp://{addr}#private-route")).unwrap()
}

fn config(addr: SocketAddr) -> ResolverConfig {
    ResolverConfig {
        nameservers: vec![server(addr)],
        hosts: Arc::new(HostsTable::new(false)),
        timeout: Duration::from_secs(1),
        ..Default::default()
    }
}

fn request(host: &str, kind: RecordType) -> Message {
    let mut query = Message::query();
    query.metadata.id = 123;
    query.add_query(Query::query(Name::from_ascii(host).unwrap(), kind));
    query
}

struct Event {
    initiator: QueryInitiator,
    query: Query,
    response: Option<Message>,
    upstream: Option<String>,
    cached: bool,
    error: Option<&'static str>,
}

fn observe(resolver: &DnsResolver) -> UnboundedReceiver<Event> {
    let (sender, events) = unbounded_channel();
    let before = SystemTime::now();
    let timer = std::time::Instant::now();
    resolver.set_query_observer(Some(Arc::new(move |event| {
        assert!(event.start >= before && event.start <= SystemTime::now());
        assert!(event.elapsed <= timer.elapsed());
        sender
            .send(Event {
                initiator: event.initiator,
                query: event.question.clone(),
                response: event.message.cloned(),
                upstream: event.upstream.map(str::to_owned),
                cached: event.cached,
                error: event.error,
            })
            .unwrap();
    })));
    events
}

#[tokio::test]
async fn one_event_per_wire_question_preserves_winner_across_cache_and_initiators() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let winner = upstream(ResponseCode::NoError).await;
    let mut cfg = config(winner);
    cfg.nameservers
        .insert(0, server(silent.local_addr().unwrap()));
    let resolver = DnsResolver::new(cfg);
    let mut events = observe(&resolver);
    let query = request("winner.example.", RecordType::A);
    let wire = relay_dns_packet(&resolver, &query.to_vec().unwrap())
        .await
        .unwrap();
    let reply = Message::from_vec(&wire).unwrap();
    let app = events.try_recv().unwrap();
    assert_eq!(app.initiator, QueryInitiator::App);
    assert_eq!(app.query, query.queries[0]);
    assert_eq!(app.upstream, Some(format!("udp://{winner}")));
    assert!(!app.cached && app.error.is_none());
    let response = app.response.unwrap();
    assert_eq!(response.metadata.id, 123);
    assert_eq!(response.answers, reply.answers);
    assert_eq!(response.answers[0].data, RData::A(IPV4.into()));
    for initiator in [
        QueryInitiator::Rule,
        QueryInitiator::Direct,
        QueryInitiator::Proxy,
        QueryInitiator::Other,
    ] {
        let result = if initiator == QueryInitiator::Proxy {
            resolver
                .resolve_proxy_host("winner.example", Some(IpFamily::V4))
                .await
        } else if initiator == QueryInitiator::Other {
            resolver.resolve_real_ip("winner.example").await
        } else {
            with_query_initiator(initiator, resolver.resolve_real_ip("winner.example")).await
        };
        assert!(result.unwrap().from_cache);
        let hit = events.try_recv().unwrap();
        assert_eq!(hit.initiator, initiator);
        assert_eq!(hit.upstream, app.upstream);
        assert!(hit.cached && hit.error.is_none());
    }
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn fallback_children_and_bootstrap_keep_independent_cache_origins() {
    let first = upstream(ResponseCode::ServFail).await;
    let second = upstream(ResponseCode::NoError).await;
    let child = upstream(ResponseCode::NoError).await;
    let mut cfg = config(first);
    cfg.fallback = Arc::new(DnsFallback {
        nameservers: vec![server(second)],
        ..Default::default()
    });
    cfg.default_nameservers = vec![server(child)];
    let resolver = DnsResolver::new(cfg)
        .with_direct(vec![server(child)], false)
        .with_proxy_server(vec![server(child)], Default::default());
    let mut events = observe(&resolver);
    for (flush, cached) in [(false, false), (false, true), (true, false)] {
        if flush {
            resolver.flush_cache();
        } else if cached {
            resolver.reset_connections();
        }
        let host = "shared.example";
        resolver.resolve_real_ip(host).await.unwrap();
        resolver
            .direct()
            .unwrap()
            .resolve_real_ip(host)
            .await
            .unwrap();
        resolver.resolve_proxy_host(host, None).await.unwrap();
        assert_eq!(resolver.bootstrap_addr(host, 80).await.unwrap().ip(), IPV4);
        for (initiator, addr) in [
            (QueryInitiator::Other, second),
            (QueryInitiator::Direct, child),
            (QueryInitiator::Proxy, child),
            (QueryInitiator::Other, child),
        ] {
            let event = events.try_recv().unwrap();
            assert_eq!(event.initiator, initiator);
            assert_eq!(event.upstream, Some(format!("udp://{addr}")));
            assert_eq!(event.cached, cached);
        }
    }
    resolver.direct().unwrap().set_query_observer(None);
    resolver.resolve_real_ip("shared.example").await.unwrap();
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn coalesced_failures_do_not_expose_credentials_or_emit_retry_events() {
    let resolver = DnsResolver::new(config(upstream(ResponseCode::ServFail).await));
    let mut events = observe(&resolver);
    let query = request("failed.example.", RecordType::A);
    let (app, direct) = tokio::join!(biased; resolver.exchange(&query), with_query_initiator(QueryInitiator::Direct, resolver.resolve_real_ip("failed.example")));
    assert!(app.is_err() && direct.is_err());
    let one = events.try_recv().unwrap();
    let two = events.try_recv().unwrap();
    assert_ne!(one.initiator, two.initiator);
    for event in [one, two] {
        assert_eq!(event.error, Some("SERVFAIL"));
        assert!(!event.cached && event.upstream.is_none() && event.response.is_none());
    }
    assert!(events.try_recv().is_err());
    let resolver = DnsResolver::new(ResolverConfig {
        nameservers: vec![
            NameServer::parse("https://user:secret@127.0.0.1:99999/private-token#tag").unwrap(),
        ],
        ..Default::default()
    });
    let mut events = observe(&resolver);
    assert!(resolver.exchange(&query).await.is_err());
    let failed = events.try_recv().unwrap();
    assert_eq!(failed.error, Some("invalid nameserver"));
    assert!(failed.upstream.is_none());
}

#[tokio::test]
async fn dropping_one_waiter_keeps_the_shared_exchange_and_only_notifies_the_survivor() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = DnsResolver::new(config(socket.local_addr().unwrap()));
    let mut events = observe(&resolver);
    let host = "cancel.example";
    let (query, peer) = tokio::select! {
        biased;
        _ = resolver.resolve_ip(host) => panic!("upstream has not replied"),
        datagram = receive(&socket) => datagram,
    };
    let (other, ()) = tokio::join!(
        biased;
        resolver.resolve_proxy_host(host, None),
        send(&socket, query, peer, ResponseCode::NoError)
    );
    assert_eq!(other.unwrap().ips, [IPV4]);
    let event = events.try_recv().unwrap();
    assert_eq!(event.initiator, QueryInitiator::Proxy);
    assert!(!event.cached && event.error.is_none());
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn replacing_observer_during_network_wait_retires_only_old_query_events() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let resolver = Arc::new(DnsResolver::new(config(addr)));
    let mut old = observe(&resolver);
    let pending = {
        let resolver = resolver.clone();
        tokio::spawn(async move { resolver.resolve_ip("retired.example").await })
    };
    let (query, peer) = receive(&socket).await;
    let mut current = observe(&resolver);
    send(&socket, query, peer, ResponseCode::NoError).await;
    assert_eq!(pending.await.unwrap().unwrap().ips, [IPV4]);
    assert!(old.try_recv().is_err() && current.try_recv().is_err());
    assert!(
        resolver
            .resolve_ip("retired.example")
            .await
            .unwrap()
            .from_cache
    );
    let event = current.try_recv().unwrap();
    assert!(event.cached);
    assert_eq!(event.upstream, Some(format!("udp://{addr}")));
}

#[tokio::test]
async fn fake_ipv6_switch_only_suppresses_synthetic_aaaa_and_preserves_leases() {
    let addr = upstream(ResponseCode::NoError).await;
    let mut cfg = config(addr);
    cfg.mode = DnsMode::FakeIp;
    cfg.ipv6 = true;
    cfg.fakeip_v4 = Some(Arc::new(
        FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 64).unwrap(),
    ));
    cfg.fakeip_v6 = Some(Arc::new(
        FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V6, 64).unwrap(),
    ));
    cfg.fakeip_filter.insert("skip.example").unwrap();
    let resolver = DnsResolver::new(cfg);
    let fake = request("fake.example.", RecordType::AAAA);
    let original = resolver.exchange(&fake).await.unwrap();
    let RData::AAAA(ip) = original.answers[0].data else {
        panic!("expected AAAA")
    };
    assert!(resolver.is_fakeip(IpAddr::V6(ip.0)));
    resolver.set_fake_ipv6_enabled(false);
    let mut events = observe(&resolver);
    let empty = resolver.exchange(&fake).await.unwrap();
    assert_eq!(empty.metadata.response_code, ResponseCode::NoError);
    assert!(empty.answers.is_empty());
    let event = events.try_recv().unwrap();
    assert_eq!(event.initiator, QueryInitiator::App);
    assert_eq!(event.query.query_type(), RecordType::AAAA);
    assert!(event.response.unwrap().answers.is_empty());
    assert!(event.upstream.is_none() && event.error.is_none());
    assert!(events.try_recv().is_err());
    let a = resolver
        .exchange(&request("fake.example.", RecordType::A))
        .await
        .unwrap();
    let RData::A(ip4) = a.answers[0].data else {
        panic!("expected A")
    };
    assert_eq!(
        resolver.resolve_ip("fake.example").await.unwrap().ips,
        [ip4.0]
    );
    assert_eq!(
        resolver.lookup_fakeip_host(IpAddr::V6(ip.0)).as_deref(),
        Some("fake.example")
    );
    let real = resolver
        .resolve_real_ip_family("fake.example", IpFamily::V6)
        .await
        .unwrap();
    assert_eq!(real.ips, [IPV6]);
    let skip = resolver
        .exchange(&request("skip.example.", RecordType::AAAA))
        .await
        .unwrap();
    assert_eq!(skip.answers[0].data, RData::AAAA(IPV6.into()));
    resolver.set_fake_ipv6_enabled(true);
    assert_eq!(
        resolver.exchange(&fake).await.unwrap().answers,
        original.answers
    );
}
