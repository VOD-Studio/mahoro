#![cfg(all(unix, feature = "embed"))]

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use hickory_proto::op::{Message, OpCode};
use hickory_proto::rr::{RData, Record};
use mahoro_dns::resolver::{DnsResolver, NameServer, ResolverConfig, lookup_system_host};
use mahoro_dns::{SystemDnsBlacklist, SystemDnsProvider, set_system_dns_provider};
use mahoro_net::dialer::set_socket_protector;
use socket2::{SockRef, Type};
use tokio::net::UdpSocket;

async fn nameserver(ip: Ipv4Addr) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 1024];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let request = Message::from_vec(&buf[..n]).unwrap();
            let question = &request.queries[0];
            let mut response = Message::response(request.metadata.id, OpCode::Query);
            response.add_query(question.clone());
            response.add_answer(Record::from_rdata(
                question.name().clone(),
                120,
                RData::A(ip.into()),
            ));
            socket
                .send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    address
}

fn resolver(upstream: &str) -> DnsResolver {
    DnsResolver::new(ResolverConfig {
        nameservers: vec![NameServer::parse(upstream).unwrap()],
        timeout: Duration::from_secs(1),
        ..Default::default()
    })
}

#[tokio::test]
async fn switching_network_replaces_system_upstreams_but_not_valid_answers() {
    let first = nameserver(Ipv4Addr::new(192, 0, 2, 1)).await;
    let second = nameserver(Ipv4Addr::new(192, 0, 2, 2)).await;
    let reads = AtomicUsize::new(0);
    let provider = Arc::new(SystemDnsProvider::new(move || {
        Ok(vec![if reads.fetch_add(1, Ordering::Relaxed) == 0 {
            first
        } else {
            second
        }])
    }));
    set_system_dns_provider(Some(provider.clone()));
    let allow = Arc::new(AtomicBool::new(true));
    let calls = Arc::new(AtomicUsize::new(0));
    let datagrams = Arc::new(AtomicUsize::new(0));
    let (permitted, seen, udp) = (allow.clone(), calls.clone(), datagrams.clone());
    set_socket_protector(Some(Arc::new(move |fd| {
        let socket = SockRef::from(&fd);
        assert_eq!(socket.local_addr()?.as_socket().unwrap().port(), 0);
        assert!(socket.peer_addr().is_err());
        if socket.r#type()? == Type::DGRAM {
            udp.fetch_add(1, Ordering::Relaxed);
        }
        seen.fetch_add(1, Ordering::Relaxed);
        if permitted.load(Ordering::Relaxed) {
            Ok(())
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    })));
    let system = resolver("system://");
    let (send, mut events) = tokio::sync::mpsc::unbounded_channel();
    system.set_query_observer(Some(Arc::new(move |event| {
        send.send((event.upstream.map(str::to_owned), event.cached))
            .unwrap();
    })));
    let original = system.resolve_ip("cached.test").await.unwrap();
    assert_eq!(original.ips, [Ipv4Addr::new(192, 0, 2, 1)]);
    provider.invalidate();
    let cached = system.resolve_ip("cached.test").await.unwrap();
    assert!(cached.from_cache);
    assert_eq!(cached.ips, original.ips);
    assert_eq!(
        system.resolve_ip("new.test").await.unwrap().ips,
        [Ipv4Addr::new(192, 0, 2, 2)]
    );
    for (addr, cached) in [(first, false), (first, true), (second, false)] {
        assert_eq!(
            events.try_recv().unwrap(),
            (Some(format!("system://{addr}")), cached)
        );
    }
    system.set_query_observer(None);
    assert_eq!(
        lookup_system_host("resource.test", 80, false)
            .await
            .unwrap(),
        [SocketAddr::from(([192, 0, 2, 2], 80))]
    );
    let blocked = SystemDnsBlacklist::register(&[second]);
    let before = calls.load(Ordering::Relaxed);
    assert!(system.resolve_ip("virtual.test").await.is_err());
    assert_eq!(calls.load(Ordering::Relaxed), before);
    drop(blocked);

    allow.store(false, Ordering::Relaxed);
    for upstream in [
        "system://",
        "udp://127.0.0.1:53",
        "tcp://127.0.0.1:53",
        "tls://127.0.0.1:853",
        "https://127.0.0.1/dns-query",
        "quic://127.0.0.1:853",
        "https://127.0.0.1/dns-query#h3=true",
        "tls://bootstrap.test:853",
    ] {
        let before = calls.load(Ordering::Relaxed);
        let udp_before = datagrams.load(Ordering::Relaxed);
        assert!(
            resolver(upstream).resolve_ip("blocked.test").await.is_err(),
            "{upstream}"
        );
        assert!(
            calls.load(Ordering::Relaxed) > before,
            "{upstream} did not pass through the protector"
        );
        if upstream.starts_with("quic://")
            || upstream.contains("h3=true")
            || upstream.contains("bootstrap.test")
        {
            assert!(
                datagrams.load(Ordering::Relaxed) > udp_before,
                "{upstream} skipped protected UDP"
            );
        }
    }
}
