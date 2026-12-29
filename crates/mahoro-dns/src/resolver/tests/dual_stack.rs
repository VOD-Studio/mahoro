use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::*;

const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

#[derive(Debug, Default)]
struct Questions {
    a: AtomicUsize,
    aaaa: AtomicUsize,
    active: AtomicUsize,
}

struct Active<'a>(&'a AtomicUsize);

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl UpstreamRouter for Questions {
    fn connect<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: u16,
        _: Option<IpAddr>,
    ) -> DnsIo<'a, Box<dyn DnsStream>> {
        panic!("unexpected TCP query")
    }

    fn exchange_datagram<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: SocketAddr,
        wire: &'a [u8],
    ) -> DnsIo<'a, Vec<u8>> {
        Box::pin(async move {
            self.active.fetch_add(1, Ordering::Relaxed);
            let _active = Active(&self.active);
            let query = Message::from_bytes(wire).unwrap();
            let question = &query.queries[0];
            let name = question.name().to_utf8();
            let host = name.split('.').next().unwrap();
            let (delay, ip, ttl) = match question.query_type() {
                RecordType::A => {
                    self.a.fetch_add(1, Ordering::Relaxed);
                    (80, V4, 120)
                }
                RecordType::AAAA => {
                    self.aaaa.fetch_add(1, Ordering::Relaxed);
                    let delay = match host {
                        "inside" => 128,
                        "outside" | "shared" => 132,
                        "held" => 3000,
                        _ => 10,
                    };
                    (delay, V6, 60)
                }
                kind => panic!("unexpected question: {kind}"),
            };
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let mut reply = Message::response(query.metadata.id, OpCode::Query);
            reply.add_query(question.clone());
            if host != "neither" && !(host == "only6" && ip == V4) {
                reply.add_answer(Record::from_rdata(question.name().clone(), ttl, ip.into()));
            }
            Ok(reply.to_bytes().unwrap())
        })
    }
}

fn resolvers() -> (DnsResolver, DnsResolver, Arc<Questions>) {
    let server = NameServer::parse("192.0.2.1#outbound").unwrap();
    let resolver = DnsResolver::new(ResolverConfig {
        ipv6: true,
        bootstrap_ipv6: true,
        ipv6_timeout: Duration::from_millis(50),
        nameservers: vec![server.clone()],
        ..Default::default()
    })
    .with_direct(vec![server.clone()], false)
    .with_proxy_server(vec![server.clone()], Default::default());
    let router = Arc::new(Questions::default());
    resolver.set_upstream_router(router.clone());
    let routed = resolver.for_routed_nameservers(vec![server], router.clone(), true);
    (resolver, routed, router)
}

#[tokio::test(start_paused = true)]
async fn grace_starts_after_a_and_preserves_cached_answers_on_each_resolver() {
    let (main, overlay, router) = resolvers();
    for resolver in [&main, main.direct().unwrap(), main.proxy_server(), &overlay] {
        for host in ["first.test", "inside.test"] {
            let result = resolver.resolve_real_ip(host).await.unwrap();
            assert_eq!(result.ips, [V4, V6]);
            assert_eq!(result.ttl, 60);
            let cached = resolver.resolve_real_ip(host).await.unwrap();
            assert!(cached.from_cache);
            assert_eq!(cached.ips, [V4, V6]);
            assert!((1..=60).contains(&cached.ttl));
        }
        for host in ["outside.test", "held.test"] {
            let start = tokio::time::Instant::now();
            let result = resolver.resolve_real_ip(host).await.unwrap();
            assert_eq!(result.ips, [V4]);
            assert_eq!(result.ttl, 120);
            assert_eq!(start.elapsed(), Duration::from_millis(130));
            tokio::task::yield_now().await;
            assert_eq!(router.active.load(Ordering::Relaxed), 0);
        }
        assert_eq!(
            resolver.resolve_real_ip("only6.test").await.unwrap().ips,
            [V6]
        );
        assert!(resolver.resolve_real_ip("neither.test").await.is_err());
    }
    assert_eq!(router.a.load(Ordering::Relaxed), 24);
    assert_eq!(router.aaaa.load(Ordering::Relaxed), 24);
}

#[tokio::test(start_paused = true)]
async fn timing_out_dual_stack_does_not_cancel_a_strict_waiter() {
    let (resolver, _, router) = resolvers();
    let host = "shared.test";
    let (both, strict) = tokio::join!(biased;
        resolver.resolve_real_ip(host),
        resolver.resolve_real_ip_family(host, IpFamily::V6),
    );
    assert_eq!(both.unwrap().ips, [V4]);
    assert_eq!(strict.unwrap().ips, [V6]);
    assert_eq!(router.aaaa.load(Ordering::Relaxed), 1);
    let next = resolver.resolve_real_ip(host).await.unwrap();
    assert_eq!(next.ips, [V4, V6]);
    assert!(next.from_cache);
    assert_eq!(router.aaaa.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn single_family_queries_do_not_start_another_question_or_use_the_grace_timer() {
    let (resolver, _, router) = resolvers();
    for (family, ip) in [(IpFamily::V4, V4), (IpFamily::V6, V6)] {
        let answer = resolver
            .resolve_real_ip_family("held.test", family)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip]);
    }
    resolver.set_ipv6(false);
    assert_eq!(
        resolver.resolve_real_ip("disabled.test").await.unwrap().ips,
        [V4]
    );
    assert!(
        resolver
            .resolve_real_ip_family("disabled.test", IpFamily::V6)
            .await
            .is_err()
    );
    assert_eq!(router.a.load(Ordering::Relaxed), 2);
    assert_eq!(router.aaaa.load(Ordering::Relaxed), 1);
}
