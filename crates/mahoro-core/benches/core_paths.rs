//! Comprehensive, reproducible core-path benchmarks for Mahoro.
//!
//! Covers:
//! 1. Rule engine (`CompiledRuleTable`, mixed rules, `ProviderRules::Classical`,
//!    `DomainSet`, `SuccinctDomainMatcher`, `MphDomainMatcher`, `IpCidrSet`, `DomainTrie`)
//! 2. Tunnel routing pipeline (`Tunnel::match_proxy` single-threaded & 8-thread concurrent,
//!    with mixed top-level rules and classical/domain/ipcidr `RULE-SET` providers)
//! 3. DNS hot paths (`HostsTable`, `FakeIpPool` single & 8-thread, UDP server E2E for
//!    Hosts, FakeIP, and cached upstream with `nameserver-policy`)
//! 4. Data-plane hot paths (`ConnectionManager` 8-thread stats & lifecycle, `PooledBuffer`,
//!    SOCKS5 UDP packet codec, and end-to-end TCP routing + relay)

use std::fmt::Debug;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Barrier};
use std::time::Instant;

use hickory_proto::op::{Message, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use indexmap::IndexMap;
use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_common::constant::{DnsMode, FindProcessMode, TunnelMode};
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_common::structure::DynValue;
use mahoro_core::config::RawConfig;
use mahoro_core::stats::{ConnectionManager, NewTrackerParams};
use mahoro_core::tunnel::Tunnel;
use mahoro_dns::fakeip::{DEFAULT_FAKEIP_RANGE_V4, FakeIpFilter, FakeIpPool};
use mahoro_dns::hosts::{HostValue, HostsTable};
use mahoro_dns::policy::DnsPolicy;
use mahoro_dns::resolver::{DnsResolver, NameServer, ResolverConfig};
use mahoro_dns::server::serve_udp_until;
use mahoro_rules::cidr::IpCidrSet;
use mahoro_rules::geodata::router::{
    Domain, DomainMatcher, DomainType, MphDomainMatcher, SuccinctDomainMatcher,
};
use mahoro_rules::mrs::RuleBehavior;
use mahoro_rules::provider::ProviderRules;
use mahoro_rules::rule::parser::parse_rule_line;
use mahoro_rules::rule::{CompiledRuleTable, RuleMatchHelper, RuleWrapper};
use mahoro_rules::trie::{DomainSetBuilder, DomainTrie};
use mahoro_transport::socks5::{SocksAddr, decode_udp_packet, encode_udp_packet};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;

struct Bench {
    samples: usize,
    quick: bool,
}

impl Bench {
    fn ops(&self, full: usize, quick: usize) -> usize {
        if self.quick { quick } else { full }
    }

    fn measure<T: Debug + PartialEq>(
        &self,
        name: &str,
        ops: usize,
        expected: T,
        mut op: impl FnMut() -> T,
    ) {
        assert_eq!(op(), expected, "verification failed for {name}");
        for _ in 0..ops.clamp(1, 1024) {
            black_box(op());
        }
        let mut times = Vec::with_capacity(self.samples);
        for _ in 0..self.samples {
            let start = Instant::now();
            for _ in 0..ops {
                black_box(op());
            }
            times.push(start.elapsed().as_nanos());
        }
        times.sort_unstable();
        let median_ns = times[self.samples / 2] as f64 / ops as f64;
        let ops_per_sec = if median_ns > 0.0 {
            1e9 / median_ns
        } else {
            f64::INFINITY
        };
        println!(
            "{name},{},{ops},{median_ns:.3},{ops_per_sec:.1}",
            self.samples
        );
    }

    fn measure_concurrent<F>(&self, name: &str, threads: usize, ops_per_thread: usize, make: F)
    where
        F: Fn(usize) -> Box<dyn FnMut() + Send> + Sync,
    {
        let total_ops = threads * ops_per_thread;
        let mut times = Vec::with_capacity(self.samples);
        // Warmup sample.
        {
            let barrier = Barrier::new(threads);
            std::thread::scope(|s| {
                for tid in 0..threads {
                    let b = &barrier;
                    let mut work = make(tid);
                    s.spawn(move || {
                        b.wait();
                        for _ in 0..ops_per_thread.clamp(1, 256) {
                            work();
                        }
                    });
                }
            });
        }
        for _ in 0..self.samples {
            let barrier = Barrier::new(threads);
            let start_barrier = Barrier::new(threads + 1);
            let elapsed = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(threads);
                for tid in 0..threads {
                    let b = &barrier;
                    let sb = &start_barrier;
                    let mut work = make(tid);
                    handles.push(s.spawn(move || {
                        b.wait();
                        sb.wait();
                        for _ in 0..ops_per_thread {
                            work();
                        }
                    }));
                }
                start_barrier.wait();
                let start = Instant::now();
                for h in handles {
                    h.join().unwrap();
                }
                start.elapsed().as_nanos()
            });
            times.push(elapsed);
        }
        times.sort_unstable();
        let median_ns = times[self.samples / 2] as f64 / total_ops as f64;
        let ops_per_sec = if median_ns > 0.0 {
            1e9 / median_ns
        } else {
            f64::INFINITY
        };
        println!(
            "{name},{},{total_ops},{median_ns:.3},{ops_per_sec:.1}",
            self.samples
        );
    }
}

fn bench_compiled_rules(bench: &Bench) {
    // 1. Pure indexed 10k rules: 3,000 DOMAIN, 3,000 DOMAIN-SUFFIX, 2,000 IPv4 CIDR, 2,000 IPv6 CIDR.
    let mut rules = Vec::with_capacity(10_000);
    for i in 0..3_000 {
        let line = format!("DOMAIN,exact{i}.bench.test,DIRECT");
        rules.push(Arc::new(RuleWrapper::new(
            parse_rule_line(&line, None).unwrap(),
        )));
    }
    for i in 0..3_000 {
        let line = format!("DOMAIN-SUFFIX,s{i}.bench.test,DIRECT");
        rules.push(Arc::new(RuleWrapper::new(
            parse_rule_line(&line, None).unwrap(),
        )));
    }
    for i in 0..2_000 {
        let line = format!("IP-CIDR,10.{}.{}.0/24,DIRECT,no-resolve", i / 256, i % 256);
        rules.push(Arc::new(RuleWrapper::new(
            parse_rule_line(&line, None).unwrap(),
        )));
    }
    for i in 0..2_000 {
        let line = format!("IP-CIDR6,2001:db8:{i:x}::/48,DIRECT,no-resolve");
        rules.push(Arc::new(RuleWrapper::new(
            parse_rule_line(&line, None).unwrap(),
        )));
    }
    let table = CompiledRuleTable::new(rules);
    assert!(table.is_indexed() && table.fallback().is_empty());

    let ops = bench.ops(131_072, 2_048);
    let m_domain = Metadata {
        host: "EXACT2500.bench.test".into(),
        ..Default::default()
    };
    bench.measure("rules_10k_domain_hit", ops, Some(2500), || {
        table.first_indexed_match(black_box(&m_domain), 0)
    });

    let m_suffix = Metadata {
        host: "a.b.c.s2500.bench.test".into(),
        ..Default::default()
    };
    bench.measure("rules_10k_suffix_hit", ops, Some(5500), || {
        table.first_indexed_match(black_box(&m_suffix), 0)
    });

    let m_ipv4 = Metadata {
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 6, 100, 42))),
        ..Default::default()
    };
    bench.measure(
        "rules_10k_ipv4_hit",
        ops,
        Some(6000 + 6 * 256 + 100),
        || table.first_indexed_match(black_box(&m_ipv4), 0),
    );

    let m_ipv6 = Metadata {
        dst_ip: Some(IpAddr::V6("2001:db8:500::1".parse::<Ipv6Addr>().unwrap())),
        ..Default::default()
    };
    bench.measure("rules_10k_ipv6_hit", ops, Some(8000 + 0x500), || {
        table.first_indexed_match(black_box(&m_ipv6), 0)
    });

    let m_miss = Metadata {
        host: "x.y.z.unmatched.example.org".into(),
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        ..Default::default()
    };
    bench.measure("rules_10k_miss", ops, None, || {
        table.first_indexed_match(black_box(&m_miss), 0)
    });
}

fn bench_classical_provider(bench: &Bench) {
    // Realistic 5,000-rule classical provider (domain + suffix + keyword + ip-cidr).
    let mut lines = Vec::with_capacity(5_000);
    for i in 0..1_500 {
        lines.push(format!("DOMAIN,exact{i}.prov.test"));
    }
    for i in 0..2_000 {
        lines.push(format!("DOMAIN-SUFFIX,s{i}.prov.test"));
    }
    for i in 0..300 {
        lines.push(format!("DOMAIN-KEYWORD,kw{i:03}token"));
    }
    for i in 0..1_200 {
        lines.push(format!(
            "IP-CIDR,172.{}.{}.0/24,no-resolve",
            16 + (i / 256),
            i % 256
        ));
    }
    let provider = ProviderRules::from_payload(&lines, RuleBehavior::Classical).unwrap();
    assert_eq!(provider.count(), 5_000);

    let mut helper = RuleMatchHelper::default();
    let ops_slow = bench.ops(2_048, 64);

    let mut m_domain = Metadata {
        host: "a.b.s1999.prov.test".into(),
        ..Default::default()
    };
    bench.measure("provider_classical_5k_suffix_hit", ops_slow, true, || {
        provider.matches(black_box(&mut m_domain), &mut helper)
    });

    let mut m_kw = Metadata {
        host: "api.my-kw299token-service.example.org".into(),
        ..Default::default()
    };
    bench.measure("provider_classical_5k_keyword_hit", ops_slow, true, || {
        provider.matches(black_box(&mut m_kw), &mut helper)
    });

    let mut m_ip = Metadata {
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(172, 20, 100, 9))),
        ..Default::default()
    };
    bench.measure("provider_classical_5k_ipv4_hit", ops_slow, true, || {
        provider.matches(black_box(&mut m_ip), &mut helper)
    });

    let mut m_miss = Metadata {
        host: "www.unrelated-domain.example.net".into(),
        dst_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        ..Default::default()
    };
    bench.measure("provider_classical_5k_miss", ops_slow, false, || {
        provider.matches(black_box(&mut m_miss), &mut helper)
    });
}

fn bench_domain_set_and_geosite(bench: &Bench) {
    let n = if bench.quick { 5_000 } else { 50_000 };
    let mut builder = DomainSetBuilder::new();
    let mut domains = Vec::with_capacity(n + 250);
    for i in 0..n {
        let tld = match i % 5 {
            0 => "com",
            1 => "net",
            2 => "org",
            3 => "io",
            _ => "dev",
        };
        let host = format!("site{i:05}.{tld}");
        builder.insert(&format!("+.{host}")).unwrap();
        domains.push(Domain {
            r#type: DomainType::Domain as i32,
            value: host,
            attribute: Vec::new(),
        });
    }
    builder.insert("*.edge.cdn-wild.com").unwrap();
    let set = builder.build().unwrap();

    for i in 0..200 {
        domains.push(Domain {
            r#type: DomainType::Plain as i32,
            value: format!("ads-kw-{i:03}"),
            attribute: Vec::new(),
        });
    }
    for i in 0..50 {
        domains.push(Domain {
            r#type: DomainType::Regex as i32,
            value: format!(r"^img[0-9]+\.asset{i:02}\.example\.com$"),
            attribute: Vec::new(),
        });
    }

    let succinct = SuccinctDomainMatcher::from_domains(&domains).unwrap();
    let mph = MphDomainMatcher::from_domains(&domains).unwrap();

    let hit_host = format!("api.v2.site{:05}.com", (n / 2) - ((n / 2) % 5));
    let miss_host = "www.totally-unmatched-domain.example.org";
    let wild_host = "node42.edge.cdn-wild.com";

    let ops_set = bench.ops(65_536, 1_024);
    bench.measure("domain_set_50k_hit", ops_set, true, || {
        set.has(black_box(&hit_host))
    });
    bench.measure("domain_set_50k_miss", ops_set, false, || {
        set.has(black_box(miss_host))
    });
    bench.measure("domain_set_50k_wildcard", ops_set, true, || {
        set.has(black_box(wild_host))
    });

    let ops_geo = bench.ops(8_192, 256);
    bench.measure("geosite_succinct_50k_miss", ops_geo, false, || {
        succinct.apply_domain(black_box(miss_host))
    });
    bench.measure("geosite_mph_50k_miss", ops_geo, false, || {
        mph.apply_domain(black_box(miss_host))
    });
}

fn bench_ip_cidr_set(bench: &Bench) {
    // 8,000 non-adjacent IPv4 /24s + 2,000 non-adjacent IPv6 /48s (simulating geoip:cn).
    let mut set = IpCidrSet::new();
    for i in 0..8_000u32 {
        let a = 1 + (i / 128);
        let b = (i % 128) * 2; // non-adjacent so ranges do not collapse
        set.add_ip_cidr_str(&format!("{a}.{b}.0.0/24")).unwrap();
    }
    for i in 0..2_000u32 {
        let seg = i * 2;
        set.add_ip_cidr_str(&format!("2409:8000:{seg:x}::/48"))
            .unwrap();
    }
    set.merge();
    assert_eq!(set.len(), 10_000);

    let v4_hit = IpAddr::V4(Ipv4Addr::new(32, 128, 0, 7));
    let v4_miss = IpAddr::V4(Ipv4Addr::new(32, 129, 0, 7));
    let v6_hit = IpAddr::V6("2409:8000:7d0::1".parse::<Ipv6Addr>().unwrap());
    let v6_miss = IpAddr::V6("2409:8000:7d1::1".parse::<Ipv6Addr>().unwrap());

    let ops = bench.ops(262_144, 4_096);
    bench.measure("ip_cidr_set_10k_v4_hit", ops, true, || {
        set.is_contain(black_box(v4_hit))
    });
    bench.measure("ip_cidr_set_10k_v4_miss", ops, false, || {
        set.is_contain(black_box(v4_miss))
    });
    bench.measure("ip_cidr_set_10k_v6_hit", ops, true, || {
        set.is_contain(black_box(v6_hit))
    });
    bench.measure("ip_cidr_set_10k_v6_miss", ops, false, || {
        set.is_contain(black_box(v6_miss))
    });
}

fn bench_domain_trie_and_hosts(bench: &Bench) {
    let mut trie = DomainTrie::new();
    let mut hosts = HostsTable::new(false);
    for i in 0..2_048 {
        let name = format!("host{i}.svc.bench.test");
        trie.insert(&name, i).unwrap();
        hosts.insert_str(&name, "192.0.2.1").unwrap();
    }
    trie.insert("*.cdn.bench.test", 9999).unwrap();
    hosts.insert_str("*.cdn.bench.test", "192.0.2.2").unwrap();
    trie.insert("+.internal.bench.test", 9998).unwrap();
    hosts
        .insert_str("+.internal.bench.test", "192.0.2.3")
        .unwrap();

    let ops = bench.ops(131_072, 2_048);
    bench.measure("domain_trie_2k_exact", ops, Some(&1024), || {
        trie.search(black_box("host1024.svc.bench.test"))
    });
    bench.measure("domain_trie_2k_wildcard", ops, Some(&9999), || {
        trie.search(black_box("edge01.cdn.bench.test"))
    });
    bench.measure("domain_trie_2k_miss", ops, None, || {
        trie.search(black_box("www.miss.example.org"))
    });

    let exp_exact = Some(vec![HostValue::Ip("192.0.2.1".parse().unwrap())]);
    let exp_wild = Some(vec![HostValue::Ip("192.0.2.2".parse().unwrap())]);
    bench.measure("hosts_table_2k_exact", ops, exp_exact, || {
        hosts.lookup(black_box("host1024.svc.bench.test"))
    });
    bench.measure("hosts_table_2k_wildcard", ops, exp_wild, || {
        hosts.lookup(black_box("edge01.cdn.bench.test"))
    });
    bench.measure("hosts_table_2k_miss", ops, None, || {
        hosts.lookup(black_box("www.miss.example.org"))
    });
}

fn bench_tunnel_routing(bench: &Bench, rt: &tokio::runtime::Runtime) {
    // Build a realistic Tunnel with:
    // - 2,000 DOMAIN, 2,000 DOMAIN-SUFFIX, 250 DOMAIN-KEYWORD, 100 DOMAIN-REGEX,
    //   100 DOMAIN-WILDCARD, 2,000 IP-CIDR (no-resolve), 50 DST-PORT rules
    // - 1 inline classical RULE-SET with 3,000 rules
    // - 1 inline domain RULE-SET with 10,000 domains
    // - MATCH,DIRECT
    let mut raw = RawConfig {
        mode: TunnelMode::Rule,
        find_process_mode: FindProcessMode::Off,
        ..Default::default()
    };
    raw.dns.use_system_hosts = false;

    let mut rules = Vec::new();
    for i in 0..2_000 {
        rules.push(format!("DOMAIN,d{i}.top.test,DIRECT"));
    }
    for i in 0..2_000 {
        rules.push(format!("DOMAIN-SUFFIX,s{i}.top.test,DIRECT"));
    }
    for i in 0..250 {
        rules.push(format!("DOMAIN-KEYWORD,topkw{i:03}key,REJECT"));
    }
    for i in 0..100 {
        rules.push(format!(
            r"DOMAIN-REGEX,^edge[0-9]+\.re{i:02}\.top\.test$,REJECT"
        ));
    }
    for i in 0..100 {
        rules.push(format!("DOMAIN-WILDCARD,*.wild-*.w{i:02}.top.test,REJECT"));
    }
    for i in 0..2_000 {
        rules.push(format!(
            "IP-CIDR,10.{}.{}.0/24,DIRECT,no-resolve",
            i / 256,
            i % 256
        ));
    }
    for i in 0..50u16 {
        rules.push(format!("DST-PORT,{},REJECT", 30_000 + i));
    }
    rules.push("RULE-SET,classical_big,REJECT,no-resolve".to_owned());
    rules.push("RULE-SET,domain_big,REJECT".to_owned());
    rules.push("MATCH,DIRECT".to_owned());
    raw.rules = rules;

    let mut classical_payload = Vec::with_capacity(3_000);
    for i in 0..1_500 {
        classical_payload.push(DynValue::String(format!("DOMAIN-SUFFIX,c{i}.prov.test")));
    }
    for i in 0..200 {
        classical_payload.push(DynValue::String(format!("DOMAIN-KEYWORD,ckw{i:03}tok")));
    }
    for i in 0..1_300 {
        classical_payload.push(DynValue::String(format!(
            "IP-CIDR,172.{}.{}.0/24,no-resolve",
            16 + (i / 256),
            i % 256
        )));
    }
    let mut classical_cfg = IndexMap::new();
    classical_cfg.insert("type".into(), DynValue::String("inline".into()));
    classical_cfg.insert("behavior".into(), DynValue::String("classical".into()));
    classical_cfg.insert("payload".into(), DynValue::Seq(classical_payload));
    raw.rule_providers
        .insert("classical_big".into(), classical_cfg);

    let dom_n = if bench.quick { 2_000 } else { 10_000 };
    let mut domain_payload = Vec::with_capacity(dom_n);
    for i in 0..dom_n {
        domain_payload.push(DynValue::String(format!("+.rs{i:05}.prov.org")));
    }
    let mut domain_cfg = IndexMap::new();
    domain_cfg.insert("type".into(), DynValue::String("inline".into()));
    domain_cfg.insert("behavior".into(), DynValue::String("domain".into()));
    domain_cfg.insert("payload".into(), DynValue::Seq(domain_payload));
    raw.rule_providers.insert("domain_big".into(), domain_cfg);

    let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();

    let ops = bench.ops(2_048, 64);

    bench.measure(
        "tunnel_route_mixed_keyword_hit",
        ops,
        "REJECT".to_owned(),
        || {
            let mut m = Metadata {
                host: "api.topkw249key.example.org".into(),
                dst_port: 443,
                ..Default::default()
            };
            rt.block_on(tunnel.match_proxy(black_box(&mut m)))
                .adapter
                .name()
                .to_owned()
        },
    );

    bench.measure(
        "tunnel_route_mixed_regex_hit",
        ops,
        "REJECT".to_owned(),
        || {
            let mut m = Metadata {
                host: "edge42.re99.top.test".into(),
                dst_port: 443,
                ..Default::default()
            };
            rt.block_on(tunnel.match_proxy(black_box(&mut m)))
                .adapter
                .name()
                .to_owned()
        },
    );

    bench.measure(
        "tunnel_route_mixed_wildcard_hit",
        ops,
        "REJECT".to_owned(),
        || {
            let mut m = Metadata {
                host: "a.wild-east.w99.top.test".into(),
                dst_port: 443,
                ..Default::default()
            };
            rt.block_on(tunnel.match_proxy(black_box(&mut m)))
                .adapter
                .name()
                .to_owned()
        },
    );

    bench.measure(
        "tunnel_route_mixed_fallthrough_match",
        ops,
        "DIRECT".to_owned(),
        || {
            let mut m = Metadata {
                host: "www.nomatch.example.org".into(),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
                dst_port: 443,
                ..Default::default()
            };
            rt.block_on(tunnel.match_proxy(black_box(&mut m)))
                .adapter
                .name()
                .to_owned()
        },
    );

    // 8-thread concurrent routing stress (measures RwLock/atomic contention + matching throughput).
    let concurrent_ops = bench.ops(1_024, 32);
    bench.measure_concurrent("tunnel_route_mixed_8t", 8, concurrent_ops, |tid| {
        let tunnel = Arc::clone(&tunnel);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let host = format!("sub{tid}.nomatch.example.org");
        Box::new(move || {
            let mut m = Metadata {
                host: host.clone(),
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
                dst_port: 443,
                ..Default::default()
            };
            let out = rt.block_on(tunnel.match_proxy(black_box(&mut m)));
            black_box(out.adapter.name());
        })
    });
}

fn build_dns_query(name: &str, qtype: RecordType) -> Vec<u8> {
    let mut msg = Message::query();
    msg.metadata.id = 0x1234;
    msg.metadata.recursion_desired = true;
    msg.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
    msg.to_bytes().unwrap()
}

fn bench_dns_paths(bench: &Bench, rt: &tokio::runtime::Runtime) {
    // 1. FakeIP pool lookup & look_back (8-thread contention).
    let pool = Arc::new(FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 4096).unwrap());
    let sample_ip = pool.lookup("api.service.example.com").unwrap();
    for i in 0..256 {
        let _ = pool.lookup(&format!("svc{i}.example.com")).unwrap();
    }
    let ops = bench.ops(65_536, 1_024);
    bench.measure("fakeip_pool_lookup_1t", ops, sample_ip, || {
        pool.lookup(black_box("api.service.example.com")).unwrap()
    });
    bench.measure(
        "fakeip_pool_lookback_1t",
        ops,
        Some("api.service.example.com".to_owned()),
        || pool.look_back(black_box(sample_ip)),
    );
    let c_ops = bench.ops(16_384, 512);
    bench.measure_concurrent("fakeip_pool_lookup_8t", 8, c_ops, |tid| {
        let pool = Arc::clone(&pool);
        let host = format!("svc{}.example.com", tid * 17);
        Box::new(move || {
            black_box(pool.lookup(black_box(&host)).unwrap());
        })
    });

    // 2. UDP DNS server E2E (8 concurrent workers): Hosts hit, FakeIP hit, and Cached-with-Policy hit.
    let udp_ops_per_worker = bench.ops(2_000, 64);
    let workers = 8usize;
    let total_udp_ops = udp_ops_per_worker * workers;

    let run_udp_e2e = |name: &str, resolver: Arc<DnsResolver>, query: Vec<u8>| {
        rt.block_on(async move {
            let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = server_sock.local_addr().unwrap();
            let (stop_tx, stop_rx) = oneshot::channel::<()>();
            let r = Arc::clone(&resolver);
            let server = tokio::spawn(async move {
                let _ = serve_udp_until(server_sock, move || Arc::clone(&r), async {
                    let _ = stop_rx.await;
                })
                .await;
            });

            // Verify one query before measuring.
            {
                let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let mut buf = [0u8; 512];
                client.send_to(&query, addr).await.unwrap();
                let (n, _) = client.recv_from(&mut buf).await.unwrap();
                let resp = Message::from_bytes(&buf[..n]).unwrap();
                assert_eq!(resp.answers.len(), 1, "unexpected DNS answer for {name}");
            }

            let mut clients = Vec::with_capacity(workers);
            for _ in 0..workers {
                let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                s.connect(addr).await.unwrap();
                clients.push(Arc::new(s));
            }
            let query = Arc::new(query);

            // Warmup
            {
                let mut set = tokio::task::JoinSet::new();
                for sock in &clients {
                    let sock = Arc::clone(sock);
                    let q = Arc::clone(&query);
                    set.spawn(async move {
                        let mut buf = [0u8; 512];
                        for _ in 0..32 {
                            sock.send(&q).await.unwrap();
                            let _ = sock.recv(&mut buf).await.unwrap();
                        }
                    });
                }
                while set.join_next().await.is_some() {}
            }

            let mut times = Vec::with_capacity(bench.samples);
            for _ in 0..bench.samples {
                let start = Instant::now();
                let mut set = tokio::task::JoinSet::new();
                for sock in &clients {
                    let sock = Arc::clone(sock);
                    let q = Arc::clone(&query);
                    set.spawn(async move {
                        let mut buf = [0u8; 512];
                        for _ in 0..udp_ops_per_worker {
                            sock.send(&q).await.unwrap();
                            let n = sock.recv(&mut buf).await.unwrap();
                            black_box(n);
                        }
                    });
                }
                while set.join_next().await.is_some() {}
                times.push(start.elapsed().as_nanos());
            }
            times.sort_unstable();
            let median_ns = times[bench.samples / 2] as f64 / total_udp_ops as f64;
            println!(
                "{name},{},{total_udp_ops},{median_ns:.3},{:.1}",
                bench.samples,
                1e9 / median_ns
            );
            let _ = stop_tx.send(());
            let _ = server.await;
        });
    };

    // 2a. Hosts UDP E2E (8 workers) + in-process exchange
    {
        let mut hosts = HostsTable::new(false);
        hosts.insert_str("host.bench.test", "192.0.2.10").unwrap();
        let resolver = Arc::new(DnsResolver::new(ResolverConfig {
            mode: DnsMode::Normal,
            use_hosts: true,
            hosts: Arc::new(hosts),
            ..Default::default()
        }));
        let q_bytes = build_dns_query("host.bench.test.", RecordType::A);
        let q_msg = Message::from_bytes(&q_bytes).unwrap();
        let ex_ops = bench.ops(32_768, 512);
        bench.measure("dns_exchange_hosts", ex_ops, 1usize, || {
            rt.block_on(resolver.exchange(black_box(&q_msg)))
                .unwrap()
                .answers
                .len()
        });
        run_udp_e2e("dns_udp_hosts_8w", resolver, q_bytes);
    }

    // 2b. FakeIP UDP E2E (8 workers — the #1 real-world mode!) + in-process exchange
    {
        let mut filter = FakeIpFilter::default();
        filter.insert("*.lan").unwrap();
        let resolver = Arc::new(DnsResolver::new(ResolverConfig {
            mode: DnsMode::FakeIp,
            use_hosts: true,
            hosts: Arc::new(HostsTable::new(false)),
            fakeip_v4: Some(Arc::new(
                FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 4096).unwrap(),
            )),
            fakeip_filter: filter,
            ..Default::default()
        }));
        let q_bytes = build_dns_query("app.service.example.com.", RecordType::A);
        let q_msg = Message::from_bytes(&q_bytes).unwrap();
        let ex_ops = bench.ops(32_768, 512);
        bench.measure("dns_exchange_fakeip", ex_ops, 1usize, || {
            rt.block_on(resolver.exchange(black_box(&q_msg)))
                .unwrap()
                .answers
                .len()
        });
        run_udp_e2e("dns_udp_fakeip_8w", resolver, q_bytes);
    }

    // 2c. Cached upstream UDP E2E with nameserver-policy configured (8 workers) + in-process exchange
    {
        let (resolver, query) = rt.block_on(async {
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let upstream_addr = upstream.local_addr().unwrap();
            let ns = NameServer::parse(&upstream_addr.to_string()).unwrap();
            let mut policy = DnsPolicy::default();
            policy
                .add_domain("+.corp.internal", Arc::from([ns.clone()]))
                .unwrap();
            let resolver = Arc::new(DnsResolver::new(ResolverConfig {
                mode: DnsMode::Mapping,
                use_hosts: false,
                hosts: Arc::new(HostsTable::new(false)),
                nameservers: vec![ns],
                policy: Arc::new(policy),
                ..Default::default()
            }));

            let query = build_dns_query("cached.example.com.", RecordType::A);
            let req = Message::from_bytes(&query).unwrap();
            let mut reply = Message::response(req.id, OpCode::Query);
            reply.metadata.recursion_available = true;
            reply.add_query(req.queries[0].clone());
            reply.add_answer(Record::from_rdata(
                req.queries[0].name().clone(),
                300,
                RData::A(Ipv4Addr::new(93, 184, 216, 34).into()),
            ));
            let reply_bytes = reply.to_bytes().unwrap();

            let prime = async {
                let mut b = [0u8; 512];
                let (_, peer) = upstream.recv_from(&mut b).await.unwrap();
                upstream.send_to(&reply_bytes, peer).await.unwrap();
            };
            let (res, ()) = tokio::join!(resolver.exchange_upstream(&req), prime);
            res.unwrap();
            (resolver, query)
        });
        let q_msg = Message::from_bytes(&query).unwrap();
        let ex_ops = bench.ops(32_768, 512);
        bench.measure("dns_exchange_cached_policy", ex_ops, 1usize, || {
            rt.block_on(resolver.exchange(black_box(&q_msg)))
                .unwrap()
                .answers
                .len()
        });
        run_udp_e2e("dns_udp_cached_policy_8w", resolver, query);
    }
}

fn bench_data_plane(bench: &Bench, rt: &tokio::runtime::Runtime) {
    // 1. ConnectionManager multi-threaded byte counter updates (8 threads).
    let stats = ConnectionManager::new();
    let trackers: Vec<_> = (0..8)
        .map(|_| {
            stats.track(NewTrackerParams {
                metadata: Metadata::default(),
                chains: vec!["DIRECT".into()],
                provider_chains: Vec::new(),
                rule: "MATCH".into(),
                rule_payload: String::new(),
                initial_upload: 0,
                initial_download: 0,
                push_to_manager: true,
            })
        })
        .collect();
    let stat_ops = bench.ops(262_144, 4_096);
    bench.measure_concurrent("stats_record_bytes_8t", 8, stat_ops, |tid| {
        let tracker = Arc::clone(&trackers[tid]);
        Box::new(move || {
            tracker.record_upload(16384);
            tracker.record_download(16384);
        })
    });
    for t in &trackers {
        t.close();
    }

    // 2. ConnectionManager track + close lifecycle (8 threads).
    let life_ops = bench.ops(8_192, 256);
    bench.measure_concurrent("stats_track_close_8t", 8, life_ops, |_| {
        let mgr = Arc::clone(&stats);
        Box::new(move || {
            let t = mgr.track(NewTrackerParams {
                metadata: Metadata {
                    network: Network::Tcp,
                    inbound_type: InboundType::Socks5,
                    host: "example.com".into(),
                    dst_port: 443,
                    ..Default::default()
                },
                chains: vec!["DIRECT".into()],
                provider_chains: Vec::new(),
                rule: "MATCH".into(),
                rule_payload: String::new(),
                initial_upload: 0,
                initial_download: 0,
                push_to_manager: true,
            });
            t.close();
        })
    });

    // 3. PooledBuffer 2x 64 KiB cycle (matches bidirectional TCP relay up + down buffers).
    let buf_ops = bench.ops(32_768, 512);
    bench.measure("pooled_buffer_2x64k_cycle", buf_ops, 2 * 65_532, || {
        let a = PooledBuffer::new(65_532);
        let b = PooledBuffer::new(65_532);
        black_box(a.len() + b.len())
    });

    // 4. SOCKS5 UDP packet decode & encode.
    let payload = [0x5au8; 1200];
    let addr = SocksAddr::parse_host_port("api.bench.test", 443);
    let packet = encode_udp_packet(&addr, &payload).unwrap();
    let sock_ops = bench.ops(131_072, 2_048);
    bench.measure(
        "socks5_udp_decode_domain",
        sock_ops,
        (addr.clone(), payload.as_slice()),
        || decode_udp_packet(black_box(packet.as_slice())).unwrap(),
    );

    // 5. End-to-end TCP connection + 1-byte RTT through Tunnel with mixed rules + classical rule-set.
    let mut raw = RawConfig {
        mode: TunnelMode::Rule,
        find_process_mode: FindProcessMode::Off,
        ..Default::default()
    };
    raw.dns.use_system_hosts = false;
    let mut rules = Vec::new();
    for i in 0..1_000 {
        rules.push(format!("DOMAIN-SUFFIX,s{i}.top.test,REJECT"));
    }
    for i in 0..200 {
        rules.push(format!("DOMAIN-KEYWORD,kw{i:03}top,REJECT"));
    }
    rules.push("RULE-SET,classical_e2e,REJECT,no-resolve".to_owned());
    rules.push("MATCH,DIRECT".to_owned());
    raw.rules = rules;

    let mut cp = Vec::with_capacity(3_000);
    for i in 0..2_000 {
        cp.push(DynValue::String(format!("DOMAIN-SUFFIX,c{i}.prov.test")));
    }
    for i in 0..200 {
        cp.push(DynValue::String(format!("DOMAIN-KEYWORD,pkw{i:03}tok")));
    }
    for i in 0..800 {
        cp.push(DynValue::String(format!(
            "IP-CIDR,172.{}.{}.0/24,no-resolve",
            16 + (i / 256),
            i % 256
        )));
    }
    let mut ccfg = IndexMap::new();
    ccfg.insert("type".into(), DynValue::String("inline".into()));
    ccfg.insert("behavior".into(), DynValue::String("classical".into()));
    ccfg.insert("payload".into(), DynValue::Seq(cp));
    raw.rule_providers.insert("classical_e2e".into(), ccfg);
    let tunnel = Tunnel::from_raw_config(&raw, None).unwrap();

    let tcp_ops = bench.ops(400, 16);
    rt.block_on(async {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                let _ = s.set_nodelay(true);
                tokio::spawn(async move {
                    let mut b = [0u8; 64];
                    if let Ok(n) = s.read(&mut b).await
                        && n > 0
                    {
                        let _ = s.write_all(&b[..n]).await;
                    }
                    let _ = s.shutdown().await;
                });
            }
        });

        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        let t = Arc::clone(&tunnel);
        let front_task = tokio::spawn(async move {
            while let Ok((s, peer)) = front.accept().await {
                let _ = s.set_nodelay(true);
                let t = Arc::clone(&t);
                tokio::spawn(async move {
                    let meta = Metadata {
                        network: Network::Tcp,
                        inbound_type: InboundType::Socks5,
                        src_ip: Some(peer.ip()),
                        src_port: peer.port(),
                        dst_ip: Some(echo_addr.ip()),
                        dst_port: echo_addr.port(),
                        sniff_host: "www.nomatch.example.org".into(),
                        ..Default::default()
                    };
                    let _ = t.handle_tcp_stream(s, meta).await;
                });
            }
        });

        let run_one = |addr: SocketAddr| async move {
            let mut c = TcpStream::connect(addr).await.unwrap();
            let _ = c.set_nodelay(true);
            c.write_all(b"x").await.unwrap();
            let mut out = [0u8; 1];
            c.read_exact(&mut out).await.unwrap();
            assert_eq!(out[0], b'x');
        };

        for _ in 0..8 {
            run_one(front_addr).await;
        }
        let mut times = Vec::with_capacity(bench.samples);
        for _ in 0..bench.samples {
            let start = Instant::now();
            for _ in 0..tcp_ops {
                run_one(front_addr).await;
            }
            times.push(start.elapsed().as_nanos());
        }
        times.sort_unstable();
        let median_ns = times[bench.samples / 2] as f64 / tcp_ops as f64;
        println!(
            "tunnel_e2e_tcp_1b_rtt,{},{tcp_ops},{median_ns:.3},{:.1}",
            bench.samples,
            1e9 / median_ns
        );
        front_task.abort();
        echo_task.abort();
    });
}

fn main() {
    let quick = !std::env::args_os().any(|arg| arg == "--bench")
        || std::env::args_os().any(|arg| arg == "--quick");
    let bench = Bench {
        samples: if quick { 3 } else { 9 },
        quick,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    println!("case,samples,ops_per_sample,median_ns_per_op,ops_per_sec");
    bench_compiled_rules(&bench);
    bench_classical_provider(&bench);
    bench_domain_set_and_geosite(&bench);
    bench_ip_cidr_set(&bench);
    bench_domain_trie_and_hosts(&bench);
    bench_tunnel_routing(&bench, &rt);
    bench_dns_paths(&bench, &rt);
    bench_data_plane(&bench, &rt);
}
