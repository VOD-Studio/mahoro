//! In-process hot paths. Keep fixture construction and result checks outside the timed loops.
use std::fmt::Debug;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use mahoro_common::metadata::Metadata;
use mahoro_dns::hosts::{HostValue, HostsTable};
use mahoro_rules::rule::parser::parse_rule_line;
use mahoro_rules::rule::{CompiledRuleTable, RuleWrapper};
use mahoro_transport::socks5::{SocksAddr, decode_udp_packet, encode_udp_packet};

struct Bench {
    samples: usize,
    ops: usize,
}

impl Bench {
    fn measure<T: Debug + PartialEq>(&self, name: &str, expected: T, op: impl Fn() -> T) {
        assert_eq!(op(), expected, "{name}");
        let batch = || {
            for _ in 0..self.ops {
                black_box(op());
            }
        };
        batch(); // Warm up one full sample.
        let mut times = Vec::with_capacity(self.samples);
        for _ in 0..self.samples {
            let start = Instant::now();
            batch();
            times.push(start.elapsed().as_nanos());
        }
        times.sort_unstable();
        let median = times[self.samples / 2] as f64 / self.ops as f64;
        println!("{name},{},{},{median:.3}", self.samples, self.ops);
    }
}

fn rules(bench: &Bench) {
    let rules = (0..5_000)
        .flat_map(|i| {
            [
                format!("DOMAIN,d{i}.bench.test,DIRECT"),
                format!("IP-CIDR,10.{}.{}.0/24,DIRECT,no-resolve", i / 256, i % 256),
            ]
        })
        .map(|line| Arc::new(RuleWrapper::new(parse_rule_line(&line, None).unwrap())))
        .collect();
    let table = CompiledRuleTable::new(rules);
    assert!(table.is_indexed() && table.fallback().is_empty());
    for (name, host, ip, expected) in [
        ("rules_domain", "D4096.bench.test", None, Some(8192)),
        ("rules_ipv4", "", Some([10, 16, 0, 42]), Some(8193)),
        (
            "rules_miss",
            "d5000.bench.test",
            Some([10, 19, 136, 42]),
            None,
        ),
    ] {
        let meta = Metadata {
            host: host.into(),
            dst_ip: ip.map(Into::into),
            ..Default::default()
        };
        bench.measure(name, expected, || {
            table.first_indexed_match(black_box(&meta), 0)
        });
    }
}

fn hosts(bench: &Bench) {
    let mut hosts = HostsTable::new(false);
    for i in 0..1024 {
        hosts
            .insert_str(&format!("d{i}.bench.test"), "192.0.2.1")
            .unwrap();
    }
    hosts.insert_str("*.cdn.test", "192.0.2.2").unwrap();
    for (name, host, ip) in [
        ("hosts_exact", "d512.bench.test", Some("192.0.2.1")),
        ("hosts_wildcard", "assets.cdn.test", Some("192.0.2.2")),
        ("hosts_miss", "d1024.bench.test", None),
    ] {
        let expected = ip.map(|ip| vec![HostValue::Ip(ip.parse().unwrap())]);
        bench.measure(name, expected, || hosts.lookup(black_box(host)));
    }
}

fn socks5(bench: &Bench) {
    let payload = [0x5a; 1200];
    for (name, host) in [
        ("socks5_udp_decode_ipv6", "2001:db8::1"),
        ("socks5_udp_decode_domain", "api.bench.test"),
    ] {
        let addr = SocksAddr::parse_host_port(host, 443);
        let packet = encode_udp_packet(&addr, &payload).unwrap();
        bench.measure(name, (addr, payload.as_slice()), || {
            decode_udp_packet(black_box(packet.as_slice())).unwrap()
        });
    }
}

fn main() {
    // Cargo also runs harness-free benches under `test --all-targets`, without `--bench`.
    let quick = !std::env::args_os().any(|arg| arg == "--bench")
        || std::env::args_os().any(|arg| arg == "--quick");
    let bench = if quick {
        Bench {
            samples: 5,
            ops: 4096,
        }
    } else {
        Bench {
            samples: 11,
            ops: 131_072,
        }
    };
    println!("case,samples,ops_per_sample,median_ns_per_op");
    rules(&bench);
    hosts(&bench);
    socks5(&bench);
}
