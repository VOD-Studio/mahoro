//! Linux heap worker for tests/parity/benchmark-rule-memory.py. Generate
//! fixtures in a different process so their allocations never affect the HWM.
#[path = "rule_memory/fixtures.rs"]
mod fixtures;
#[path = "rule_memory/meter.rs"]
mod meter;

use std::error::Error;
use std::fs;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use mahoro_common::metadata::Metadata;
use mahoro_rules::geodata::loader::{load_ip_standard, load_site_standard};
use mahoro_rules::geodata::router::{
    Cidr, Domain, DomainMatcher, GeoIpMatcher, IpMatcher, SuccinctDomainMatcher,
};
use mahoro_rules::mrs::MrsRuleset;
use mahoro_rules::rule::parser::RuleFields;
use mahoro_rules::rule::{CompiledRuleTable, Rule, RuleWrapper};
use serde::Serialize;

use fixtures::{Fixture, target};
use meter::{Heap, Phase, Process};

type Result<T, E = Box<dyn Error>> = std::result::Result<T, E>;

enum Decoded {
    Table(Vec<Arc<RuleWrapper>>),
    GeoSite(Vec<Domain>),
    GeoIp(Vec<Cidr>),
    // MRS stores the ready-to-query index. Its reader builds auxiliary
    // structures during decoding; do not recompile it via a text dump.
    Mrs(MrsRuleset),
}

enum Generation {
    Table(CompiledRuleTable),
    GeoSite(SuccinctDomainMatcher),
    GeoIp(GeoIpMatcher),
    Mrs(MrsRuleset),
}

fn decode(path: &str, data: Fixture<'_>, old: Option<&CompiledRuleTable>) -> Result<Decoded> {
    let bytes = fs::read(path).unwrap();
    if let Some(behavior) = data.behavior() {
        return Ok(Decoded::Mrs(MrsRuleset::decode_mrs(&bytes, behavior)?));
    }
    match data.kind {
        "geosite" => Ok(Decoded::GeoSite(load_site_standard(&bytes, "ZZ")?)),
        "geoip" => Ok(Decoded::GeoIp(load_ip_standard(&bytes, "ZZ")?)),
        _ => {
            let mut rules = Vec::with_capacity(data.size);
            for (i, line) in std::str::from_utf8(&bytes)?.lines().enumerate() {
                let previous = old
                    .and_then(|table| table.rules().get(i))
                    .map(|r| r.unwrap_inner());
                let rule = RuleFields::parse(line, true).compile_reusing(None, previous)?;
                rules.push(Arc::new(RuleWrapper::new(rule)));
            }
            Ok(Decoded::Table(rules))
        }
    }
}

impl Decoded {
    fn index(self, old: Option<&CompiledRuleTable>) -> Result<Generation> {
        Ok(match self {
            Self::Table(rules) => Generation::Table(CompiledRuleTable::compile(rules, old)),
            Self::GeoSite(entries) => {
                Generation::GeoSite(SuccinctDomainMatcher::from_domains(&entries)?)
            }
            Self::GeoIp(entries) => Generation::GeoIp(GeoIpMatcher::from_cidrs(&entries)?),
            Self::Mrs(rules) => Generation::Mrs(rules),
        })
    }
}

impl Generation {
    fn lookup(&self, m: &Metadata) -> Option<usize> {
        match self {
            Self::Table(table) => return table.first_indexed_match(m, 0),
            Self::GeoSite(site) => site.apply_domain(&m.host),
            Self::GeoIp(ip) => ip.match_ip(m.dst_ip.unwrap()),
            Self::Mrs(mrs) => m
                .dst_ip
                .map_or_else(|| mrs.match_domain(&m.host), |ip| mrs.match_ip(ip)),
        }
        .then_some(0)
    }

    fn check(&self, actual: Option<usize>, expected: Option<usize>) {
        if let Self::Table(table) = self {
            assert_eq!(actual, expected);
            if let Some(i) = actual {
                assert_eq!(table.rules()[i].adapter(), target(i));
            }
        } else {
            assert_eq!(actual.is_some(), expected.is_some());
        }
    }

    fn verify(&self, data: Fixture<'_>, full: bool) {
        let count = match self {
            Self::Table(table) => table.rules().len(),
            Self::GeoSite(site) => site.count(),
            Self::GeoIp(ip) => ip.count(),
            Self::Mrs(mrs) => mrs.count(),
        };
        assert_eq!(count, data.size);
        let last = data.size - 1;
        for i in (0..if full { data.size } else { 9 }).chain([last / 2, last]) {
            let (m, expected) = data.query(i, 0);
            self.check(self.lookup(&m), expected);
            if i < 9 || i == last || i == last / 2 {
                for variant in 1..=2 {
                    let (m, expected) = data.query(i, variant);
                    self.check(self.lookup(&m), expected);
                }
            }
        }
        // A reader of the old generation must not see the replacement and
        // the partially replaced generation must not retain removed keys.
        let other = Fixture {
            partial: !data.partial,
            ..data
        };
        for i in (8..data.size)
            .step_by(11)
            .take(if full { data.size } else { 1 })
        {
            assert_eq!(self.lookup(&other.query(i, 0).0), None);
        }
    }

    fn time(&self, data: Fixture<'_>, samples: usize) -> [u128; 2] {
        let mut times = Vec::with_capacity(samples);
        let mut state = data.seed;
        for _ in 0..samples {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            let (m, expected) = data.query(state as usize % data.size, (state >> 16) as usize % 3);
            let start = Instant::now();
            let hit = black_box(self.lookup(black_box(&m)));
            times.push(start.elapsed().as_nanos());
            self.check(hit, expected);
        }
        times.sort_unstable();
        [
            times[(samples - 1) / 2],
            times[(samples * 99).div_ceil(100) - 1],
        ]
    }
}

#[derive(Serialize)]
struct Load {
    operation: &'static str,
    decode: Phase,
    index: Option<Phase>,
    publish: Option<Phase>,
    reclaim: Phase,
    lookup_p50_ns: u128,
    lookup_p99_ns: u128,
}

fn run(mut data: Fixture<'_>, samples: usize) {
    let mut active: Option<Arc<Generation>> = None;
    let mut loads = Vec::with_capacity(5);
    let idle = Process::sample();
    let heap = Heap::now();
    for operation in ["cold", "unchanged-1", "unchanged-2", "partial", "malformed"] {
        let reader = active.clone();
        let old = match reader.as_deref() {
            Some(Generation::Table(table)) => Some(table),
            _ => None,
        };
        let path = match operation {
            "malformed" | "partial" => operation,
            _ => "original",
        };
        let (decoded, decode) = heap.measure(|| match decode(path, data, old) {
            Ok(decoded) => Some(decoded),
            Err(_) if operation == "malformed" => None,
            Err(error) => panic!("{operation}: {error}"),
        });
        let (index, publish, reclaim) = if operation == "malformed" {
            assert!(decoded.is_none());
            assert!(Arc::ptr_eq(
                reader.as_ref().unwrap(),
                active.as_ref().unwrap()
            ));
            (None, None, heap.measure(|| drop(reader)).1)
        } else {
            let decoded = decoded.unwrap();
            let (built, index) = heap.measure(|| decoded.index(old).unwrap());
            let (_, publish) = heap.measure(|| active = Some(Arc::new(built)));
            if let Some(old) = &reader {
                old.verify(data, false);
            }
            let (_, reclaim) = heap.measure(|| drop(reader));
            data.partial = operation == "partial";
            (Some(index), Some(publish), reclaim)
        };
        let current = active.as_ref().unwrap();
        current.verify(data, matches!(operation, "cold" | "partial"));
        let [lookup_p50_ns, lookup_p99_ns] = current.time(data, samples);
        loads.push(Load {
            operation,
            decode,
            index,
            publish,
            reclaim,
            lookup_p50_ns,
            lookup_p99_ns,
        });
    }
    println!(
        "{}",
        serde_json::json!({
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
            "low_memory": cfg!(feature = "low-memory"), "idle": idle, "loads": loads,
        })
    );
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let data = Fixture {
        kind: &args[2],
        size: args[3].parse().unwrap(),
        seed: args[4].parse().unwrap(),
        partial: false,
    };
    assert!((16..=1_000_000).contains(&data.size));
    match args[1].as_str() {
        "generate" => {
            fs::write("original", data.generate()).unwrap();
            let mut bytes = Fixture {
                partial: true,
                ..data
            }
            .generate();
            fs::write("partial", &bytes).unwrap();
            if matches!(data.kind, "domain" | "cidr" | "mixed") {
                bytes.extend_from_slice(b"IP-CIDR,invalid,DIRECT,no-resolve\n");
            } else {
                bytes.truncate(bytes.len() / 2);
            }
            fs::write("malformed", bytes).unwrap();
        }
        "run" => run(data, args[5].parse().unwrap()),
        _ => panic!("use tests/parity/benchmark-rule-memory.py"),
    }
}
