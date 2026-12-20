//! In-process counterpart to tests/fixtures/rule-lookup.go. Excludes parsing and sockets.
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use mahoro_common::metadata::Metadata;
use mahoro_rules::rule::parser::parse_rule_line;
use mahoro_rules::rule::{CompiledRuleTable, RuleWrapper, now_unix_secs};

fn main() {
    for size in [100usize, 10_000, 100_000] {
        let rules = (0..size)
            .map(|i| {
                let line = format!("DOMAIN-SUFFIX,d{i}.bench.test,DIRECT");
                Arc::new(RuleWrapper::new(parse_rule_line(&line, None).unwrap()))
            })
            .collect();
        let table = CompiledRuleTable::new(rules);
        assert!(table.is_indexed());
        for target in [0, size / 2, size - 1, size] {
            let meta = Metadata {
                host: format!("www.d{target}.bench.test"),
                ..Default::default()
            };
            let n = 4_000_000 / size;
            let start = Instant::now();
            for _ in 0..n {
                let now = now_unix_secs();
                let hit = table.first_indexed_match(black_box(&meta), 0);
                table.record_prefix_misses(hit.unwrap_or(size), now);
                if let Some(idx) = hit {
                    table.rules()[idx].record_hit_at(now);
                }
                assert_eq!(hit.unwrap_or(size), target);
            }
            let lookup = start.elapsed();
            let flush = Instant::now();
            table.flush_pending_misses();
            let materialize = flush.elapsed();
            let hits: u64 = table.rules().iter().map(|r| r.hit_count()).sum();
            let misses: u64 = table.rules().iter().map(|r| r.miss_count()).sum();
            println!(
                "{size},{target},{n},{},{},{hits},{misses}",
                lookup.as_nanos(),
                materialize.as_nanos()
            );
        }
    }
}
