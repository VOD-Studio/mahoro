//! Order-preserving rule index and O(1) lazy miss accounting for top-level rule lists.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hashbrown::HashTable;
use mahoro_common::atomic::AtomicU64;
use mahoro_common::metadata::Metadata;

use crate::cidr::IpPrefix;
use crate::rule::{RuleIndexKind, RuleWrapper};

/// Minimum number of indexable rules required before allocating hash/trie indexes.
const INDEX_THRESHOLD: usize = 16;
const NONE_IDX: u32 = u32::MAX;

// The first position uniquely identifies a group. Only duplicates need a
// side entry, and the common enabled-first lookup never probes this map.
type Duplicates = HashMap<u32, Vec<u32>>;

#[derive(Debug, Clone, Copy)]
struct RuleSlot(u32);

impl RuleSlot {
    fn push(self, idx: u32, duplicates: &mut Duplicates) {
        duplicates.entry(self.0).or_default().push(idx);
    }

    fn first_enabled(
        self,
        rules: &[Arc<RuleWrapper>],
        duplicates: &Duplicates,
        min_idx: usize,
    ) -> Option<usize> {
        let first = self.0 as usize;
        if first >= min_idx && !rules[first].is_disabled() {
            return Some(first);
        }
        duplicates
            .get(&self.0)?
            .iter()
            .map(|&idx| idx as usize)
            .find(|&idx| idx >= min_idx && !rules[idx].is_disabled())
    }
}

/// Store only rule numbers in the hash table. The first rule owns the key;
/// duplicate slots remain valid even when that rule is disabled.
#[derive(Debug, Default)]
struct DomainIndex {
    slots: HashTable<RuleSlot>,
    hash: RandomState,
    min_len: usize,
    max_len: usize,
}

impl DomainIndex {
    fn with_capacity(n: usize) -> Self {
        Self {
            slots: HashTable::with_capacity(n),
            min_len: usize::MAX,
            ..Self::default()
        }
    }

    fn key<'a>(slot: &RuleSlot, rules: &'a [Arc<RuleWrapper>]) -> &'a str {
        match rules[slot.0 as usize].unwrap_inner().index_kind() {
            Some(RuleIndexKind::Domain(key) | RuleIndexKind::DomainSuffix(key)) => key,
            _ => unreachable!("non-domain rule in domain index"),
        }
    }

    fn insert(
        &mut self,
        key: &str,
        idx: u32,
        rules: &[Arc<RuleWrapper>],
        overflow: &mut Duplicates,
    ) {
        self.min_len = self.min_len.min(key.len());
        self.max_len = self.max_len.max(key.len());
        let hash = self.hash.hash_one(key);
        if let Some(slot) = self.slots.find(hash, |s| Self::key(s, rules) == key) {
            slot.push(idx, overflow);
        } else {
            self.slots.insert_unique(hash, RuleSlot(idx), |s| {
                self.hash.hash_one(Self::key(s, rules))
            });
        }
    }

    fn get(&self, key: &str, rules: &[Arc<RuleWrapper>]) -> Option<RuleSlot> {
        if key.len() < self.min_len || key.len() > self.max_len {
            return None;
        }
        self.slots
            .find(self.hash.hash_one(key), |s| Self::key(s, rules) == key)
            .copied()
    }
}

#[derive(Debug, Clone, Copy)]
struct CidrNode {
    children: [u32; 2],
    slot: RuleSlot,
}

impl CidrNode {
    const fn empty() -> Self {
        Self {
            children: [NONE_IDX, NONE_IDX],
            slot: RuleSlot(NONE_IDX),
        }
    }
}

/// Compact flat binary prefix trie returning the smallest enabled matching rule index.
#[derive(Debug, Default)]
struct IpCidrTrie {
    nodes: Vec<CidrNode>,
    overflow: Duplicates,
    shared_prefix: u128,
    shared_bits: u32,
}

impl IpCidrTrie {
    fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    fn finish(&mut self) {
        // A common leading path has consecutive nodes from the first
        // insertion. Stop at *any* rule, including a disabled one: the
        // wrapper can change independently of this immutable index.
        for node in &self.nodes {
            if node.slot.0 != NONE_IDX {
                break;
            }
            let bit = match node.children {
                [NONE_IDX, NONE_IDX] => break,
                [_, NONE_IDX] => 0,
                [NONE_IDX, _] => 1,
                _ => break,
            };
            self.shared_prefix = (self.shared_prefix << 1) | bit;
            self.shared_bits += 1;
        }
        self.nodes.shrink_to_fit();
    }

    fn insert_v4(&mut self, addr: u32, bits: u8, rule_idx: u32) {
        if self.nodes.is_empty() {
            self.nodes.push(CidrNode::empty());
        }
        let mut node = 0usize;
        for shift in (32 - u32::from(bits)..32).rev() {
            let bit = ((addr >> shift) & 1) as usize;
            let next = self.nodes[node].children[bit];
            if next == NONE_IDX {
                let created = self.nodes.len() as u32;
                self.nodes.push(CidrNode::empty());
                self.nodes[node].children[bit] = created;
                node = created as usize;
            } else {
                node = next as usize;
            }
        }
        self.push_rule(node, rule_idx);
    }

    fn insert_v6(&mut self, addr: u128, bits: u8, rule_idx: u32) {
        if self.nodes.is_empty() {
            self.nodes.push(CidrNode::empty());
        }
        let mut node = 0usize;
        for shift in (128 - u32::from(bits)..128).rev() {
            let bit = ((addr >> shift) & 1) as usize;
            let next = self.nodes[node].children[bit];
            if next == NONE_IDX {
                let created = self.nodes.len() as u32;
                self.nodes.push(CidrNode::empty());
                self.nodes[node].children[bit] = created;
                node = created as usize;
            } else {
                node = next as usize;
            }
        }
        self.push_rule(node, rule_idx);
    }

    fn push_rule(&mut self, node: usize, rule_idx: u32) {
        let slot = &mut self.nodes[node].slot;
        if slot.0 == NONE_IDX {
            *slot = RuleSlot(rule_idx);
        } else {
            slot.push(rule_idx, &mut self.overflow);
        }
    }

    fn best_on_node(
        &self,
        node: usize,
        rules: &[Arc<RuleWrapper>],
        min_idx: usize,
        best: &mut Option<usize>,
    ) {
        let slot = self.nodes[node].slot;
        if slot.0 != NONE_IDX
            && let Some(idx) = slot.first_enabled(rules, &self.overflow, min_idx)
        {
            *best = Some(best.map_or(idx, |prev| prev.min(idx)));
        }
    }

    fn match_v4(&self, addr: u32, rules: &[Arc<RuleWrapper>], min_idx: usize) -> Option<usize> {
        let remaining = 32 - self.shared_bits;
        if self.shared_bits != 0 && addr >> remaining != self.shared_prefix as u32 {
            return None;
        }
        let mut best = None;
        let mut node = self.shared_bits as usize;
        self.best_on_node(node, rules, min_idx, &mut best);
        for shift in (0..remaining).rev() {
            let bit = ((addr >> shift) & 1) as usize;
            let next = self.nodes[node].children[bit];
            if next == NONE_IDX {
                break;
            }
            node = next as usize;
            self.best_on_node(node, rules, min_idx, &mut best);
        }
        best
    }

    fn match_v6(&self, addr: u128, rules: &[Arc<RuleWrapper>], min_idx: usize) -> Option<usize> {
        let remaining = 128 - self.shared_bits;
        if self.shared_bits != 0 && addr >> remaining != self.shared_prefix {
            return None;
        }
        let mut best = None;
        let mut node = self.shared_bits as usize;
        self.best_on_node(node, rules, min_idx, &mut best);
        for shift in (0..remaining).rev() {
            let bit = ((addr >> shift) & 1) as usize;
            let next = self.nodes[node].children[bit];
            if next == NONE_IDX {
                break;
            }
            node = next as usize;
            self.best_on_node(node, rules, min_idx, &mut best);
        }
        best
    }
}

/// Compiled rule table preserving exact rule priority and `GET /rules` hit/miss counters.
#[derive(Debug)]
pub struct CompiledRuleTable {
    rules: Vec<Arc<RuleWrapper>>,
    index: Option<Arc<RuleIndex>>,
    fallback: Vec<usize>,
    /// Slot i represents one miss for every enabled rule in 0..=i.
    pending: Box<[PrefixMiss]>,
    pending_end: AtomicUsize,
}

#[derive(Debug, Default)]
struct PrefixMiss {
    count: AtomicU64,
    at: AtomicU64,
}

/// Only positions and patterns survive reload. Targets, disable flags and
/// counters are always read from the current generation's wrappers.
#[derive(Debug)]
struct RuleIndex {
    domains: DomainIndex,
    domain_suffixes: DomainIndex,
    str_overflow: Duplicates,
    dst_cidr_v4: IpCidrTrie,
    dst_cidr_v6: IpCidrTrie,
    src_cidr_v4: IpCidrTrie,
    src_cidr_v6: IpCidrTrie,
}

impl Default for CompiledRuleTable {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl CompiledRuleTable {
    /// Compiles `rules` into an order-preserving lookup table.
    #[must_use]
    pub fn new(rules: Vec<Arc<RuleWrapper>>) -> Self {
        Self::compile(rules, None)
    }

    /// Reuse the immutable lookup structures only when every indexed pattern
    /// and fallback position agrees, including duplicate and source-IP rules.
    #[must_use]
    pub fn compile(rules: Vec<Arc<RuleWrapper>>, previous: Option<&Self>) -> Self {
        let len = rules.len();
        let pending = (0..len).map(|_| PrefixMiss::default()).collect();
        let pending_end = AtomicUsize::new(0);

        if let Some(old) = previous
            && let Some(index) = &old.index
            && old.rules.len() == len
            && rules.iter().zip(&old.rules).all(|(a, b)| {
                let (a, b) = (a.unwrap_inner(), b.unwrap_inner());
                Arc::ptr_eq(a, b) || a.index_kind() == b.index_kind()
            })
        {
            return Self {
                rules,
                index: Some(index.clone()),
                fallback: old.fallback.clone(),
                pending,
                pending_end,
            };
        }

        let mut domain_count = 0usize;
        let mut suffix_count = 0usize;
        let mut cidr_count = 0usize;
        for rule in &rules {
            match rule.unwrap_inner().index_kind() {
                Some(RuleIndexKind::Domain(_)) => domain_count += 1,
                Some(RuleIndexKind::DomainSuffix(_)) => suffix_count += 1,
                Some(RuleIndexKind::IpCidrNoResolve { .. }) => cidr_count += 1,
                None => {}
            }
        }
        let indexable_count = domain_count + suffix_count + cidr_count;

        if indexable_count < INDEX_THRESHOLD || len > u32::MAX as usize {
            return Self {
                rules,
                index: None,
                fallback: (0..len).collect(),
                pending,
                pending_end,
            };
        }

        let mut domains = DomainIndex::with_capacity(domain_count);
        let mut domain_suffixes = DomainIndex::with_capacity(suffix_count);
        let mut str_overflow = Duplicates::new();
        let mut dst_cidr_v4 = IpCidrTrie::default();
        let mut dst_cidr_v6 = IpCidrTrie::default();
        let mut src_cidr_v4 = IpCidrTrie::default();
        let mut src_cidr_v6 = IpCidrTrie::default();
        let mut fallback = Vec::with_capacity(len - indexable_count);

        for (idx, rule) in rules.iter().enumerate() {
            let idx32 = idx as u32;
            match rule.unwrap_inner().index_kind() {
                Some(RuleIndexKind::Domain(domain)) => {
                    domains.insert(domain, idx32, &rules, &mut str_overflow);
                }
                Some(RuleIndexKind::DomainSuffix(suffix)) => {
                    domain_suffixes.insert(suffix, idx32, &rules, &mut str_overflow);
                }
                Some(RuleIndexKind::IpCidrNoResolve {
                    prefix,
                    is_source_ip,
                }) => insert_cidr(
                    prefix,
                    idx32,
                    if is_source_ip {
                        (&mut src_cidr_v4, &mut src_cidr_v6)
                    } else {
                        (&mut dst_cidr_v4, &mut dst_cidr_v6)
                    },
                ),
                None => fallback.push(idx),
            }
        }

        // No nodes can be inserted after publication. Avoid carrying the
        // final growth slack through every generation that reuses this index.
        for trie in [
            &mut dst_cidr_v4,
            &mut dst_cidr_v6,
            &mut src_cidr_v4,
            &mut src_cidr_v6,
        ] {
            trie.finish();
        }

        Self {
            rules,
            index: Some(Arc::new(RuleIndex {
                domains,
                domain_suffixes,
                str_overflow,
                dst_cidr_v4,
                dst_cidr_v6,
                src_cidr_v4,
                src_cidr_v6,
            })),
            fallback,
            pending,
            pending_end,
        }
    }

    #[must_use]
    pub fn rules(&self) -> &[Arc<RuleWrapper>] {
        &self.rules
    }

    #[must_use]
    pub const fn is_indexed(&self) -> bool {
        self.index.is_some()
    }

    #[must_use]
    pub fn fallback(&self) -> &[usize] {
        &self.fallback
    }

    /// Finds the earliest enabled indexed rule (`>= min_idx`) matching `metadata`.
    #[must_use]
    pub fn first_indexed_match(&self, metadata: &Metadata, min_idx: usize) -> Option<usize> {
        let index = self.index.as_ref()?;
        let mut best: Option<usize> = None;

        let host = metadata.rule_host();
        if !index.domains.slots.is_empty() || !index.domain_suffixes.slots.is_empty() {
            let mut stack_buf = [0u8; 256];
            let owned;
            let lower: &str = if !host.is_ascii() {
                owned = crate::case::go_to_lower(host);
                &owned
            } else if host.bytes().all(|b| !b.is_ascii_uppercase()) {
                host
            } else if host.len() <= stack_buf.len() {
                for (dst, &src) in stack_buf[..host.len()].iter_mut().zip(host.as_bytes()) {
                    *dst = src.to_ascii_lowercase();
                }
                std::str::from_utf8(&stack_buf[..host.len()])
                    .expect("ASCII lowercase preserves UTF-8")
            } else {
                owned = host.to_ascii_lowercase();
                &owned
            };

            // A match at the lower bound wins outright, even over a more
            // specific suffix or exact match later in the index.
            if let Some(rule) = self.rules.get(min_idx)
                && !rule.is_disabled()
            {
                match rule.unwrap_inner().index_kind() {
                    Some(RuleIndexKind::Domain(key)) if lower == key => return Some(min_idx),
                    Some(RuleIndexKind::DomainSuffix(key))
                        if lower
                            .strip_suffix(key)
                            .is_some_and(|head| head.is_empty() || head.ends_with('.')) =>
                    {
                        return Some(min_idx);
                    }
                    _ => {}
                }
            }

            if let Some(slot) = index.domains.get(lower, &self.rules)
                && let Some(idx) = slot.first_enabled(&self.rules, &index.str_overflow, min_idx)
            {
                best = Some(idx);
            }

            let mut suffix = lower;
            while suffix.len() >= index.domain_suffixes.min_len {
                if let Some(slot) = index.domain_suffixes.get(suffix, &self.rules)
                    && let Some(idx) = slot.first_enabled(&self.rules, &index.str_overflow, min_idx)
                {
                    best = Some(best.map_or(idx, |prev| prev.min(idx)));
                }
                if best == Some(min_idx) {
                    return best;
                }
                let Some((_, tail)) = suffix.split_once('.') else {
                    break;
                };
                suffix = tail;
            }
        }

        if let Some(dst_ip) = metadata.dst_ip
            && let Some(idx) = self.first_dst_ip_match(dst_ip, min_idx)
        {
            best = Some(best.map_or(idx, |prev| prev.min(idx)));
        }

        if let Some(src_ip) = metadata.src_ip
            && let Some(idx) = match_ip_trie(
                src_ip,
                &index.src_cidr_v4,
                &index.src_cidr_v6,
                &self.rules,
                min_idx,
            )
        {
            best = Some(best.map_or(idx, |prev| prev.min(idx)));
        }

        best
    }

    /// Queries the `no-resolve` destination IP-CIDR index for `ip` at index `>= min_idx`.
    #[must_use]
    pub fn first_dst_ip_match(&self, ip: IpAddr, min_idx: usize) -> Option<usize> {
        let index = self.index.as_ref()?;
        match_ip_trie(
            ip,
            &index.dst_cidr_v4,
            &index.dst_cidr_v6,
            &self.rules,
            min_idx,
        )
    }

    /// Records one miss for every enabled rule in `0..end_exclusive` in O(1) time.
    pub fn record_prefix_misses(&self, end_exclusive: usize, now: u64) {
        let end = end_exclusive.min(self.pending.len());
        if end == 0 {
            return;
        }
        let slot = &self.pending[end - 1];
        if slot.at.load(Ordering::Relaxed) < now {
            slot.at.fetch_max(now, Ordering::Relaxed);
        }
        slot.count.fetch_add(1, Ordering::Relaxed);
        // Publish even if another writer covered a longer prefix: a concurrent
        // snapshot may already have claimed that earlier batch.
        self.pending_end.fetch_max(end, Ordering::Release);
    }

    /// Materializes all pending O(1) prefix misses into each `RuleWrapper`.
    pub fn flush_pending_misses(&self) {
        let end = self.pending_end.swap(0, Ordering::Acquire);
        let mut suffix_count = 0u64;
        let mut suffix_at = 0u64;
        for (slot, rule) in self.pending[..end].iter().zip(&self.rules).rev() {
            if slot.count.load(Ordering::Relaxed) != 0 {
                let count = slot.count.swap(0, Ordering::Relaxed);
                if count != 0 {
                    suffix_count = suffix_count.saturating_add(count);
                    // Keep the monotone timestamp for writers racing this drain.
                    suffix_at = suffix_at.max(slot.at.load(Ordering::Relaxed));
                }
            }
            if suffix_count != 0 && !rule.is_disabled() {
                rule.add_misses(suffix_count, suffix_at);
            }
        }
    }

    /// Flushes pending misses before mutating rule disable flags so disabled rules
    /// never lose prior misses or receive subsequent ones.
    pub fn set_rules_disabled(&self, updates: &HashMap<usize, bool>) {
        self.flush_pending_misses();
        for (&idx, &disabled) in updates {
            if let Some(rule) = self.rules.get(idx) {
                rule.set_disabled(disabled);
            }
        }
    }
}

fn insert_cidr(prefix: IpPrefix, idx: u32, (v4, v6): (&mut IpCidrTrie, &mut IpCidrTrie)) {
    match prefix.addr() {
        IpAddr::V4(ip) => v4.insert_v4(u32::from(ip), prefix.bits(), idx),
        IpAddr::V6(ip) => v6.insert_v6(u128::from(ip), prefix.bits(), idx),
    }
}

fn match_ip_trie(
    ip: IpAddr,
    v4: &IpCidrTrie,
    v6: &IpCidrTrie,
    rules: &[Arc<RuleWrapper>],
    min_idx: usize,
) -> Option<usize> {
    match ip {
        IpAddr::V4(addr) if !v4.is_empty() => v4.match_v4(u32::from(addr), rules, min_idx),
        IpAddr::V6(addr) if !v6.is_empty() => v6.match_v6(u128::from(addr), rules, min_idx),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use mahoro_common::metadata::Metadata;

    use super::CompiledRuleTable;
    use crate::rule::parser::parse_rule_line;
    use crate::rule::{RuleMatchHelper, RuleWrapper};

    fn build_table(lines: &[&str]) -> CompiledRuleTable {
        let wrapped: Vec<Arc<RuleWrapper>> = lines
            .iter()
            .map(|line| Arc::new(RuleWrapper::new(parse_rule_line(line, None).unwrap())))
            .collect();
        CompiledRuleTable::new(wrapped)
    }

    #[test]
    fn indexed_lookup_matches_linear_priority_and_respects_disabled_flags() {
        let mut lines: Vec<String> = (0..20)
            .map(|i| format!("DOMAIN-SUFFIX,s{i}.example.test,PROXY-{i}"))
            .collect();
        lines.push("DOMAIN,exact.example.test,EXACT-1".to_owned());
        lines.push("DOMAIN-SUFFIX,example.test,BROAD-SUFFIX".to_owned());
        lines.push("DOMAIN,exact.example.test,EXACT-2".to_owned());
        lines.push("IP-CIDR,198.51.100.0/24,CIDR-V4,no-resolve".to_owned());
        lines.push("IP-CIDR6,2001:db8::/32,CIDR-V6,no-resolve".to_owned());
        lines.push("SRC-IP-CIDR,10.0.0.0/8,SRC-LAN".to_owned());
        lines.push("MATCH,DIRECT".to_owned());

        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let table = build_table(&refs);
        assert!(table.is_indexed());

        // Uppercase exact domain hits EXACT-1 (idx 20), before BROAD-SUFFIX (idx 21) and EXACT-2 (idx 22).
        let meta = Metadata {
            host: "EXACT.EXAMPLE.TEST".to_owned(),
            ..Default::default()
        };
        assert_eq!(table.first_indexed_match(&meta, 0), Some(20));

        // Disabling idx 20 shifts the winning match to BROAD-SUFFIX (idx 21).
        table.set_rules_disabled(&HashMap::from([(20, true)]));
        assert_eq!(table.first_indexed_match(&meta, 0), Some(21));

        // Disabling idx 21 shifts the winning match to EXACT-2 (idx 22).
        table.set_rules_disabled(&HashMap::from([(21, true)]));
        assert_eq!(table.first_indexed_match(&meta, 0), Some(22));

        // IPv4 and IPv6 no-resolve CIDRs match exact indices.
        let ip4 = Metadata {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
            ..Default::default()
        };
        assert_eq!(table.first_indexed_match(&ip4, 0), Some(23));

        let ip6 = Metadata {
            dst_ip: Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())),
            ..Default::default()
        };
        assert_eq!(table.first_indexed_match(&ip6, 0), Some(24));

        // SRC-IP-CIDR matches source IP.
        let src = Metadata {
            src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            ..Default::default()
        };
        assert_eq!(table.first_indexed_match(&src, 0), Some(25));

        // Non-matching host returns None so fallback MATCH takes over.
        let miss = Metadata {
            host: "other.invalid".to_owned(),
            ..Default::default()
        };
        assert_eq!(table.first_indexed_match(&miss, 0), None);
        assert_eq!(table.fallback(), &[26]);
    }

    #[test]
    fn suffix_priority_checks_label_boundary_restart_and_disabled_rules() {
        let mut lines = vec!["DOMAIN-SUFFIX,test,FIRST", "DOMAIN,abtest,EXACT"];
        lines.extend(["DOMAIN-SUFFIX,example.test,LATER"; 16]);
        let table = build_table(&lines);
        let mut meta = Metadata {
            host: "abtest".into(),
            ..Default::default()
        };
        assert_eq!(table.first_indexed_match(&meta, 0), Some(1));
        meta.host = "WWW.Example.Test".into();
        assert_eq!(table.first_indexed_match(&meta, 0), Some(0));
        assert_eq!(table.first_indexed_match(&meta, 2), Some(2));
        table.set_rules_disabled(&HashMap::from([(0, true)]));
        assert_eq!(table.first_indexed_match(&meta, 0), Some(2));
    }

    #[test]
    fn overlapping_prefixes_charge_each_batch_once() {
        let table = build_table(&["DOMAIN,a,DIRECT", "DOMAIN,b,DIRECT", "MATCH,DIRECT"]);
        for (end, at) in [(usize::MAX, 1), (1, 3), (2, 2), (0, 9)] {
            table.record_prefix_misses(end, at);
        }
        table.flush_pending_misses();
        table.record_prefix_misses(1, 4);
        table.flush_pending_misses();
        table.flush_pending_misses();
        let stats: Vec<_> = table
            .rules()
            .iter()
            .map(|rule| (rule.miss_count(), rule.miss_at()))
            .collect();
        assert_eq!(stats, [(4, 4), (2, 2), (1, 1)]);
    }

    #[test]
    fn lazy_prefix_misses_match_linear_counters_across_disable_changes() {
        let mut lines: Vec<String> = (0..18)
            .map(|i| format!("DOMAIN,d{i}.test,DIRECT"))
            .collect();
        lines.push("MATCH,DIRECT".to_owned());
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let table = build_table(&refs);

        // First match hits rule 5 at t=100 -> rules 0..5 miss once at 100.
        table.record_prefix_misses(5, 100);
        table.rules()[5].record_hit_at(100);

        // Disable rule 2 (must flush prior miss to rule 2 first!).
        table.set_rules_disabled(&HashMap::from([(2, true)]));

        // Second match hits rule 18 at t=200 -> enabled rules in 0..18 miss once at 200 (rule 2 skipped!).
        table.record_prefix_misses(18, 200);
        table.rules()[18].record_hit_at(200);

        table.flush_pending_misses();

        assert_eq!(table.rules()[0].miss_count(), 2);
        assert_eq!(table.rules()[0].miss_at(), 200);
        assert_eq!(table.rules()[2].miss_count(), 1);
        assert_eq!(table.rules()[2].miss_at(), 100);
        assert_eq!(table.rules()[5].hit_count(), 1);
        assert_eq!(table.rules()[5].miss_count(), 1);
        assert_eq!(table.rules()[5].miss_at(), 200);
        assert_eq!(table.rules()[10].miss_count(), 1);
        assert_eq!(table.rules()[10].miss_at(), 200);
        assert_eq!(table.rules()[18].hit_count(), 1);
        assert_eq!(table.rules()[18].miss_count(), 0);
    }

    #[test]
    fn leading_dot_suffix_stays_in_fallback_and_matches_exact_semantics() {
        let mut lines: Vec<String> = (0..18)
            .map(|i| format!("DOMAIN,d{i}.test,DIRECT"))
            .collect();
        lines.push("DOMAIN-SUFFIX,.example.test,DOT".to_owned());
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let table = build_table(&refs);
        assert_eq!(table.fallback(), &[18]);

        let mut helper = RuleMatchHelper::default();
        let mut m1 = Metadata {
            host: "a.example.test".to_owned(),
            ..Default::default()
        };
        assert!(
            !table.rules()[18]
                .unwrap_inner()
                .matches(&mut m1, &mut helper)
                .0
        );
        let mut m2 = Metadata {
            host: ".example.test".to_owned(),
            ..Default::default()
        };
        assert!(
            table.rules()[18]
                .unwrap_inner()
                .matches(&mut m2, &mut helper)
                .0
        );
    }
}
