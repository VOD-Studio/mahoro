//! Order-preserving multi-index rule engine and O(1) lazy miss accounting.
//!
//! Indexes all side-effect-free rule types (`DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`,
//! `DOMAIN-REGEX` (RE2-compatible), `DOMAIN-WILDCARD`, `no-resolve` `IP-CIDR`/`SRC-IP-CIDR`,
//! `DST-PORT`/`SRC-PORT`/`IN-PORT`, `NETWORK`, `IN-TYPE`, `DSCP`) while preserving exact
//! rule priority, duplicate handling, runtime disable toggles, and `GET /rules` counters.

use std::collections::HashMap as StdHashMap;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use foldhash::fast::RandomState as FastRandomState;
use hashbrown::{HashMap, HashTable};
use mahoro_common::atomic::AtomicU64;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use regex::{RegexSet, RegexSetBuilder};

use crate::cidr::IpPrefix;
use crate::rule::{PortRuleKind, Rule, RuleIndexKind, RuleWrapper};
use crate::wildcard;

/// Minimum number of indexable rules required before allocating hash/trie/automaton indexes.
const INDEX_THRESHOLD: usize = 8;
const NONE_IDX: u32 = u32::MAX;
const AC_DFA_MAX_PATTERN_BYTES: usize = if cfg!(feature = "low-memory") {
    4_096
} else {
    32_768
};

fn build_fast_aho_corasick<I, P>(
    patterns: I,
    total_bytes: usize,
) -> Result<AhoCorasick, aho_corasick::BuildError>
where
    I: IntoIterator<Item = P> + Clone,
    P: AsRef<[u8]>,
{
    if total_bytes <= AC_DFA_MAX_PATTERN_BYTES
        && let Ok(dfa) = AhoCorasickBuilder::new()
            .kind(Some(AhoCorasickKind::DFA))
            .match_kind(MatchKind::Standard)
            .build(patterns.clone())
    {
        return Ok(dfa);
    }
    AhoCorasickBuilder::new()
        .match_kind(MatchKind::Standard)
        .build(patterns)
}

trait DisableCheck {
    const MAY_HAVE_DISABLED: bool;
    fn is_disabled(&self, idx: usize) -> bool;
}

pub(crate) struct NoDisabled;

impl DisableCheck for NoDisabled {
    const MAY_HAVE_DISABLED: bool = false;

    #[inline(always)]
    fn is_disabled(&self, _idx: usize) -> bool {
        false
    }
}

struct WrapperDisabled<'a>(&'a [Arc<RuleWrapper>]);

impl DisableCheck for WrapperDisabled<'_> {
    const MAY_HAVE_DISABLED: bool = true;

    #[inline(always)]
    fn is_disabled(&self, idx: usize) -> bool {
        self.0[idx].is_disabled()
    }
}

#[inline]
fn first_enabled_slot<D: DisableCheck>(
    first: u32,
    overflow: Option<&[u32]>,
    min_idx: usize,
    disabled: &D,
) -> Option<usize> {
    if first == NONE_IDX {
        return None;
    }
    let idx = first as usize;
    if idx >= min_idx && (!D::MAY_HAVE_DISABLED || !disabled.is_disabled(idx)) {
        return Some(idx);
    }
    let list = overflow?;
    if !D::MAY_HAVE_DISABLED {
        // Overflow lists are strictly ascending (inserted in rule index order).
        let pos = list.partition_point(|&v| (v as usize) < min_idx);
        return list.get(pos).map(|&v| v as usize);
    }
    list.iter()
        .map(|&v| v as usize)
        .find(|&v| v >= min_idx && !disabled.is_disabled(v))
}

#[inline]
fn update_best(best: &mut Option<usize>, candidate: usize) {
    *best = Some(best.map_or(candidate, |prev| prev.min(candidate)));
}

#[inline]
fn should_skip_index(
    min_rule: usize,
    max_rule: usize,
    min_idx: usize,
    best: Option<usize>,
) -> bool {
    min_rule == usize::MAX || max_rule < min_idx || best.is_some_and(|b| b <= min_rule)
}

#[derive(Debug, Clone, Copy)]
struct ArenaEntry {
    off: u32,
    len: u32,
    first: u32,
}

/// Flat contiguous-arena hash index for `DOMAIN` and `DOMAIN-SUFFIX` rules.
///
/// Storing keys in a single byte arena avoids chasing `Arc<RuleWrapper>` / `Arc<dyn Rule>`
/// pointers and vtable calls on every hash probe.
#[derive(Debug)]
struct DomainIndex {
    arena: Vec<u8>,
    entries: HashTable<ArenaEntry>,
    overflow: HashMap<u32, Vec<u32>, FastRandomState>,
    hash: FastRandomState,
    min_len: usize,
    max_len: usize,
    len_mask: u128,
    min_rule: usize,
    max_rule: usize,
}

impl Default for DomainIndex {
    fn default() -> Self {
        Self {
            arena: Vec::new(),
            entries: HashTable::new(),
            overflow: HashMap::with_hasher(FastRandomState::default()),
            hash: FastRandomState::default(),
            min_len: usize::MAX,
            max_len: 0,
            len_mask: 0,
            min_rule: usize::MAX,
            max_rule: 0,
        }
    }
}

impl DomainIndex {
    fn with_capacity(n: usize) -> Self {
        Self {
            arena: Vec::with_capacity(n.saturating_mul(20)),
            entries: HashTable::with_capacity(n),
            ..Self::default()
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    fn key<'a>(entry: &ArenaEntry, arena: &'a [u8]) -> &'a [u8] {
        let start = entry.off as usize;
        &arena[start..start + entry.len as usize]
    }

    fn insert(&mut self, key: &str, idx: u32) {
        let kb = key.as_bytes();
        let len = kb.len();
        self.min_len = self.min_len.min(len);
        self.max_len = self.max_len.max(len);
        if len < 128 {
            self.len_mask |= 1u128 << len;
        }
        let idx_usize = idx as usize;
        self.min_rule = self.min_rule.min(idx_usize);
        self.max_rule = self.max_rule.max(idx_usize);

        let hash = self.hash.hash_one(kb);
        let arena = &self.arena;
        if let Some(entry) = self.entries.find(hash, |e| Self::key(e, arena) == kb) {
            self.overflow.entry(entry.first).or_default().push(idx);
        } else {
            let off = u32::try_from(self.arena.len()).expect("domain index arena exceeds 4 GiB");
            self.arena.extend_from_slice(kb);
            let entry = ArenaEntry {
                off,
                len: len as u32,
                first: idx,
            };
            let arena = &self.arena;
            let hasher = &self.hash;
            self.entries
                .insert_unique(hash, entry, |e| hasher.hash_one(Self::key(e, arena)));
        }
    }

    fn finish(&mut self) {
        self.arena.shrink_to_fit();
    }

    #[inline]
    fn has_len(&self, len: usize) -> bool {
        if len < self.min_len || len > self.max_len {
            return false;
        }
        len >= 128 || (self.len_mask & (1u128 << len)) != 0
    }

    #[inline]
    fn get_enabled<D: DisableCheck>(
        &self,
        key: &[u8],
        min_idx: usize,
        disabled: &D,
    ) -> Option<usize> {
        if !self.has_len(key.len()) {
            return None;
        }
        let hash = self.hash.hash_one(key);
        let arena = &self.arena;
        let entry = self.entries.find(hash, |e| Self::key(e, arena) == key)?;
        let overflow = if self.overflow.is_empty() {
            None
        } else {
            self.overflow.get(&entry.first).map(Vec::as_slice)
        };
        first_enabled_slot(entry.first, overflow, min_idx, disabled)
    }
}

type PatternDuplicates = HashMap<u32, Vec<u32>, FastRandomState>;

/// Matchers see each pattern once. Duplicates are keyed by the first rule
/// position, not a matcher-local ID that changes when a set is split.
struct UniquePatterns<'a> {
    patterns: Vec<&'a str>,
    slots: Vec<u32>,
    overflow: PatternDuplicates,
}

impl<'a> UniquePatterns<'a> {
    fn new(items: &[(u32, &'a str)]) -> Self {
        let mut patterns = Vec::with_capacity(items.len());
        let mut slots = Vec::with_capacity(items.len());
        let mut overflow = PatternDuplicates::default();
        let mut seen = HashMap::with_capacity_and_hasher(items.len(), FastRandomState::default());
        for &(idx, pattern) in items {
            match seen.entry(pattern) {
                hashbrown::hash_map::Entry::Occupied(entry) => {
                    overflow.entry(*entry.get()).or_default().push(idx);
                }
                hashbrown::hash_map::Entry::Vacant(entry) => {
                    entry.insert(idx);
                    patterns.push(pattern);
                    slots.push(idx);
                }
            }
        }
        Self {
            patterns,
            slots,
            overflow,
        }
    }
}

#[inline]
fn first_enabled_pattern<D: DisableCheck>(
    first: u32,
    overflow: &PatternDuplicates,
    min_idx: usize,
    disabled: &D,
) -> Option<usize> {
    let duplicates = if overflow.is_empty() {
        None
    } else {
        overflow.get(&first).map(Vec::as_slice)
    };
    first_enabled_slot(first, duplicates, min_idx, disabled)
}

/// Multi-pattern Aho-Corasick index for `DOMAIN-KEYWORD` rules.
#[derive(Debug)]
struct KeywordIndex {
    ac: Option<AhoCorasick>,
    slots: Box<[u32]>,
    overflow: PatternDuplicates,
    min_rule: usize,
    max_rule: usize,
}

impl Default for KeywordIndex {
    fn default() -> Self {
        Self {
            ac: None,
            slots: Box::new([]),
            overflow: HashMap::with_hasher(FastRandomState::default()),
            min_rule: usize::MAX,
            max_rule: 0,
        }
    }
}

impl KeywordIndex {
    fn build(items: &[(u32, &str)], fallback: &mut Vec<usize>) -> Self {
        if items.is_empty() {
            return Self::default();
        }
        let UniquePatterns {
            patterns: unique,
            slots,
            overflow,
        } = UniquePatterns::new(items);
        // RuleIndex::build visits rules in source order, including duplicates.
        let min_rule = items[0].0 as usize;
        let max_rule = items[items.len() - 1].0 as usize;

        let total_bytes: usize = unique.iter().map(|s| s.len()).sum();
        match build_fast_aho_corasick(unique.iter().copied(), total_bytes) {
            Ok(ac) => Self {
                ac: Some(ac),
                slots: slots.into_boxed_slice(),
                overflow,
                min_rule,
                max_rule,
            },
            Err(_) => {
                for &(idx, _) in items {
                    fallback.push(idx as usize);
                }
                Self::default()
            }
        }
    }

    fn first_match<D: DisableCheck>(
        &self,
        lower: &str,
        min_idx: usize,
        best: &mut Option<usize>,
        disabled: &D,
    ) {
        let Some(ac) = &self.ac else {
            return;
        };
        if lower.is_empty() || should_skip_index(self.min_rule, self.max_rule, min_idx, *best) {
            return;
        }
        for mat in ac.find_overlapping_iter(lower) {
            let first = self.slots[mat.pattern().as_usize()];
            if let Some(idx) = first_enabled_pattern(first, &self.overflow, min_idx, disabled) {
                update_best(best, idx);
                if *best == Some(min_idx) {
                    return;
                }
            }
        }
    }
}

/// A compiled set and its original rule slots, for either text or byte matching.
#[derive(Debug)]
struct RegexChunk<S> {
    set: S,
    slots: Box<[u32]>,
    min_rule: usize,
    max_rule: usize,
}

/// Shared `RegexSet` index for RE2-compatible `DOMAIN-REGEX` rules.
#[derive(Debug)]
struct RegexIndex {
    chunks: Box<[RegexChunk<RegexSet>]>,
    overflow: PatternDuplicates,
    matches_empty: bool,
    min_rule: usize,
    max_rule: usize,
}

impl Default for RegexIndex {
    fn default() -> Self {
        Self {
            chunks: Box::new([]),
            overflow: HashMap::with_hasher(FastRandomState::default()),
            matches_empty: false,
            min_rule: usize::MAX,
            max_rule: 0,
        }
    }
}

impl RegexIndex {
    fn build(items: &[(u32, &str)], fallback: &mut Vec<usize>) -> Self {
        if items.is_empty() {
            return Self::default();
        }
        let UniquePatterns {
            patterns,
            slots,
            overflow,
        } = UniquePatterns::new(items);
        let mut chunks = Vec::new();
        compile_regex_chunks(
            &patterns,
            &slots,
            &overflow,
            &mut chunks,
            fallback,
            |patterns| {
                RegexSetBuilder::new(patterns)
                    .case_insensitive(true)
                    .build()
            },
        );
        let mut min_rule = usize::MAX;
        let mut max_rule = 0usize;
        let mut matches_empty = false;
        for chunk in &chunks {
            min_rule = min_rule.min(chunk.min_rule);
            max_rule = max_rule.max(chunk.max_rule);
            if chunk.set.is_match("") {
                matches_empty = true;
            }
        }
        Self {
            chunks: chunks.into_boxed_slice(),
            overflow,
            matches_empty,
            min_rule,
            max_rule,
        }
    }

    fn first_match<D: DisableCheck>(
        &self,
        lower: &str,
        min_idx: usize,
        best: &mut Option<usize>,
        disabled: &D,
    ) {
        if self.chunks.is_empty()
            || (lower.is_empty() && !self.matches_empty)
            || should_skip_index(self.min_rule, self.max_rule, min_idx, *best)
        {
            return;
        }
        match_regex_chunks(
            &self.chunks,
            &self.overflow,
            min_idx,
            best,
            disabled,
            |set| set.is_match(lower).then(|| set.matches(lower)),
        );
    }
}

// Split sets that exceed the regex compiler's limits. Only an individually
// unbuildable pattern (and all of its duplicates) needs linear evaluation.
fn compile_regex_chunks<P, S>(
    patterns: &[P],
    slots: &[u32],
    overflow: &PatternDuplicates,
    out: &mut Vec<RegexChunk<S>>,
    fallback: &mut Vec<usize>,
    build: impl Fn(&[P]) -> Result<S, regex::Error> + Copy,
) {
    if patterns.is_empty() {
        return;
    }
    match build(patterns) {
        Ok(set) => {
            let (min_rule, max_rule) = slot_bounds(slots, overflow);
            out.push(RegexChunk {
                set,
                slots: slots.into(),
                min_rule,
                max_rule,
            });
        }
        Err(_) if patterns.len() > 1 => {
            let mid = patterns.len() / 2;
            compile_regex_chunks(
                &patterns[..mid],
                &slots[..mid],
                overflow,
                out,
                fallback,
                build,
            );
            compile_regex_chunks(
                &patterns[mid..],
                &slots[mid..],
                overflow,
                out,
                fallback,
                build,
            );
        }
        Err(_) => {
            let first = slots[0];
            fallback.push(first as usize);
            if let Some(dups) = overflow.get(&first) {
                fallback.extend(dups.iter().map(|&idx| idx as usize));
            }
        }
    }
}

fn match_regex_chunks<S, M: IntoIterator<Item = usize>, D: DisableCheck>(
    chunks: &[RegexChunk<S>],
    overflow: &PatternDuplicates,
    min_idx: usize,
    best: &mut Option<usize>,
    disabled: &D,
    matches: impl Fn(&S) -> Option<M>,
) {
    for chunk in chunks {
        if should_skip_index(chunk.min_rule, chunk.max_rule, min_idx, *best) {
            continue;
        }
        let Some(hits) = matches(&chunk.set) else {
            continue;
        };
        for hit in hits {
            let first = chunk.slots[hit];
            if let Some(idx) = first_enabled_pattern(first, overflow, min_idx, disabled) {
                update_best(best, idx);
                if *best == Some(min_idx) {
                    return;
                }
            }
        }
    }
}

/// Candidate byte-wildcard verified when its required literal segment matches.
#[derive(Debug)]
struct WildcardCandidate {
    pattern: Box<[u8]>,
    first_slot: u32,
}

/// Shared `DOMAIN-WILDCARD` index combining a frequency-weighted literal DFA
/// prefilter (with exact `wildcard::match_bytes` verification) and byte-level
/// `RegexSet` fallback for literal-free wildcards (e.g. `*`, `?`, `a*b`).
#[derive(Debug)]
struct WildcardIndex {
    literal_ac: Option<AhoCorasick>,
    literal_buckets: Box<[Box<[WildcardCandidate]>]>,
    chunks: Box<[RegexChunk<regex::bytes::RegexSet>]>,
    overflow: PatternDuplicates,
    matches_empty: bool,
    min_rule: usize,
    max_rule: usize,
}

impl Default for WildcardIndex {
    fn default() -> Self {
        Self {
            literal_ac: None,
            literal_buckets: Box::new([]),
            chunks: Box::new([]),
            overflow: HashMap::with_hasher(FastRandomState::default()),
            matches_empty: false,
            min_rule: usize::MAX,
            max_rule: 0,
        }
    }
}

fn wildcard_literal_segments(pattern: &[u8]) -> impl Iterator<Item = &[u8]> {
    pattern
        .split(|&b| b == b'*' || b == b'?')
        .filter(|seg| seg.len() >= 2)
}

fn wildcard_to_byte_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() * 2 + 4);
    out.push_str(r"\A");
    let mut prev_star = false;
    for &b in pattern.as_bytes() {
        if b == b'*' {
            if !prev_star {
                out.push_str(".*");
                prev_star = true;
            }
            continue;
        }
        prev_star = false;
        if b == b'?' {
            out.push('.');
        } else if (0x20..=0x7e).contains(&b) {
            if matches!(
                b,
                b'\\'
                    | b'.'
                    | b'+'
                    | b'*'
                    | b'?'
                    | b'('
                    | b')'
                    | b'|'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'^'
                    | b'$'
                    | b'#'
                    | b'&'
                    | b'-'
                    | b'~'
            ) {
                out.push('\\');
            }
            out.push(char::from(b));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out.push_str(r"\z");
    out
}

impl WildcardIndex {
    fn build(items: &[(u32, &str)], fallback: &mut Vec<usize>) -> Self {
        if items.is_empty() {
            return Self::default();
        }
        let UniquePatterns {
            patterns: unique_pats,
            slots: first_slots,
            overflow,
        } = UniquePatterns::new(items);

        // Count literal segment frequency across all patterns so each wildcard picks
        // its rarest (and longest) required literal for the DFA prefilter.
        let mut seg_freq: HashMap<&[u8], u32, FastRandomState> =
            HashMap::with_hasher(FastRandomState::default());
        for &pat in &unique_pats {
            for seg in wildcard_literal_segments(pat.as_bytes()) {
                *seg_freq.entry(seg).or_insert(0) += 1;
            }
        }

        let mut lit_to_id: HashMap<&[u8], usize, FastRandomState> =
            HashMap::with_hasher(FastRandomState::default());
        let mut literals: Vec<&[u8]> = Vec::new();
        let mut literal_buckets: Vec<Vec<WildcardCandidate>> = Vec::new();
        let mut regex_pats: Vec<String> = Vec::new();
        let mut regex_slots: Vec<u32> = Vec::new();

        for (&pat, &slot) in unique_pats.iter().zip(&first_slots) {
            let best_seg = wildcard_literal_segments(pat.as_bytes()).min_by(|a, b| {
                let fa = seg_freq.get(a).copied().unwrap_or(u32::MAX);
                let fb = seg_freq.get(b).copied().unwrap_or(u32::MAX);
                fa.cmp(&fb).then_with(|| b.len().cmp(&a.len()))
            });
            if let Some(seg) = best_seg {
                let id = if let Some(&id) = lit_to_id.get(seg) {
                    id
                } else {
                    let id = literals.len();
                    lit_to_id.insert(seg, id);
                    literals.push(seg);
                    literal_buckets.push(Vec::new());
                    id
                };
                literal_buckets[id].push(WildcardCandidate {
                    pattern: pat.as_bytes().into(),
                    first_slot: slot,
                });
            } else {
                regex_pats.push(wildcard_to_byte_regex(pat));
                regex_slots.push(slot);
            }
        }

        let mut literal_ac = None;
        let mut final_buckets = Vec::new();
        if !literals.is_empty() {
            let total_lit_bytes: usize = literals.iter().map(|s| s.len()).sum();
            if let Ok(ac) = build_fast_aho_corasick(literals.iter().copied(), total_lit_bytes) {
                literal_ac = Some(ac);
                final_buckets = literal_buckets
                    .into_iter()
                    .map(Vec::into_boxed_slice)
                    .collect();
            } else {
                // Fall back cleanly to byte RegexSet if automaton compilation fails.
                for bucket in literal_buckets {
                    for cand in bucket {
                        let pat = std::str::from_utf8(&cand.pattern).unwrap_or_default();
                        regex_pats.push(wildcard_to_byte_regex(pat));
                        regex_slots.push(cand.first_slot);
                    }
                }
            }
        }

        let mut chunks = Vec::new();
        compile_regex_chunks(
            &regex_pats,
            &regex_slots,
            &overflow,
            &mut chunks,
            fallback,
            |patterns| {
                regex::bytes::RegexSetBuilder::new(patterns)
                    .unicode(false)
                    .dot_matches_new_line(true)
                    .build()
            },
        );

        let mut min_rule = usize::MAX;
        let mut max_rule = 0usize;
        let mut matches_empty = false;
        for bucket in &final_buckets {
            for cand in bucket {
                let iu = cand.first_slot as usize;
                min_rule = min_rule.min(iu);
                max_rule = max_rule.max(iu);
                if let Some(dups) = overflow.get(&cand.first_slot)
                    && let Some(&last) = dups.last()
                {
                    max_rule = max_rule.max(last as usize);
                }
            }
        }
        for chunk in &chunks {
            min_rule = min_rule.min(chunk.min_rule);
            max_rule = max_rule.max(chunk.max_rule);
            if chunk.set.is_match(b"") {
                matches_empty = true;
            }
        }
        Self {
            literal_ac,
            literal_buckets: final_buckets.into_boxed_slice(),
            chunks: chunks.into_boxed_slice(),
            overflow,
            matches_empty,
            min_rule,
            max_rule,
        }
    }

    fn first_match<D: DisableCheck>(
        &self,
        lower: &[u8],
        min_idx: usize,
        best: &mut Option<usize>,
        disabled: &D,
    ) {
        if (self.literal_ac.is_none() && self.chunks.is_empty())
            || (lower.is_empty() && !self.matches_empty)
            || should_skip_index(self.min_rule, self.max_rule, min_idx, *best)
        {
            return;
        }
        if let Some(ac) = &self.literal_ac
            && !lower.is_empty()
        {
            for mat in ac.find_overlapping_iter(lower) {
                let bucket = &self.literal_buckets[mat.pattern().as_usize()];
                for cand in bucket {
                    let first = cand.first_slot;
                    if let Some(b) = *best
                        && (first as usize) >= b
                    {
                        break;
                    }
                    let Some(idx) = first_enabled_pattern(first, &self.overflow, min_idx, disabled)
                    else {
                        continue;
                    };
                    if let Some(b) = *best
                        && idx >= b
                    {
                        continue;
                    }
                    if wildcard::match_bytes(&cand.pattern, lower) {
                        update_best(best, idx);
                        if *best == Some(min_idx) {
                            return;
                        }
                    }
                }
            }
        }
        match_regex_chunks(
            &self.chunks,
            &self.overflow,
            min_idx,
            best,
            disabled,
            |set| set.is_match(lower).then(|| set.matches(lower)),
        );
    }
}

fn slot_bounds(slots: &[u32], overflow: &PatternDuplicates) -> (usize, usize) {
    let mut min_rule = usize::MAX;
    let mut max_rule = 0usize;
    for &first in slots {
        let iu = first as usize;
        min_rule = min_rule.min(iu);
        max_rule = max_rule.max(iu);
        if let Some(dups) = overflow.get(&first)
            && let Some(&last) = dups.last()
        {
            max_rule = max_rule.max(last as usize);
        }
    }
    (min_rule, max_rule)
}

/// 4-bit stride radix trie node for IPv4/IPv6 CIDR rules.
#[derive(Debug, Clone, Copy)]
struct CidrNode {
    children: [u32; 16],
    slot: u32,
}

impl CidrNode {
    const fn empty() -> Self {
        Self {
            children: [NONE_IDX; 16],
            slot: NONE_IDX,
        }
    }
}

/// Compact 4-bit stride prefix trie returning the smallest enabled matching rule index.
///
/// Reduces IPv4 lookups from up to 32 dependent loads to at most 8 (often 4–6) and IPv6
/// lookups from up to 128 to at most 32. Overflow lists are keyed by `node_idx` so
/// prefix lengths that expand across sibling nibbles stay strictly isolated.
#[derive(Debug)]
pub(crate) struct IpCidrTrie {
    nodes: Vec<CidrNode>,
    overflow: HashMap<u32, Vec<u32>, FastRandomState>,
    shared_prefix: u128,
    shared_nibbles: u32,
    min_rule: usize,
    max_rule: usize,
}

impl Default for IpCidrTrie {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            overflow: HashMap::with_hasher(FastRandomState::default()),
            shared_prefix: 0,
            shared_nibbles: 0,
            min_rule: usize::MAX,
            max_rule: 0,
        }
    }
}

impl IpCidrTrie {
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub(crate) fn finish(&mut self) {
        let mut node_idx = 0usize;
        while node_idx < self.nodes.len() {
            let node = &self.nodes[node_idx];
            if node.slot != NONE_IDX {
                break;
            }
            let mut single: Option<(u32, u32)> = None;
            let mut multiple = false;
            for (nibble, &child) in node.children.iter().enumerate() {
                if child != NONE_IDX {
                    if single.is_some() {
                        multiple = true;
                        break;
                    }
                    single = Some((nibble as u32, child));
                }
            }
            let Some((nibble, child)) = single else {
                break;
            };
            if multiple || child as usize != node_idx + 1 {
                break;
            }
            self.shared_prefix = (self.shared_prefix << 4) | u128::from(nibble);
            self.shared_nibbles += 1;
            node_idx += 1;
        }
        self.nodes.shrink_to_fit();
    }

    pub(crate) fn insert_v4(&mut self, addr: u32, bits: u8, rule_idx: u32) {
        let iu = rule_idx as usize;
        self.min_rule = self.min_rule.min(iu);
        self.max_rule = self.max_rule.max(iu);
        if self.nodes.is_empty() {
            self.nodes.push(CidrNode::empty());
        }
        let full_nibbles = usize::from(bits / 4);
        let rem_bits = bits % 4;
        let mut node = 0usize;
        for step in 0..full_nibbles {
            let shift = 28 - (step * 4) as u32;
            let nibble = ((addr >> shift) & 0xf) as usize;
            node = self.ensure_child(node, nibble);
        }
        if rem_bits == 0 {
            self.push_rule(node, rule_idx);
        } else {
            let shift = 28 - (full_nibbles * 4) as u32;
            let top = ((addr >> shift) & 0xf) as usize;
            let host_bits = 4 - rem_bits;
            let mask = !((1usize << host_bits) - 1) & 0xf;
            let base = top & mask;
            let span = 1usize << host_bits;
            for nibble in base..base + span {
                let child = self.ensure_child(node, nibble);
                self.push_rule(child, rule_idx);
            }
        }
    }

    pub(crate) fn insert_v6(&mut self, addr: u128, bits: u8, rule_idx: u32) {
        let iu = rule_idx as usize;
        self.min_rule = self.min_rule.min(iu);
        self.max_rule = self.max_rule.max(iu);
        if self.nodes.is_empty() {
            self.nodes.push(CidrNode::empty());
        }
        let full_nibbles = usize::from(bits / 4);
        let rem_bits = bits % 4;
        let mut node = 0usize;
        for step in 0..full_nibbles {
            let shift = 124 - (step * 4) as u32;
            let nibble = ((addr >> shift) & 0xf) as usize;
            node = self.ensure_child(node, nibble);
        }
        if rem_bits == 0 {
            self.push_rule(node, rule_idx);
        } else {
            let shift = 124 - (full_nibbles * 4) as u32;
            let top = ((addr >> shift) & 0xf) as usize;
            let host_bits = 4 - rem_bits;
            let mask = !((1usize << host_bits) - 1) & 0xf;
            let base = top & mask;
            let span = 1usize << host_bits;
            for nibble in base..base + span {
                let child = self.ensure_child(node, nibble);
                self.push_rule(child, rule_idx);
            }
        }
    }

    #[inline]
    fn ensure_child(&mut self, node: usize, nibble: usize) -> usize {
        let next = self.nodes[node].children[nibble];
        if next == NONE_IDX {
            let created = self.nodes.len() as u32;
            self.nodes.push(CidrNode::empty());
            self.nodes[node].children[nibble] = created;
            created as usize
        } else {
            next as usize
        }
    }

    fn push_rule(&mut self, node: usize, rule_idx: u32) {
        let slot = &mut self.nodes[node].slot;
        if *slot == NONE_IDX {
            *slot = rule_idx;
        } else if *slot != rule_idx {
            let list = self.overflow.entry(node as u32).or_default();
            if list.last().copied() != Some(rule_idx) {
                list.push(rule_idx);
            }
        }
    }

    #[inline]
    fn check_node<D: DisableCheck>(
        &self,
        node: usize,
        min_idx: usize,
        best: &mut Option<usize>,
        disabled: &D,
    ) {
        let slot = self.nodes[node].slot;
        if slot == NONE_IDX {
            return;
        }
        let overflow = if self.overflow.is_empty() {
            None
        } else {
            self.overflow.get(&(node as u32)).map(Vec::as_slice)
        };
        if let Some(idx) = first_enabled_slot(slot, overflow, min_idx, disabled) {
            update_best(best, idx);
        }
    }

    fn match_v4<D: DisableCheck>(&self, addr: u32, min_idx: usize, disabled: &D) -> Option<usize> {
        let rem_nibbles = 8 - self.shared_nibbles;
        let rem_bits = rem_nibbles * 4;
        if self.shared_nibbles != 0 {
            let prefix = if rem_bits == 0 {
                addr
            } else {
                addr >> rem_bits
            };
            if prefix != self.shared_prefix as u32 {
                return None;
            }
        }
        let mut best = None;
        let mut node = self.shared_nibbles as usize;
        self.check_node(node, min_idx, &mut best, disabled);
        let mut shift = rem_bits;
        while shift >= 4 {
            shift -= 4;
            let nibble = ((addr >> shift) & 0xf) as usize;
            let next = self.nodes[node].children[nibble];
            if next == NONE_IDX {
                break;
            }
            node = next as usize;
            self.check_node(node, min_idx, &mut best, disabled);
        }
        best
    }

    fn match_v6<D: DisableCheck>(&self, addr: u128, min_idx: usize, disabled: &D) -> Option<usize> {
        let rem_nibbles = 32 - self.shared_nibbles;
        let rem_bits = rem_nibbles * 4;
        if self.shared_nibbles != 0 {
            let prefix = if rem_bits == 0 {
                addr
            } else {
                addr >> rem_bits
            };
            if prefix != self.shared_prefix {
                return None;
            }
        }
        let mut best = None;
        let mut node = self.shared_nibbles as usize;
        self.check_node(node, min_idx, &mut best, disabled);
        let mut shift = rem_bits;
        while shift >= 4 {
            shift -= 4;
            let nibble = ((addr >> shift) & 0xf) as usize;
            let next = self.nodes[node].children[nibble];
            if next == NONE_IDX {
                break;
            }
            node = next as usize;
            self.check_node(node, min_idx, &mut best, disabled);
        }
        best
    }

    pub(crate) fn match_ip_no_disabled(&self, ip: IpAddr, min_idx: usize) -> Option<usize> {
        if self.is_empty() || self.max_rule < min_idx {
            return None;
        }
        match ip {
            IpAddr::V4(v4) => self.match_v4(u32::from(v4), min_idx, &NoDisabled),
            IpAddr::V6(v6) => self.match_v6(u128::from(v6), min_idx, &NoDisabled),
        }
    }
}

/// O(1) exact-port hash map + range slice for `DST-PORT` / `SRC-PORT` / `IN-PORT`.
#[derive(Debug)]
struct PortIndex {
    exact: HashMap<u16, u32, FastRandomState>,
    exact_overflow: HashMap<u16, Vec<u32>, FastRandomState>,
    ranges: Vec<(u16, u16, u32)>,
    min_rule: usize,
    max_rule: usize,
}

impl Default for PortIndex {
    fn default() -> Self {
        Self {
            exact: HashMap::with_hasher(FastRandomState::default()),
            exact_overflow: HashMap::with_hasher(FastRandomState::default()),
            ranges: Vec::new(),
            min_rule: usize::MAX,
            max_rule: 0,
        }
    }
}

impl PortIndex {
    fn insert(&mut self, ranges: &[RangeInclusive<u16>], idx: u32) {
        let iu = idx as usize;
        self.min_rule = self.min_rule.min(iu);
        self.max_rule = self.max_rule.max(iu);
        for range in ranges {
            let (start, end) = (*range.start(), *range.end());
            if start == end {
                if let Some(&first) = self.exact.get(&start) {
                    if first != idx {
                        let list = self.exact_overflow.entry(start).or_default();
                        if list.last().copied() != Some(idx) {
                            list.push(idx);
                        }
                    }
                } else {
                    self.exact.insert(start, idx);
                }
            } else {
                self.ranges.push((start, end, idx));
            }
        }
    }

    fn first_match<D: DisableCheck>(
        &self,
        port: u16,
        min_idx: usize,
        best: &mut Option<usize>,
        disabled: &D,
    ) {
        if should_skip_index(self.min_rule, self.max_rule, min_idx, *best) {
            return;
        }
        if let Some(&first) = self.exact.get(&port) {
            let overflow = if self.exact_overflow.is_empty() {
                None
            } else {
                self.exact_overflow.get(&port).map(Vec::as_slice)
            };
            if let Some(idx) = first_enabled_slot(first, overflow, min_idx, disabled) {
                update_best(best, idx);
            }
        }
        for &(start, end, idx) in &self.ranges {
            let iu = idx as usize;
            if best.is_some_and(|b| iu >= b) {
                break;
            }
            if iu >= min_idx
                && port >= start
                && port <= end
                && (!D::MAY_HAVE_DISABLED || !disabled.is_disabled(iu))
            {
                update_best(best, iu);
                break;
            }
        }
    }
}

#[derive(Debug)]
struct NetworkIndex {
    slots: [u32; 2],
    overflow: [Vec<u32>; 2],
    min_rule: usize,
    max_rule: usize,
}

impl Default for NetworkIndex {
    fn default() -> Self {
        Self {
            slots: [NONE_IDX; 2],
            overflow: [Vec::new(), Vec::new()],
            min_rule: usize::MAX,
            max_rule: 0,
        }
    }
}

impl NetworkIndex {
    fn insert(&mut self, net: Network, idx: u32) {
        let bucket = match net {
            Network::Tcp => 0,
            Network::Udp => 1,
            _ => return,
        };
        let iu = idx as usize;
        self.min_rule = self.min_rule.min(iu);
        self.max_rule = self.max_rule.max(iu);
        if self.slots[bucket] == NONE_IDX {
            self.slots[bucket] = idx;
        } else {
            self.overflow[bucket].push(idx);
        }
    }

    fn first_match<D: DisableCheck>(
        &self,
        net: Network,
        min_idx: usize,
        best: &mut Option<usize>,
        disabled: &D,
    ) {
        if should_skip_index(self.min_rule, self.max_rule, min_idx, *best) {
            return;
        }
        let bucket = match net {
            Network::Tcp => 0,
            Network::Udp => 1,
            _ => return,
        };
        let overflow =
            (!self.overflow[bucket].is_empty()).then_some(self.overflow[bucket].as_slice());
        if let Some(idx) = first_enabled_slot(self.slots[bucket], overflow, min_idx, disabled) {
            update_best(best, idx);
        }
    }
}

const INBOUND_TYPE_COUNT: usize = 22;

const fn inbound_type_bucket(kind: InboundType) -> u8 {
    match kind {
        InboundType::Http => 0,
        InboundType::Https => 1,
        InboundType::Socks4 => 2,
        InboundType::Socks5 => 3,
        InboundType::Shadowsocks => 4,
        InboundType::Snell => 5,
        InboundType::Vmess => 6,
        InboundType::Vless => 7,
        InboundType::Redir => 8,
        InboundType::TProxy => 9,
        InboundType::Trojan => 10,
        InboundType::Tunnel => 11,
        InboundType::Tun => 12,
        InboundType::Tuic => 13,
        InboundType::Hysteria2 => 14,
        InboundType::AnyTls => 15,
        InboundType::Mieru => 16,
        InboundType::Sudoku => 17,
        InboundType::TrustTunnel => 18,
        InboundType::Naive => 19,
        InboundType::ShadowQuic => 20,
        InboundType::Inner => 21,
    }
}

/// Small fixed key spaces share direct lookup and sparse duplicate lists.
#[derive(Debug)]
struct BucketIndex<const N: usize> {
    slots: [u32; N],
    overflow: HashMap<u8, Vec<u32>, FastRandomState>,
    min_rule: usize,
    max_rule: usize,
}

impl<const N: usize> Default for BucketIndex<N> {
    fn default() -> Self {
        Self {
            slots: [NONE_IDX; N],
            overflow: HashMap::with_hasher(FastRandomState::default()),
            min_rule: usize::MAX,
            max_rule: 0,
        }
    }
}

impl<const N: usize> BucketIndex<N> {
    fn insert(&mut self, buckets: impl IntoIterator<Item = u8>, idx: u32) {
        self.min_rule = self.min_rule.min(idx as usize);
        self.max_rule = self.max_rule.max(idx as usize);
        for bucket in buckets {
            let Some(first) = self.slots.get_mut(usize::from(bucket)) else {
                continue;
            };
            if *first == NONE_IDX {
                *first = idx;
            } else if *first != idx {
                let list = self.overflow.entry(bucket).or_default();
                if list.last().copied() != Some(idx) {
                    list.push(idx);
                }
            }
        }
    }

    fn first_match<D: DisableCheck>(
        &self,
        bucket: u8,
        min_idx: usize,
        best: &mut Option<usize>,
        disabled: &D,
    ) {
        if should_skip_index(self.min_rule, self.max_rule, min_idx, *best) {
            return;
        }
        let Some(&first) = self.slots.get(usize::from(bucket)) else {
            return;
        };
        let overflow = if self.overflow.is_empty() {
            None
        } else {
            self.overflow.get(&bucket).map(Vec::as_slice)
        };
        if let Some(idx) = first_enabled_slot(first, overflow, min_idx, disabled) {
            update_best(best, idx);
        }
    }
}

/// Only positions and patterns survive reload. Targets, disable flags and
/// counters are always read from the current generation's wrappers.
#[derive(Debug)]
pub(crate) struct RuleIndex {
    domains: DomainIndex,
    domain_suffixes: DomainIndex,
    keywords: KeywordIndex,
    regexes: RegexIndex,
    wildcards: WildcardIndex,
    dst_cidr_v4: IpCidrTrie,
    dst_cidr_v6: IpCidrTrie,
    src_cidr_v4: IpCidrTrie,
    src_cidr_v6: IpCidrTrie,
    dst_ports: PortIndex,
    src_ports: PortIndex,
    in_ports: PortIndex,
    networks: NetworkIndex,
    in_types: BucketIndex<INBOUND_TYPE_COUNT>,
    dscp: BucketIndex<64>,
    has_host_indexes: bool,
}

impl RuleIndex {
    pub(crate) fn build(rules: &[&dyn Rule], threshold: usize) -> (Option<Self>, Vec<usize>) {
        let len = rules.len();
        let mut domain_count = 0usize;
        let mut suffix_count = 0usize;
        let mut indexable_count = 0usize;
        for &rule in rules {
            match rule.index_kind() {
                Some(RuleIndexKind::Domain(_)) => {
                    domain_count += 1;
                    indexable_count += 1;
                }
                Some(RuleIndexKind::DomainSuffix(_)) => {
                    suffix_count += 1;
                    indexable_count += 1;
                }
                Some(_) => {
                    indexable_count += 1;
                }
                None => {}
            }
        }
        if indexable_count < threshold || len > u32::MAX as usize {
            return (None, (0..len).collect());
        }

        let mut domains = DomainIndex::with_capacity(domain_count);
        let mut domain_suffixes = DomainIndex::with_capacity(suffix_count);
        let mut keyword_items: Vec<(u32, &str)> = Vec::new();
        let mut regex_items: Vec<(u32, &str)> = Vec::new();
        let mut wildcard_items: Vec<(u32, &str)> = Vec::new();
        let mut dst_cidr_v4 = IpCidrTrie::default();
        let mut dst_cidr_v6 = IpCidrTrie::default();
        let mut src_cidr_v4 = IpCidrTrie::default();
        let mut src_cidr_v6 = IpCidrTrie::default();
        let mut dst_ports = PortIndex::default();
        let mut src_ports = PortIndex::default();
        let mut in_ports = PortIndex::default();
        let mut networks = NetworkIndex::default();
        let mut in_types = BucketIndex::default();
        let mut dscp = BucketIndex::default();
        let mut fallback = Vec::with_capacity(len - indexable_count);

        for (idx, &rule) in rules.iter().enumerate() {
            let idx32 = idx as u32;
            match rule.index_kind() {
                Some(RuleIndexKind::Domain(domain)) => domains.insert(domain, idx32),
                Some(RuleIndexKind::DomainSuffix(suffix)) => {
                    domain_suffixes.insert(suffix, idx32);
                }
                Some(RuleIndexKind::DomainKeyword(kw)) => keyword_items.push((idx32, kw)),
                Some(RuleIndexKind::DomainRegex(re)) => regex_items.push((idx32, re)),
                Some(RuleIndexKind::DomainWildcard(wc)) => wildcard_items.push((idx32, wc)),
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
                Some(RuleIndexKind::Port { kind, ranges }) => match kind {
                    PortRuleKind::Dst => dst_ports.insert(ranges, idx32),
                    PortRuleKind::Src => src_ports.insert(ranges, idx32),
                    PortRuleKind::In => in_ports.insert(ranges, idx32),
                },
                Some(RuleIndexKind::Network(net)) => networks.insert(net, idx32),
                Some(RuleIndexKind::InboundTypes(types)) => {
                    in_types.insert(types.iter().copied().map(inbound_type_bucket), idx32);
                }
                Some(RuleIndexKind::Dscp([])) => dscp.insert(0..64, idx32),
                Some(RuleIndexKind::Dscp(ranges)) => {
                    dscp.insert(ranges.iter().flat_map(|r| *r.start()..=*r.end()), idx32);
                }
                None => fallback.push(idx),
            }
        }

        let fb_before = fallback.len();
        let keywords = KeywordIndex::build(&keyword_items, &mut fallback);
        let regexes = RegexIndex::build(&regex_items, &mut fallback);
        let wildcards = WildcardIndex::build(&wildcard_items, &mut fallback);
        if fallback.len() != fb_before {
            fallback.sort_unstable();
        }

        domains.finish();
        domain_suffixes.finish();
        for trie in [
            &mut dst_cidr_v4,
            &mut dst_cidr_v6,
            &mut src_cidr_v4,
            &mut src_cidr_v6,
        ] {
            trie.finish();
        }

        let has_host_indexes = !domains.is_empty()
            || !domain_suffixes.is_empty()
            || keywords.ac.is_some()
            || !regexes.chunks.is_empty()
            || !wildcards.chunks.is_empty();

        (
            Some(Self {
                domains,
                domain_suffixes,
                keywords,
                regexes,
                wildcards,
                dst_cidr_v4,
                dst_cidr_v6,
                src_cidr_v4,
                src_cidr_v6,
                dst_ports,
                src_ports,
                in_ports,
                networks,
                in_types,
                dscp,
                has_host_indexes,
            }),
            fallback,
        )
    }

    #[inline]
    pub(crate) fn first_match_no_disabled(
        &self,
        metadata: &Metadata,
        min_idx: usize,
    ) -> Option<usize> {
        self.first_match_impl(metadata, min_idx, &NoDisabled)
    }

    #[inline]
    fn first_match_impl<D: DisableCheck>(
        &self,
        metadata: &Metadata,
        min_idx: usize,
        disabled: &D,
    ) -> Option<usize> {
        let mut best: Option<usize> = None;

        // 1. Cheapest O(1) metadata attribute checks first to establish a tight `best` bound.
        self.networks
            .first_match(metadata.network, min_idx, &mut best, disabled);
        self.in_types.first_match(
            inbound_type_bucket(metadata.inbound_type),
            min_idx,
            &mut best,
            disabled,
        );
        self.dscp
            .first_match(metadata.dscp, min_idx, &mut best, disabled);
        self.dst_ports
            .first_match(metadata.dst_port, min_idx, &mut best, disabled);
        self.src_ports
            .first_match(metadata.src_port, min_idx, &mut best, disabled);
        self.in_ports
            .first_match(metadata.in_port, min_idx, &mut best, disabled);
        if best == Some(min_idx) {
            return best;
        }

        // 2. Host-based indexes share a single lowercase conversion pass.
        if self.has_host_indexes {
            let need_domains =
                !should_skip_index(self.domains.min_rule, self.domains.max_rule, min_idx, best);
            let need_suffixes = !should_skip_index(
                self.domain_suffixes.min_rule,
                self.domain_suffixes.max_rule,
                min_idx,
                best,
            );
            let need_keywords = !should_skip_index(
                self.keywords.min_rule,
                self.keywords.max_rule,
                min_idx,
                best,
            );
            let need_wildcards = !should_skip_index(
                self.wildcards.min_rule,
                self.wildcards.max_rule,
                min_idx,
                best,
            );
            let need_regexes =
                !should_skip_index(self.regexes.min_rule, self.regexes.max_rule, min_idx, best);

            if need_domains || need_suffixes || need_keywords || need_wildcards || need_regexes {
                let host = metadata.rule_host();
                let mut stack_buf = [0u8; 256];
                let owned;
                let lower: &str = if host.is_empty() {
                    ""
                } else if !host.is_ascii() {
                    owned = crate::case::go_to_lower(host);
                    &owned
                } else if !host.bytes().any(|b| b.is_ascii_uppercase()) {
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
                let lower_bytes = lower.as_bytes();

                if !lower_bytes.is_empty() {
                    if need_domains
                        && let Some(idx) = self.domains.get_enabled(lower_bytes, min_idx, disabled)
                    {
                        update_best(&mut best, idx);
                        if best == Some(min_idx) {
                            return best;
                        }
                    }

                    if need_suffixes
                        && !should_skip_index(
                            self.domain_suffixes.min_rule,
                            self.domain_suffixes.max_rule,
                            min_idx,
                            best,
                        )
                    {
                        if let Some(idx) =
                            self.domain_suffixes
                                .get_enabled(lower_bytes, min_idx, disabled)
                        {
                            update_best(&mut best, idx);
                            if best == Some(min_idx) {
                                return best;
                            }
                        }
                        for dot in memchr::memchr_iter(b'.', lower_bytes) {
                            let tail = &lower_bytes[dot + 1..];
                            if tail.len() < self.domain_suffixes.min_len {
                                break;
                            }
                            if let Some(idx) =
                                self.domain_suffixes.get_enabled(tail, min_idx, disabled)
                            {
                                update_best(&mut best, idx);
                                if best == Some(min_idx) {
                                    return best;
                                }
                            }
                        }
                    }
                }

                // 3. Multi-pattern automata (ordered by `min_rule` for maximal early pruning).
                if need_keywords {
                    self.keywords
                        .first_match(lower, min_idx, &mut best, disabled);
                    if best == Some(min_idx) {
                        return best;
                    }
                }
                if self.regexes.min_rule <= self.wildcards.min_rule {
                    if need_regexes {
                        self.regexes
                            .first_match(lower, min_idx, &mut best, disabled);
                        if best == Some(min_idx) {
                            return best;
                        }
                    }
                    if need_wildcards {
                        self.wildcards
                            .first_match(lower_bytes, min_idx, &mut best, disabled);
                        if best == Some(min_idx) {
                            return best;
                        }
                    }
                } else {
                    if need_wildcards {
                        self.wildcards
                            .first_match(lower_bytes, min_idx, &mut best, disabled);
                        if best == Some(min_idx) {
                            return best;
                        }
                    }
                    if need_regexes {
                        self.regexes
                            .first_match(lower, min_idx, &mut best, disabled);
                        if best == Some(min_idx) {
                            return best;
                        }
                    }
                }
            }
        }

        // 4. 4-bit stride CIDR tries (skipped automatically if `best <= min_rule`).
        if let Some(dst_ip) = metadata.dst_ip
            && let Some(idx) = self.first_dst_ip_match_impl(dst_ip, min_idx, best, disabled)
        {
            update_best(&mut best, idx);
            if best == Some(min_idx) {
                return best;
            }
        }

        if let Some(src_ip) = metadata.src_ip
            && let Some(idx) = match_ip_trie(
                src_ip,
                &self.src_cidr_v4,
                &self.src_cidr_v6,
                min_idx,
                best,
                disabled,
            )
        {
            update_best(&mut best, idx);
        }

        best
    }

    #[inline]
    fn first_dst_ip_match_impl<D: DisableCheck>(
        &self,
        ip: IpAddr,
        min_idx: usize,
        best: Option<usize>,
        disabled: &D,
    ) -> Option<usize> {
        match_ip_trie(
            ip,
            &self.dst_cidr_v4,
            &self.dst_cidr_v6,
            min_idx,
            best,
            disabled,
        )
    }

    #[inline]
    pub(crate) fn first_dst_ip_match_no_disabled(
        &self,
        ip: IpAddr,
        min_idx: usize,
    ) -> Option<usize> {
        self.first_dst_ip_match_impl(ip, min_idx, None, &NoDisabled)
    }
}

const COUNTER_STRIPES: usize = 32;

static NEXT_COUNTER_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static THREAD_COUNTER_STRIPE: usize =
        NEXT_COUNTER_STRIPE.fetch_add(1, Ordering::Relaxed) & (COUNTER_STRIPES - 1);
}

#[inline]
fn current_counter_stripe() -> usize {
    THREAD_COUNTER_STRIPE.try_with(|&id| id).unwrap_or(0)
}

#[derive(Debug)]
struct StripeSlot {
    /// Winning rule index for `start_idx == 0` hits, `rules.len()` for full miss, `usize::MAX` when empty.
    win_idx: usize,
    count: u64,
    at: u64,
}

impl Default for StripeSlot {
    fn default() -> Self {
        Self {
            win_idx: usize::MAX,
            count: 0,
            at: 0,
        }
    }
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct CounterStripe {
    slot: parking_lot::Mutex<StripeSlot>,
}

/// Compiled rule table preserving exact rule priority and `GET /rules` hit/miss counters.
#[derive(Debug)]
pub struct CompiledRuleTable {
    rules: Vec<Arc<RuleWrapper>>,
    index: Option<Arc<RuleIndex>>,
    fallback: Vec<usize>,
    disabled_count: AtomicUsize,
    /// Keep the disable flags stable until all detached batches have been charged.
    drain: parking_lot::Mutex<()>,
    /// Slot i represents one miss for every enabled rule in 0..=i.
    pending: Box<[PrefixMiss]>,
    pending_end: AtomicUsize,
    /// Cache-line-padded per-thread coalescing stripes for hot `start_idx == 0` outcomes.
    stripes: Box<[CounterStripe]>,
}

#[derive(Debug, Default)]
struct PrefixMiss {
    count: AtomicU64,
    at: AtomicU64,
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
        let stripes = (0..COUNTER_STRIPES)
            .map(|_| CounterStripe::default())
            .collect();
        let initial_disabled = rules.iter().filter(|r| r.is_disabled()).count();
        let disabled_count = AtomicUsize::new(initial_disabled);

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
                disabled_count,
                drain: parking_lot::Mutex::new(()),
                pending,
                pending_end,
                stripes,
            };
        }

        let refs: Vec<&dyn Rule> = rules.iter().map(|r| r.unwrap_inner().as_ref()).collect();
        let (index, fallback) = RuleIndex::build(&refs, INDEX_THRESHOLD);

        Self {
            rules,
            index: index.map(Arc::new),
            fallback,
            disabled_count,
            drain: parking_lot::Mutex::new(()),
            pending,
            pending_end,
            stripes,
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

    /// Returns `true` if at least one rule is currently disabled in this table.
    #[must_use]
    pub fn has_disabled_rules(&self) -> bool {
        self.disabled_count.load(Ordering::Relaxed) != 0
    }

    /// Finds the earliest enabled indexed rule (`>= min_idx`) matching `metadata`.
    #[must_use]
    pub fn first_indexed_match(&self, metadata: &Metadata, min_idx: usize) -> Option<usize> {
        let index = self.index.as_ref()?;
        if self.disabled_count.load(Ordering::Relaxed) == 0 {
            index.first_match_impl(metadata, min_idx, &NoDisabled)
        } else {
            index.first_match_impl(metadata, min_idx, &WrapperDisabled(&self.rules))
        }
    }

    /// Queries the `no-resolve` destination IP-CIDR index for `ip` at index `>= min_idx`.
    #[must_use]
    pub fn first_dst_ip_match(&self, ip: IpAddr, min_idx: usize) -> Option<usize> {
        let index = self.index.as_ref()?;
        if self.disabled_count.load(Ordering::Relaxed) == 0 {
            index.first_dst_ip_match_impl(ip, min_idx, None, &NoDisabled)
        } else {
            index.first_dst_ip_match_impl(ip, min_idx, None, &WrapperDisabled(&self.rules))
        }
    }

    /// Records one miss for every enabled rule in `0..end_exclusive` in O(1) time.
    pub fn record_prefix_misses(&self, end_exclusive: usize, now: u64) {
        self.add_prefix_misses(end_exclusive, 1, now);
    }

    fn add_prefix_misses(&self, end_exclusive: usize, count: u64, now: u64) {
        let end = end_exclusive.min(self.pending.len());
        if end == 0 || count == 0 {
            return;
        }
        let slot = &self.pending[end - 1];
        if slot.at.load(Ordering::Relaxed) < now {
            slot.at.fetch_max(now, Ordering::Relaxed);
        }
        if slot.count.fetch_add(count, Ordering::Release) == 0
            || self.pending_end.load(Ordering::Acquire) < end
        {
            // The first writer may still be between incrementing and publishing.
            // Every completed batch must be discoverable by the next drain.
            self.pending_end.fetch_max(end, Ordering::Release);
        }
    }

    /// Coalesces a `start_idx == 0` hit (prefix misses on `0..win_idx` plus one hit
    /// on `win_idx`, or a full miss when `win_idx == rules.len()`) in a thread-striped
    /// cache line to avoid cross-core atomic contention. Flushed by [`Self::flush_pending_misses`].
    pub fn record_first_outcome(&self, win_idx: usize, now: u64) {
        let stripe = &self.stripes[current_counter_stripe()];
        let mut slot = stripe.slot.lock();
        if slot.win_idx == win_idx {
            slot.count += 1;
            slot.at = slot.at.max(now);
            return;
        }
        // Publish before unlocking: a drain must see either the old stripe or its batch.
        self.flush_outcome_batch(slot.win_idx, slot.count, slot.at);
        slot.win_idx = win_idx;
        slot.count = 1;
        slot.at = now;
    }

    fn flush_outcome_batch(&self, win_idx: usize, count: u64, at: u64) {
        if count == 0 {
            return;
        }
        self.add_prefix_misses(win_idx, count, at);
        if let Some(rule) = self.rules.get(win_idx) {
            rule.add_hits(count, at);
        }
    }

    /// Materializes all pending O(1) prefix misses and striped hits into each `RuleWrapper`.
    pub fn flush_pending_misses(&self) {
        let _drain = self.drain.lock();
        self.drain_pending_misses();
    }

    fn drain_pending_misses(&self) {
        for stripe in &self.stripes {
            let batch = std::mem::take(&mut *stripe.slot.lock());
            self.flush_outcome_batch(batch.win_idx, batch.count, batch.at);
        }

        let end = self.pending_end.swap(0, Ordering::Acquire);
        let mut suffix_count = 0u64;
        let mut suffix_at = 0u64;
        for (slot, rule) in self.pending[..end].iter().zip(&self.rules).rev() {
            if slot.count.load(Ordering::Relaxed) != 0 {
                let count = slot.count.swap(0, Ordering::Acquire);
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
    pub fn set_rules_disabled(&self, updates: &StdHashMap<usize, bool>) {
        let _drain = self.drain.lock();
        self.drain_pending_misses();
        for (&idx, &disabled) in updates {
            if let Some(rule) = self.rules.get(idx) {
                let was = rule.swap_disabled(disabled);
                if !was && disabled {
                    self.disabled_count.fetch_add(1, Ordering::Relaxed);
                } else if was && !disabled {
                    self.disabled_count.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    }
}

pub(crate) fn insert_cidr(
    prefix: IpPrefix,
    idx: u32,
    (v4, v6): (&mut IpCidrTrie, &mut IpCidrTrie),
) {
    match prefix.addr() {
        IpAddr::V4(ip) => v4.insert_v4(u32::from(ip), prefix.bits(), idx),
        IpAddr::V6(ip) => v6.insert_v6(u128::from(ip), prefix.bits(), idx),
    }
}

fn match_ip_trie<D: DisableCheck>(
    ip: IpAddr,
    v4: &IpCidrTrie,
    v6: &IpCidrTrie,
    min_idx: usize,
    best: Option<usize>,
    disabled: &D,
) -> Option<usize> {
    match ip {
        IpAddr::V4(addr) if !should_skip_index(v4.min_rule, v4.max_rule, min_idx, best) => {
            v4.match_v4(u32::from(addr), min_idx, disabled)
        }
        IpAddr::V6(addr) if !should_skip_index(v6.min_rule, v6.max_rule, min_idx, best) => {
            v6.match_v6(u128::from(addr), min_idx, disabled)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;

    use mahoro_common::metadata::{InboundType, Metadata, Network};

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
    fn duplicate_patterns_and_buckets_survive_restart_and_disable() {
        let lines = [
            "DOMAIN,other.test,OTHER",
            "DOMAIN-KEYWORD,track,KEYWORD",
            "DOMAIN-REGEX,^cdn[0-9]+$,REGEX",
            "DOMAIN-WILDCARD,????,WILDCARD",
            "IN-TYPE,HTTP/SOCKS5,INBOUND",
            "DSCP,45-47/46,DSCP",
            "DOMAIN-KEYWORD,track,KEYWORD-2",
            "DOMAIN-REGEX,^cdn[0-9]+$,REGEX-2",
            "DOMAIN-WILDCARD,????,WILDCARD-2",
            "IN-TYPE,HTTP/HTTP,INBOUND-2",
            "DSCP,46/46,DSCP-2",
        ];
        let table = build_table(&lines);
        let cases = [
            ("tracker", InboundType::Tun, 0),
            ("cdn12", InboundType::Tun, 0),
            ("abcd", InboundType::Tun, 0),
            ("", InboundType::Http, 0),
            ("", InboundType::Tun, 46),
        ];
        for (i, (host, inbound_type, dscp)) in cases.into_iter().enumerate() {
            let meta = Metadata {
                host: host.to_owned(),
                inbound_type,
                dscp,
                ..Metadata::default()
            };
            let first = i + 1;
            let second = first + cases.len();
            assert_eq!(table.first_indexed_match(&meta, 0), Some(first));
            assert_eq!(table.first_indexed_match(&meta, first + 1), Some(second));
            table.set_rules_disabled(&HashMap::from([(first, true)]));
            assert_eq!(table.first_indexed_match(&meta, 0), Some(second));
            assert_eq!(table.first_indexed_match(&meta, second + 1), None);
        }
    }

    #[test]
    fn invalid_dscp_metadata_does_not_alias_a_valid_bucket() {
        let table = build_table(&["DSCP,0-63,DIRECT"; 20]);
        for dscp in 0..=u8::MAX {
            let meta = Metadata {
                dscp,
                ..Default::default()
            };
            assert_eq!(
                table.first_indexed_match(&meta, 0),
                (dscp <= 63).then_some(0)
            );
        }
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
    fn mixed_keywords_regex_wildcards_ports_and_non_nibble_cidrs_match_linear() {
        let lines = [
            "DOMAIN-KEYWORD,tracker,KW-1",
            "DOMAIN-KEYWORD,track,KW-2",
            "DOMAIN-REGEX,^cdn[0-9]+\\.edge\\.test$,RE-STD",
            "DOMAIN-REGEX,(?-i)^LOWER\\.test$,RE-CASE",
            "DOMAIN-REGEX,^look(?=[0-9]+)[0-9]+\\.test$,RE-FANCY",
            "DOMAIN-WILDCARD,*.cdn-?.test,WC-1",
            "DOMAIN-WILDCARD,????,WC-UTF8",
            "IP-CIDR,10.0.0.128/25,CIDR-25,no-resolve",
            "IP-CIDR,10.0.0.128/28,CIDR-28,no-resolve",
            "IP-CIDR,192.0.2.9/32,CIDR-32,no-resolve",
            "DST-PORT,80/443/8000-8080,PORT-DST",
            "SRC-PORT,50000,PORT-SRC",
            "NETWORK,UDP,NET-UDP",
            "IN-TYPE,SOCKS5/HTTP,IN-T",
            "DSCP,46,DSCP-46",
            "MATCH,FINAL",
        ];
        let table = build_table(&lines);
        assert!(table.is_indexed());
        // Only lookaround regex (4) and MATCH (15) remain in fallback.
        assert_eq!(table.fallback(), &[4, 15]);

        let linear_match = |meta: &Metadata| -> Option<usize> {
            let mut helper = RuleMatchHelper::default();
            for (i, rw) in table.rules().iter().enumerate() {
                if rw.is_disabled() {
                    continue;
                }
                let mut m = meta.clone();
                if rw.unwrap_inner().matches(&mut m, &mut helper).0 {
                    return Some(i);
                }
            }
            None
        };

        let table_match = |meta: &Metadata| -> Option<usize> {
            let indexed = table.first_indexed_match(meta, 0);
            let mut helper = RuleMatchHelper::default();
            for &fb in table.fallback() {
                if indexed.is_some_and(|b| fb >= b) {
                    break;
                }
                if table.rules()[fb].is_disabled() {
                    continue;
                }
                let mut m = meta.clone();
                if table.rules()[fb]
                    .unwrap_inner()
                    .matches(&mut m, &mut helper)
                    .0
                {
                    return Some(fb);
                }
            }
            indexed
        };

        let cases = [
            Metadata {
                host: "my.tracker.org".into(),
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                host: "my.track.org".into(),
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                host: "CDN99.EDGE.TEST".into(),
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                host: "lower.test".into(),
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                host: "look42.test".into(),
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                host: "a.cdn-x.test".into(),
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                host: "😃".into(),
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                dst_ip: Some("10.0.0.130".parse().unwrap()),
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                dst_ip: Some("10.0.0.200".parse().unwrap()),
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                dst_ip: Some("192.0.2.9".parse().unwrap()),
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                dst_port: 8042,
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                src_port: 50000,
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                network: Network::Udp,
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
            Metadata {
                inbound_type: InboundType::Socks5,
                ..Default::default()
            },
            Metadata {
                dscp: 46,
                inbound_type: InboundType::Tun,
                ..Default::default()
            },
        ];

        for meta in &cases {
            assert_eq!(table_match(meta), linear_match(meta), "meta={meta:?}");
        }

        // Disable /25 rule #7 -> 10.0.0.130 falls through to /28 rule #8, while 10.0.0.200 must NOT hit #8!
        table.set_rules_disabled(&HashMap::from([(7, true), (0, true)]));
        for meta in &cases {
            assert_eq!(
                table_match(meta),
                linear_match(meta),
                "disabled meta={meta:?}"
            );
        }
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
    fn a_second_prefix_writer_publishes_even_if_the_first_writer_is_paused() {
        let table = build_table(&["DOMAIN,a,DIRECT", "MATCH,DIRECT"]);
        // First writer paused after incrementing its slot, before publishing pending_end.
        table.pending[0]
            .count
            .fetch_add(1, super::Ordering::Release);
        table.record_prefix_misses(1, 2);
        table.set_rules_disabled(&HashMap::from([(0, true)]));
        table.pending_end.fetch_max(1, super::Ordering::Release);
        table.flush_pending_misses();
        assert_eq!(table.rules()[0].miss_count(), 2);
        assert_eq!(table.rules()[0].miss_at(), 2);
    }

    #[test]
    fn concurrent_drain_and_disable_preserve_previously_recorded_misses() {
        let table = build_table(&["DOMAIN,a,DIRECT"; 1024]);
        let barrier = std::sync::Barrier::new(2);
        let disabled = HashMap::from([(0, true)]);
        let enabled = HashMap::from([(0, false)]);
        for at in 1..=64 {
            assert!(!table.has_disabled_rules());
            table.record_first_outcome(1, at);
            table.record_prefix_misses(table.rules().len(), at);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    barrier.wait();
                    table.flush_pending_misses();
                });
                barrier.wait();
                table.set_rules_disabled(&disabled);
            });
            assert!(table.has_disabled_rules());
            table.record_prefix_misses(1, at);
            table.set_rules_disabled(&enabled);
        }
        assert_eq!(table.rules()[0].miss_count(), 128);
        assert_eq!(table.rules()[1].hit_count(), 64);
        assert_eq!(table.rules()[1].miss_count(), 64);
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
