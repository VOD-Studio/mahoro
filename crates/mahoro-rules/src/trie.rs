//! Domain validation, `DomainTrie<T>`, and MRSv1 succinct LOUDS `DomainSet`.
//!
//! Ported from `reference/mihomo/component/trie/` (`domain.go`, `domain_set.go`,
//! `domain_set_bin.go`). Produces byte-for-byte identical MRSv1 binary payloads
//! to mihomo's `DomainSet.WriteBin` and supports exact wildcard backtracking.

use std::fmt;
use std::io::{self, Read, Write};

use foldhash::fast::RandomState as FastRandomState;
use hashbrown::HashMap;

use crate::case::{go_to_lower, go_to_lower_cow};

const WILDCARD: &str = "*";
const DOT_WILDCARD: &str = "";
const COMPLEX_WILDCARD: &str = "+";
const DOMAIN_STEP: &str = ".";

const COMPLEX_WILDCARD_BYTE: u8 = b'+';
const WILDCARD_BYTE: u8 = b'*';
const DOMAIN_STEP_BYTE: u8 = b'.';

/// Error returned by domain validation or [`DomainSet`] binary I/O.
#[derive(Debug)]
pub enum DomainError {
    /// Invalid Clash/mihomo domain pattern.
    InvalidDomain {
        /// Original domain string.
        domain: String,
        /// Human-readable reason.
        reason: String,
    },
    /// Unsupported binary schema version (only version `1` is valid).
    InvalidVersion(u8),
    /// Invalid bitmap or label section length (`< 1`).
    InvalidLength(i64),
    /// The loaded trie has an incomplete or inconsistent node layout.
    InvalidStructure,
    /// Underlying I/O error.
    Io(io::Error),
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain { domain, reason } => {
                write!(f, "invalid domain {domain:?}: {reason}")
            }
            Self::InvalidVersion(v) => write!(f, "version is invalid: {v}"),
            Self::InvalidLength(n) => write!(f, "length is invalid: {n}"),
            Self::InvalidStructure => f.write_str("invalid domain set structure"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DomainError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for DomainError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

fn invalid_domain(domain: &str, reason: impl Into<String>) -> DomainError {
    DomainError::InvalidDomain {
        domain: domain.to_owned(),
        reason: reason.into(),
    }
}

/// Reverses a string by Unicode scalar values (`[]rune`), matching `common/utils.Reverse`.
fn reverse_runes(s: &str) -> String {
    s.chars().rev().collect()
}

/// Validates, lowercases, and splits a Clash/mihomo domain pattern into dot-separated labels.
///
/// Mirrors `component/trie.ValidAndSplitDomain` (`domain.go:32`).
pub fn valid_and_split_domain(domain: &str) -> Result<Vec<String>, DomainError> {
    validate_domain(domain)?;
    Ok(go_to_lower_cow(domain)
        .split('.')
        .map(str::to_owned)
        .collect())
}

/// Node in a [`DomainTrie`].
#[derive(Debug, Clone)]
struct TrieNode<T> {
    data: Option<T>,
    /// Dedicated single-label `*` child (avoids HashMap probe per label).
    wildcard: Option<Box<TrieNode<T>>>,
    /// Dedicated leading-`.` suffix wildcard data (avoids HashMap probe per label).
    dot_wildcard: Option<T>,
    children: HashMap<Box<str>, TrieNode<T>, FastRandomState>,
}

impl<T> Default for TrieNode<T> {
    fn default() -> Self {
        Self {
            data: None,
            wildcard: None,
            dot_wildcard: None,
            children: HashMap::with_hasher(FastRandomState::default()),
        }
    }
}

/// Reverse-label domain trie supporting exact, `*`, `.`, and `+.` patterns.
///
/// Mirrors `component/trie.DomainTrie[T]`.
#[derive(Debug, Clone)]
pub struct DomainTrie<T> {
    root: TrieNode<T>,
    /// Fast O(1) lookup table for exact (non-wildcard) domain patterns.
    /// Exact full-domain matches always take highest priority over `*` and `.` wildcards.
    exact: HashMap<Box<str>, T, FastRandomState>,
    has_wildcards: bool,
}

impl<T> Default for DomainTrie<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> DomainTrie<T> {
    /// Creates an empty [`DomainTrie`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            root: TrieNode::default(),
            exact: HashMap::with_hasher(FastRandomState::default()),
            has_wildcards: false,
        }
    }

    /// Inserts a domain pattern (`example.com`, `*.example.com`, `sub.*.example.com`,
    /// `.example.com`, or `+.example.com`) with associated `data`.
    pub fn insert(&mut self, domain: &str, data: T) -> Result<(), DomainError>
    where
        T: Clone,
    {
        validate_domain(domain)?;
        let domain = go_to_lower_cow(domain);
        if let Some(suffix) = domain.strip_prefix("+.") {
            self.has_wildcards = true;
            if !suffix.contains('*') {
                self.exact.insert(suffix.into(), data.clone());
            }
            self.insert_parts(suffix, data.clone());
            self.insert_parts(&domain[1..], data);
        } else if domain.starts_with('.') || domain.contains('*') {
            self.has_wildcards = true;
            self.insert_parts(&domain, data);
        } else {
            self.exact.insert(domain.as_ref().into(), data.clone());
            self.insert_parts(&domain, data);
        }
        Ok(())
    }

    fn insert_parts(&mut self, domain: &str, data: T) {
        let mut node = &mut self.root;
        for part in domain.rsplit('.') {
            if part.is_empty() {
                node.dot_wildcard = Some(data);
                return;
            }
            if part == WILDCARD {
                node = node.wildcard.get_or_insert_with(Box::default);
            } else {
                if !node.children.contains_key(part) {
                    node.children.insert(part.into(), TrieNode::default());
                }
                node = node.children.get_mut(part).expect("just inserted");
            }
        }
        node.data = Some(data);
    }

    /// Searches for `domain` with priority: static label > `*` wildcard > `.` dot-wildcard.
    #[must_use]
    pub fn search(&self, domain: &str) -> Option<&T> {
        if self.is_empty() {
            return None;
        }
        // Single-pass ASCII validation + lowercase into a stack buffer for the common case.
        if domain.is_ascii() {
            let bytes = domain.as_bytes();
            let len = bytes.len();
            if len == 0 || bytes[0] == b'.' || bytes[len - 1] == b'.' {
                return None;
            }
            if bytes[0].is_ascii_whitespace() || bytes[len - 1].is_ascii_whitespace() {
                return None;
            }
            let mut has_upper = false;
            let mut has_wild_char = false;
            let mut prev_dot = false;
            for &b in bytes {
                if b == b'.' {
                    if prev_dot {
                        return None;
                    }
                    prev_dot = true;
                } else {
                    prev_dot = false;
                    if b.is_ascii_uppercase() {
                        has_upper = true;
                    } else if b == b'*' || b == b'+' {
                        has_wild_char = true;
                    }
                }
            }
            if has_wild_char && validate_domain(domain).is_err() {
                return None;
            }
            let mut stack_buf = [0u8; 256];
            let owned;
            let lower: &str = if !has_upper {
                domain
            } else if len <= stack_buf.len() {
                for (dst, &src) in stack_buf[..len].iter_mut().zip(bytes) {
                    *dst = src.to_ascii_lowercase();
                }
                std::str::from_utf8(&stack_buf[..len]).expect("ASCII lowercase preserves UTF-8")
            } else {
                owned = domain.to_ascii_lowercase();
                &owned
            };
            if !has_wild_char {
                if let Some(found) = self.exact.get(lower) {
                    return Some(found);
                }
                if !self.has_wildcards {
                    return None;
                }
            }
            return Self::search_node(&self.root, lower);
        }

        if domain.starts_with('.') {
            return None;
        }
        // Check the entire name before a suffix wildcard can accept it.
        validate_domain(domain).ok()?;
        let lowered = go_to_lower_cow(domain);
        if !lowered.contains('*') {
            if let Some(found) = self.exact.get(lowered.as_ref()) {
                return Some(found);
            }
            if !self.has_wildcards {
                return None;
            }
        }
        Self::search_node(&self.root, &lowered)
    }

    fn search_node<'a>(node: &'a TrieNode<T>, domain: &str) -> Option<&'a T> {
        if domain.is_empty() {
            return node.data.as_ref();
        }
        let (rest, last) = domain.rsplit_once('.').unwrap_or(("", domain));
        if last == WILDCARD {
            if let Some(child) = node.wildcard.as_deref()
                && let Some(found) = Self::search_node(child, rest)
            {
                return Some(found);
            }
            return node.dot_wildcard.as_ref();
        }
        if let Some(child) = node.children.get(last)
            && let Some(found) = Self::search_node(child, rest)
        {
            return Some(found);
        }
        if let Some(child) = node.wildcard.as_deref()
            && let Some(found) = Self::search_node(child, rest)
        {
            return Some(found);
        }
        node.dot_wildcard.as_ref()
    }

    /// Returns `true` if no entries have been inserted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.root.children.is_empty()
            && self.root.wildcard.is_none()
            && self.root.dot_wildcard.is_none()
    }

    /// Iterates over all stored patterns (exact and leading-`.` suffix entries) until `f` returns `false`.
    pub fn foreach<F>(&self, mut f: F)
    where
        F: FnMut(String, &T) -> bool,
    {
        if let Some(ref data) = self.root.dot_wildcard
            && !f(String::new(), data)
        {
            return;
        }
        if let Some(ref wild) = self.root.wildcard {
            let mut items = vec![WILDCARD];
            if !Self::foreach_rec(&mut items, wild, &mut f) {
                return;
            }
            if let Some(ref data) = wild.data
                && !f(WILDCARD.to_owned(), data)
            {
                return;
            }
        }
        for (key, node) in &self.root.children {
            let mut items = vec![key.as_ref()];
            if !Self::foreach_rec(&mut items, node, &mut f) {
                return;
            }
            if let Some(ref data) = node.data
                && !f(key.as_ref().to_owned(), data)
            {
                return;
            }
        }
    }

    fn foreach_rec<'a, F>(items: &mut Vec<&'a str>, node: &'a TrieNode<T>, f: &mut F) -> bool
    where
        F: FnMut(String, &T) -> bool,
    {
        if let Some(ref data) = node.dot_wildcard {
            items.insert(0, DOT_WILDCARD);
            let cont = f(items.join(DOMAIN_STEP), data);
            items.remove(0);
            if !cont {
                return false;
            }
        }
        if let Some(ref wild) = node.wildcard {
            items.insert(0, WILDCARD);
            if let Some(ref data) = wild.data
                && !f(items.join(DOMAIN_STEP), data)
            {
                items.remove(0);
                return false;
            }
            let cont = Self::foreach_rec(items, wild, f);
            items.remove(0);
            if !cont {
                return false;
            }
        }
        for (key, child) in &node.children {
            items.insert(0, key.as_ref());
            if let Some(ref data) = child.data
                && !f(items.join(DOMAIN_STEP), data)
            {
                items.remove(0);
                return false;
            }
            let cont = Self::foreach_rec(items, child, f);
            items.remove(0);
            if !cont {
                return false;
            }
        }
        true
    }

    /// Compiles this trie into an immutable, MRSv1-compatible succinct [`DomainSet`].
    #[must_use]
    pub fn to_domain_set(&self) -> Option<DomainSet> {
        let mut buf = Vec::new();
        let mut spans = Vec::new();
        self.foreach(|domain, _| {
            let start = u32::try_from(buf.len()).expect("domain set arena exceeds 4 GiB");
            push_reversed_runes(&mut buf, &domain);
            if domain.starts_with(DOMAIN_STEP) {
                buf.push(COMPLEX_WILDCARD_BYTE);
            }
            let end = u32::try_from(buf.len()).expect("domain set arena exceeds 4 GiB");
            spans.push((start, end));
            true
        });
        build_domain_set(buf, spans)
    }
}

/// Incremental builder for an immutable succinct [`DomainSet`].
#[derive(Debug, Default)]
pub struct DomainSetBuilder {
    buf: Vec<u8>,
    spans: Vec<(u32, u32)>,
}

impl DomainSetBuilder {
    /// Creates an empty [`DomainSetBuilder`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn reserve_span(&mut self, additional: usize) -> Result<u32, DomainError> {
        let start = self.buf.len();
        let end = start.checked_add(additional);
        if end.is_none_or(|len| len > u32::MAX as usize) {
            return Err(invalid_domain("", "domain set exceeds 4 GiB limit"));
        }
        Ok(start as u32)
    }

    /// Validates and adds a domain pattern (same syntax as [`DomainTrie::insert`]).
    pub fn insert(&mut self, domain: &str) -> Result<(), DomainError> {
        validate_domain(domain)?;
        if domain.is_ascii() {
            let bytes = domain.as_bytes();
            if bytes.starts_with(b"+.") {
                let start = self.reserve_span(bytes.len())?;
                self.buf
                    .extend(bytes.iter().rev().map(u8::to_ascii_lowercase));
                let end = self.buf.len() as u32;
                // Reversed `+.domain` ends with `.+`, so `start..end - 2` is reversed `domain`.
                self.spans.push((start, end - 2));
                self.spans.push((start, end));
            } else if bytes.starts_with(b".") {
                let start = self.reserve_span(bytes.len() + 1)?;
                self.buf
                    .extend(bytes.iter().rev().map(u8::to_ascii_lowercase));
                self.buf.push(COMPLEX_WILDCARD_BYTE);
                let end = self.buf.len() as u32;
                self.spans.push((start, end));
            } else {
                let start = self.reserve_span(bytes.len())?;
                self.buf
                    .extend(bytes.iter().rev().map(u8::to_ascii_lowercase));
                let end = self.buf.len() as u32;
                self.spans.push((start, end));
            }
            return Ok(());
        }
        let lowered = go_to_lower_cow(domain);
        if lowered.starts_with("+.") {
            let start = self.reserve_span(lowered.len())?;
            push_reversed_runes(&mut self.buf, &lowered);
            let end = self.buf.len() as u32;
            self.spans.push((start, end - 2));
            self.spans.push((start, end));
        } else if lowered.starts_with('.') {
            let start = self.reserve_span(lowered.len() + 1)?;
            push_reversed_runes(&mut self.buf, &lowered);
            self.buf.push(COMPLEX_WILDCARD_BYTE);
            let end = self.buf.len() as u32;
            self.spans.push((start, end));
        } else {
            let start = self.reserve_span(lowered.len())?;
            push_reversed_runes(&mut self.buf, &lowered);
            let end = self.buf.len() as u32;
            self.spans.push((start, end));
        }
        Ok(())
    }

    #[cfg(test)]
    fn insert_parts(&mut self, parts: &[String]) {
        let joined = parts.join(DOMAIN_STEP);
        let start = u32::try_from(self.buf.len()).expect("domain set arena exceeds 4 GiB");
        push_reversed_runes(&mut self.buf, &joined);
        let end = u32::try_from(self.buf.len()).expect("domain set arena exceeds 4 GiB");
        self.spans.push((start, end));
    }

    /// Returns `true` if no domain patterns have been collected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Discards all collected domain patterns.
    pub fn reset(&mut self) {
        self.buf.clear();
        self.spans.clear();
    }

    /// Consumes accumulated patterns and constructs an immutable [`DomainSet`].
    #[must_use]
    pub fn build(&mut self) -> Option<DomainSet> {
        let buf = std::mem::take(&mut self.buf);
        let spans = std::mem::take(&mut self.spans);
        build_domain_set(buf, spans)
    }
}

/// Deserialized [`DomainSet`] backing buffers prior to compaction and rank indexing.
///
/// Splitting decoding from [`Self::finalize`] allows callers (such as MRS
/// decoding) to drop the Zstandard frame decoder and compressed input before
/// shrinking buffers and allocating the rank table.
pub(crate) struct RawDomainSet {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
}

const SELECT_SAMPLE_SHIFT: u32 = 8;
const SELECT_SAMPLE_STEP: usize = 1 << SELECT_SAMPLE_SHIFT;
const FAST_NODE_CACHE_LIMIT: usize = if cfg!(feature = "low-memory") {
    512
} else {
    4096
};

impl RawDomainSet {
    pub(crate) fn finalize(mut self) -> DomainSet {
        self.leaves.shrink_to_fit();
        self.label_bitmap.shrink_to_fit();
        self.labels.shrink_to_fit();
        let mut ds = DomainSet {
            leaves: self.leaves,
            label_bitmap: self.label_bitmap,
            labels: self.labels,
            ranks: Vec::new(),
            select_samples: Box::new([]),
            node_bm_start: Box::new([]),
            sorted_edges: false,
        };
        ds.init_index();
        ds.sorted_edges = ds.edges_are_sorted();
        ds
    }
}

/// Immutable, succinct LOUDS trie for domain matching and MRSv1 serialization.
///
/// Mirrors `component/trie.DomainSet` (`domain_set.go`, `domain_set_bin.go`).
#[derive(Debug, Clone)]
pub struct DomainSet {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
    /// Prefix sum of set bits (`1`s) before each 64-bit word of `label_bitmap`.
    /// Length is `label_bitmap.len() + 1`, with `ranks[0] = 0`.
    ranks: Vec<u32>,
    /// Word index in `label_bitmap` containing every 256th `1`-bit, enabling O(1) `select_ith_one`.
    select_samples: Box<[u32]>,
    /// Precomputed `bm_idx` of the first edge for top BFS nodes (`node_id < node_bm_start.len()`).
    /// Eliminates `select_ith_one` calls for TLD / high-fanout prefix levels.
    node_bm_start: Box<[u32]>,
    /// `true` when every node's outgoing edges in `labels` are strictly ascending by byte.
    sorted_edges: bool,
}

impl PartialEq for DomainSet {
    fn eq(&self, other: &Self) -> bool {
        self.leaves == other.leaves
            && self.label_bitmap == other.label_bitmap
            && self.labels == other.labels
            && self.ranks == other.ranks
    }
}

impl Eq for DomainSet {}

/// Stack-allocated wildcard backtracking stack that avoids heap allocation in the common case.
struct WildcardStack {
    inline: [(usize, usize); 16],
    len: usize,
    spill: Vec<(usize, usize)>,
}

impl WildcardStack {
    #[inline]
    fn new() -> Self {
        Self {
            inline: [(0, 0); 16],
            len: 0,
            spill: Vec::new(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0 && self.spill.is_empty()
    }

    #[inline]
    fn push(&mut self, item: (usize, usize)) {
        if self.len < self.inline.len() {
            self.inline[self.len] = item;
            self.len += 1;
        } else {
            self.spill.push(item);
        }
    }

    #[inline]
    fn pop(&mut self) -> Option<(usize, usize)> {
        if let Some(item) = self.spill.pop() {
            return Some(item);
        }
        if self.len > 0 {
            self.len -= 1;
            return Some(self.inline[self.len]);
        }
        None
    }
}

impl DomainSet {
    /// Returns `true` if `key` matches any domain pattern stored in this set.
    #[must_use]
    pub fn has(&self, key: &str) -> bool {
        if key.is_ascii() {
            return self.has_bytes(key.as_bytes());
        }
        let lowered_rev = go_to_lower(&reverse_runes(key));
        let mut b = lowered_rev.into_bytes();
        b.reverse();
        self.has_bytes(&b)
    }

    fn has_bytes(&self, key: &[u8]) -> bool {
        let len = key.len();
        let mut node_id: usize = 0;
        let mut bm_idx: usize = 0;
        let mut stack = WildcardStack::new(); // (bm_idx, index)

        let mut i: usize = 0;
        while i < len {
            let mut restart = true;
            while restart {
                restart = false;
                let c = rev_lower_at(key, i);

                let matched_bm = if self.sorted_edges {
                    self.find_edge_sorted(node_id, bm_idx, c, i, &mut stack)
                } else {
                    self.find_edge_linear(node_id, bm_idx, c, i, &mut stack)
                };

                match matched_bm {
                    EdgeMatch::ComplexWildcard => return true,
                    EdgeMatch::Found(hit_bm) => {
                        bm_idx = hit_bm;
                    }
                    EdgeMatch::Miss => match self.backtrack_wildcard(key, &mut stack) {
                        Backtrack::Matched => return true,
                        Backtrack::Resume(next_node, next_bm, next_i) => {
                            node_id = next_node;
                            bm_idx = next_bm;
                            i = next_i;
                            restart = true;
                            continue;
                        }
                        Backtrack::Exhausted => return false,
                    },
                }

                node_id = bm_idx - node_id + 1;
                if i == len - 1 {
                    if get_bit(&self.leaves, node_id) {
                        return true;
                    }
                    if stack.is_empty() {
                        return false;
                    }
                    match self.backtrack_wildcard(key, &mut stack) {
                        Backtrack::Matched => return true,
                        Backtrack::Resume(next_node, next_bm, next_i) => {
                            node_id = next_node;
                            bm_idx = next_bm;
                            i = next_i;
                            restart = true;
                            continue;
                        }
                        Backtrack::Exhausted => return false,
                    }
                }
                bm_idx = self.node_first_edge(node_id);
            }
            i += 1;
        }

        get_bit(&self.leaves, node_id)
    }

    #[inline]
    fn find_edge_sorted(
        &self,
        node_id: usize,
        bm_idx: usize,
        c: u8,
        i: usize,
        stack: &mut WildcardStack,
    ) -> EdgeMatch {
        let end_bm = self.next_one_bit(bm_idx);
        let degree = end_bm - bm_idx;
        if degree == 0 {
            return EdgeMatch::Miss;
        }
        let edge_start = bm_idx - node_id;
        let edges = &self.labels[edge_start..edge_start + degree];

        // Common case: first byte > '+' (43) means neither '*' (42) nor '+' (43) is present.
        let search_offset = if edges[0] <= COMPLEX_WILDCARD_BYTE {
            let mut pos = 0;
            while pos < edges.len() {
                let b = edges[pos];
                if b == COMPLEX_WILDCARD_BYTE {
                    return EdgeMatch::ComplexWildcard;
                } else if b == WILDCARD_BYTE {
                    stack.push((bm_idx + pos, i));
                } else if b == c {
                    return EdgeMatch::Found(bm_idx + pos);
                } else if b > COMPLEX_WILDCARD_BYTE {
                    break;
                }
                pos += 1;
            }
            if c <= COMPLEX_WILDCARD_BYTE {
                return EdgeMatch::Miss;
            }
            pos
        } else {
            0
        };

        let tail = &edges[search_offset..];
        if tail.len() <= 12 {
            for (k, &b) in tail.iter().enumerate() {
                if b == c {
                    return EdgeMatch::Found(bm_idx + search_offset + k);
                }
                if b > c {
                    return EdgeMatch::Miss;
                }
            }
            EdgeMatch::Miss
        } else {
            match tail.binary_search(&c) {
                Ok(k) => EdgeMatch::Found(bm_idx + search_offset + k),
                Err(_) => EdgeMatch::Miss,
            }
        }
    }

    fn find_edge_linear(
        &self,
        node_id: usize,
        mut bm_idx: usize,
        c: u8,
        i: usize,
        stack: &mut WildcardStack,
    ) -> EdgeMatch {
        loop {
            if get_bit(&self.label_bitmap, bm_idx) {
                return EdgeMatch::Miss;
            }
            let edge_label = self.labels[bm_idx - node_id];
            if edge_label == COMPLEX_WILDCARD_BYTE {
                return EdgeMatch::ComplexWildcard;
            } else if edge_label == WILDCARD_BYTE {
                stack.push((bm_idx, i));
            } else if edge_label == c {
                return EdgeMatch::Found(bm_idx);
            }
            bm_idx += 1;
        }
    }

    fn backtrack_wildcard(&self, key: &[u8], stack: &mut WildcardStack) -> Backtrack {
        let len = key.len();
        while let Some((cursor_bm, cursor_idx)) = stack.pop() {
            let next_node_id = self.count_zeros(cursor_bm + 1);
            let mut j = cursor_idx;
            while j < len && rev_lower_at(key, j) != DOMAIN_STEP_BYTE {
                j += 1;
            }
            if j == len {
                if get_bit(&self.leaves, next_node_id) {
                    return Backtrack::Matched;
                }
                continue;
            }
            let mut next_bm_idx = self.node_first_edge(next_node_id);
            let end_bm = self.next_one_bit(next_bm_idx);
            let edge_start = next_bm_idx - next_node_id;
            let edges = &self.labels[edge_start..edge_start + (end_bm - next_bm_idx)];
            if self.sorted_edges {
                if let Ok(pos) = edges.binary_search(&DOMAIN_STEP_BYTE) {
                    return Backtrack::Resume(next_node_id, next_bm_idx + pos, j);
                }
            } else {
                while next_bm_idx < end_bm {
                    if self.labels[next_bm_idx - next_node_id] == DOMAIN_STEP_BYTE {
                        return Backtrack::Resume(next_node_id, next_bm_idx, j);
                    }
                    next_bm_idx += 1;
                }
            }
        }
        Backtrack::Exhausted
    }

    /// Alias matching `C.DomainMatcher.MatchDomain`.
    #[must_use]
    pub fn match_domain(&self, domain: &str) -> bool {
        self.has(domain)
    }

    /// Iterates over all stored domain patterns (leading `.` for suffix-only, no `+.`).
    pub fn foreach<F>(&self, mut f: F)
    where
        F: FnMut(String) -> bool,
    {
        let mut current = Vec::new();
        self.traverse(0, 0, &mut current, &mut |raw_key| {
            let trimmed = raw_key.strip_suffix(COMPLEX_WILDCARD).unwrap_or(raw_key);
            f(reverse_runes(trimmed))
        });
    }

    fn traverse<F>(&self, node_id: usize, mut bm_idx: usize, cur: &mut Vec<u8>, f: &mut F) -> bool
    where
        F: FnMut(&str) -> bool,
    {
        if get_bit(&self.leaves, node_id) {
            let s = String::from_utf8_lossy(cur);
            if !f(&s) {
                return false;
            }
        }
        loop {
            if get_bit(&self.label_bitmap, bm_idx) {
                return true;
            }
            let next_label = self.labels[bm_idx - node_id];
            cur.push(next_label);
            let next_node_id = bm_idx - node_id + 1;
            let next_bm_idx = self.select_ith_one(next_node_id - 1) + 1;
            if !self.traverse(next_node_id, next_bm_idx, cur, f) {
                cur.pop();
                return false;
            }
            cur.pop();
            bm_idx += 1;
        }
    }

    /// 未压缩 MRS 匹配树的精确长度，供缓存直接预留目标空间。
    #[must_use]
    pub fn binary_len(&self) -> usize {
        1 + 3 * 8 + 8 * (self.leaves.len() + self.label_bitmap.len()) + self.labels.len()
    }

    /// Serializes this [`DomainSet`] in mihomo's exact MRSv1 binary format (`domain_set_bin.go`).
    pub fn write_bin<W: Write>(&self, w: &mut W) -> Result<(), DomainError> {
        w.write_all(&[1u8])?;

        write_i64_be(w, self.leaves.len())?;
        for &word in &self.leaves {
            w.write_all(&word.to_be_bytes())?;
        }

        write_i64_be(w, self.label_bitmap.len())?;
        for &word in &self.label_bitmap {
            w.write_all(&word.to_be_bytes())?;
        }

        write_i64_be(w, self.labels.len())?;
        w.write_all(&self.labels)?;
        Ok(())
    }

    /// Deserializes mihomo's exact MRSv1 binary format (`domain_set_bin.go`).
    pub fn read_bin<R: Read>(r: &mut R) -> Result<Self, DomainError> {
        Self::read_bin_raw(r).map(RawDomainSet::finalize)
    }

    pub(crate) fn read_bin_raw<R: Read>(r: &mut R) -> Result<RawDomainSet, DomainError> {
        let mut version = [0u8; 1];
        r.read_exact(&mut version)?;
        if version[0] != 1 {
            return Err(DomainError::InvalidVersion(version[0]));
        }

        let leaves = read_words(r)?;
        let label_bitmap = read_words(r)?;
        let labels_len = read_pos_len(r)?;
        let mut labels = Vec::new();
        r.take(labels_len as u64).read_to_end(&mut labels)?;
        if labels.len() != labels_len {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        check_node_layout(&label_bitmap, labels_len)?;
        Ok(RawDomainSet {
            leaves,
            label_bitmap,
            labels,
        })
    }

    fn init_index(&mut self) {
        self.ranks = Vec::with_capacity(self.label_bitmap.len() + 1);
        let mut acc: u32 = 0;
        self.ranks.push(0);
        for &word in &self.label_bitmap {
            acc = acc
                .checked_add(word.count_ones())
                .expect("domain set exceeds u32::MAX nodes");
            self.ranks.push(acc);
        }
        let total_ones = acc as usize;

        // Build sampled select1 table (word index for every 256th set bit).
        let sample_count = (total_ones >> SELECT_SAMPLE_SHIFT) + 2;
        let mut samples = Vec::with_capacity(sample_count);
        let mut next_target: u32 = 0;
        for (word_idx, &word_end_rank) in self.ranks[1..].iter().enumerate() {
            while next_target < word_end_rank {
                samples.push(word_idx as u32);
                next_target = next_target.saturating_add(SELECT_SAMPLE_STEP as u32);
                if (next_target as usize) >= total_ones {
                    break;
                }
            }
            if (next_target as usize) >= total_ones {
                break;
            }
        }
        samples.push(self.label_bitmap.len().saturating_sub(1) as u32);
        self.select_samples = samples.into_boxed_slice();

        let cached_nodes = total_ones.min(FAST_NODE_CACHE_LIMIT);
        let mut node_bm_start = Vec::with_capacity(cached_nodes);
        let mut bm_idx = 0;
        for _ in 0..cached_nodes {
            node_bm_start.push(bm_idx as u32);
            bm_idx = self.next_one_bit(bm_idx) + 1;
        }
        self.node_bm_start = node_bm_start.into_boxed_slice();
    }

    // LOUDS 里相邻的两个 0 才是同一节点的两条边。按字跳过无分支的长链，保留跨字的相邻边。
    fn edges_are_sorted(&self) -> bool {
        let mut previous = 1;
        for (index, &word) in self.label_bitmap.iter().enumerate() {
            let mut pairs = !(word | (word << 1) | previous);
            previous = word >> 63;
            while pairs != 0 {
                let bit = pairs.trailing_zeros();
                let ones = self.ranks[index] + (word & ((1 << bit) - 1)).count_ones();
                let edge = index * 64 + bit as usize - ones as usize;
                if edge >= self.labels.len() {
                    return true; // 末字补零。
                }
                if self.labels[edge - 1] >= self.labels[edge] {
                    return false;
                }
                pairs &= pairs - 1;
            }
        }
        true
    }

    #[inline]
    fn node_first_edge(&self, node_id: usize) -> usize {
        if let Some(&bm) = self.node_bm_start.get(node_id) {
            bm as usize
        } else {
            self.select_ith_one(node_id - 1) + 1
        }
    }

    #[inline]
    fn next_one_bit(&self, bm_idx: usize) -> usize {
        let mut word_idx = bm_idx >> 6;
        let bit_idx = bm_idx & 63;
        if word_idx >= self.label_bitmap.len() {
            return bm_idx;
        }
        let masked = self.label_bitmap[word_idx] >> bit_idx;
        if masked != 0 {
            return bm_idx + masked.trailing_zeros() as usize;
        }
        word_idx += 1;
        while word_idx < self.label_bitmap.len() {
            let w = self.label_bitmap[word_idx];
            if w != 0 {
                return (word_idx << 6) + w.trailing_zeros() as usize;
            }
            word_idx += 1;
        }
        bm_idx
    }

    /// Counts the number of `0` bits strictly before bit index `i` in `label_bitmap`.
    #[inline]
    fn count_zeros(&self, i: usize) -> usize {
        let word_idx = i >> 6;
        let bit_idx = i & 63;
        let mut ones = self.ranks[word_idx] as usize;
        if bit_idx > 0 {
            let mask = (1u64 << bit_idx) - 1;
            ones += (self.label_bitmap[word_idx] & mask).count_ones() as usize;
        }
        i - ones
    }

    /// Returns the bit index of the `i`-th (0-indexed) `1` bit in `label_bitmap`.
    #[inline]
    fn select_ith_one(&self, i: usize) -> usize {
        let target = i as u32;
        let sample_idx = i >> SELECT_SAMPLE_SHIFT;
        let lo = self.select_samples[sample_idx] as usize;
        let hi = self.select_samples[sample_idx + 1] as usize;
        let word_idx = if hi - lo <= 16 {
            let mut idx = lo;
            while idx < hi && self.ranks[idx + 1] <= target {
                idx += 1;
            }
            idx
        } else {
            lo + self.ranks[lo..=hi + 1].partition_point(|&r| r <= target) - 1
        };
        let rem = i - self.ranks[word_idx] as usize;
        (word_idx << 6) + select_in_word(self.label_bitmap[word_idx], rem)
    }
}

#[derive(Clone, Copy)]
enum EdgeMatch {
    ComplexWildcard,
    Found(usize),
    Miss,
}

#[derive(Clone, Copy)]
enum Backtrack {
    Matched,
    Resume(usize, usize, usize),
    Exhausted,
}

#[inline]
fn select_in_word(mut word: u64, mut rem: usize) -> usize {
    let mut pos = 0usize;
    let c32 = (word as u32).count_ones() as usize;
    if rem >= c32 {
        rem -= c32;
        word >>= 32;
        pos += 32;
    }
    let c16 = (word as u16).count_ones() as usize;
    if rem >= c16 {
        rem -= c16;
        word >>= 16;
        pos += 16;
    }
    let c8 = (word as u8).count_ones() as usize;
    if rem >= c8 {
        rem -= c8;
        word >>= 8;
        pos += 8;
    }
    let c4 = ((word & 0xf) as u8).count_ones() as usize;
    if rem >= c4 {
        rem -= c4;
        word >>= 4;
        pos += 4;
    }
    let c2 = ((word & 0x3) as u8).count_ones() as usize;
    if rem >= c2 {
        rem -= c2;
        word >>= 2;
        pos += 2;
    }
    let c1 = (word & 1) as usize;
    if rem >= c1 {
        pos += 1;
    }
    pos
}

fn read_words<R: Read>(reader: &mut R) -> Result<Vec<u64>, DomainError> {
    let length = read_pos_len(reader)?;
    let mut words = Vec::with_capacity(length.min(4_096));
    for _ in 0..length {
        let mut word = [0; 8];
        reader.read_exact(&mut word)?;
        words.push(u64::from_be_bytes(word));
    }
    Ok(words)
}

fn check_node_layout(bitmap: &[u64], labels: usize) -> Result<(), DomainError> {
    if labels >= u32::MAX as usize {
        return Err(DomainError::InvalidStructure);
    }
    // Each stored node ends with a set bit. Each unset bit adds one edge and one child.
    let bits = labels
        .checked_mul(2)
        .and_then(|count| count.checked_add(1))
        .ok_or(DomainError::InvalidStructure)?;
    // init_index counts set bits in whole words. Padding cannot add nodes.
    let words = bits.div_ceil(64);
    if bitmap.len() < words
        || (!bits.is_multiple_of(64) && bitmap[words - 1] >> (bits % 64) != 0)
        || bitmap[words..].iter().any(|&word| word != 0)
    {
        return Err(DomainError::InvalidStructure);
    }
    let mut pending = 1usize;
    for (index, &word) in bitmap[..words].iter().enumerate() {
        let width = (bits - 64 * index).min(64);
        let ends = word.count_ones() as usize;
        // 整个字的结束标记也用不完当前队列时，不可能在字中间提前闭合。
        if pending > ends {
            pending = pending + width - 2 * ends;
            continue;
        }
        for bit in 0..width {
            if word & (1 << bit) == 0 {
                pending += 1;
            } else {
                pending -= 1;
                if pending == 0 && 64 * index + bit + 1 != bits {
                    return Err(DomainError::InvalidStructure);
                }
            }
        }
    }
    (pending == 0)
        .then_some(())
        .ok_or(DomainError::InvalidStructure)
}

fn validate_domain(domain: &str) -> Result<(), DomainError> {
    if domain.is_empty() {
        return Err(invalid_domain(domain, "domain is empty"));
    }
    if domain.ends_with('.') {
        return Err(invalid_domain(domain, "trailing dot is not allowed"));
    }
    if domain.chars().next().is_some_and(char::is_whitespace) {
        return Err(invalid_domain(domain, "leading whitespace is not allowed"));
    }
    if domain.chars().next_back().is_some_and(char::is_whitespace) {
        return Err(invalid_domain(domain, "trailing whitespace is not allowed"));
    }

    let mut parts = domain.split('.');
    let _first = parts.next();
    let mut has_rest = false;
    for (idx, part) in parts.enumerate() {
        has_rest = true;
        if part.is_empty() {
            return Err(invalid_domain(
                domain,
                format!("label {} is empty", idx + 2),
            ));
        }
    }

    if !domain.contains(['+', '*']) {
        return Ok(());
    }
    for (idx, part) in domain.split('.').enumerate() {
        if part.contains(COMPLEX_WILDCARD) {
            if part != COMPLEX_WILDCARD {
                return Err(invalid_domain(
                    domain,
                    format!(
                        "{COMPLEX_WILDCARD:?} wildcard must occupy the entire label {}",
                        idx + 1
                    ),
                ));
            }
            if idx != 0 {
                return Err(invalid_domain(
                    domain,
                    format!("{COMPLEX_WILDCARD:?} wildcard is only allowed in the first label"),
                ));
            }
            if !has_rest {
                return Err(invalid_domain(
                    domain,
                    format!("{COMPLEX_WILDCARD:?} wildcard must be followed by another label"),
                ));
            }
        }
        if part.contains(WILDCARD) && part != WILDCARD {
            return Err(invalid_domain(
                domain,
                format!(
                    "{WILDCARD:?} wildcard must occupy the entire label {}",
                    idx + 1
                ),
            ));
        }
    }

    Ok(())
}

fn push_reversed_runes(out: &mut Vec<u8>, s: &str) {
    out.reserve(s.len());
    let mut utf8 = [0u8; 4];
    for ch in s.chars().rev() {
        out.extend_from_slice(ch.encode_utf8(&mut utf8).as_bytes());
    }
}

#[inline]
fn key_bytes(buf: &[u8], span: (u32, u32)) -> &[u8] {
    &buf[span.0 as usize..span.1 as usize]
}

fn build_domain_set(buf: Vec<u8>, mut spans: Vec<(u32, u32)>) -> Option<DomainSet> {
    if spans.is_empty() {
        return None;
    }
    spans.sort_unstable_by(|&a, &b| key_bytes(&buf, a).cmp(key_bytes(&buf, b)));
    spans.dedup_by(|a, b| key_bytes(&buf, *a) == key_bytes(&buf, *b));

    let mut leaves: Vec<u64> = Vec::new();
    let mut label_bitmap: Vec<u64> = Vec::new();
    let mut labels: Vec<u8> = Vec::new();

    let count = u32::try_from(spans.len()).expect("domain set exceeds u32::MAX entries");
    let mut l_idx: usize = 0;
    let mut node_id: usize = 0;
    let mut queue: Vec<(u32, u32)> = vec![(0, count)];
    let mut next: Vec<(u32, u32)> = Vec::new();

    let mut col: usize = 0;
    while !queue.is_empty() {
        for &(mut s, e) in &queue {
            if col == key_bytes(&buf, spans[s as usize]).len() {
                s += 1;
                set_bit(&mut leaves, node_id, true);
            }
            let mut j = s;
            while j < e {
                let frm = j;
                let byte = key_bytes(&buf, spans[frm as usize])[col];
                while j < e && key_bytes(&buf, spans[j as usize])[col] == byte {
                    j += 1;
                }
                next.push((frm, j));
                labels.push(byte);
                set_bit(&mut label_bitmap, l_idx, false);
                l_idx += 1;
            }
            set_bit(&mut label_bitmap, l_idx, true);
            l_idx += 1;
            node_id += 1;
        }
        std::mem::swap(&mut queue, &mut next);
        next.clear();
        col += 1;
    }

    // Free build temporaries before shrinking output buffers and allocating the rank table.
    drop(buf);
    drop(spans);
    drop(queue);
    drop(next);

    leaves.shrink_to_fit();
    label_bitmap.shrink_to_fit();
    labels.shrink_to_fit();

    let mut ds = DomainSet {
        leaves,
        label_bitmap,
        labels,
        ranks: Vec::new(),
        select_samples: Box::new([]),
        node_bm_start: Box::new([]),
        // 构建前已按完整反向键排序，同一前缀的边严格递增。
        sorted_edges: true,
    };
    ds.init_index();
    debug_assert!(ds.edges_are_sorted());
    Some(ds)
}

#[inline]
fn rev_lower_at(key: &[u8], i: usize) -> u8 {
    let c = key[key.len() - 1 - i];
    c.to_ascii_lowercase()
}

#[inline]
fn set_bit(bm: &mut Vec<u64>, i: usize, v: bool) {
    let word = i >> 6;
    if word >= bm.len() {
        bm.resize(word + 1, 0);
    }
    if v {
        bm[word] |= 1u64 << (i & 63);
    }
}

#[inline]
fn get_bit(bm: &[u64], i: usize) -> bool {
    let word = i >> 6;
    word < bm.len() && (bm[word] & (1u64 << (i & 63))) != 0
}

fn write_i64_be<W: Write>(w: &mut W, len: usize) -> Result<(), DomainError> {
    let n = i64::try_from(len).map_err(|_| DomainError::InvalidLength(-1))?;
    w.write_all(&n.to_be_bytes())?;
    Ok(())
}

fn read_pos_len<R: Read>(r: &mut R) -> Result<usize, DomainError> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    let n = i64::from_be_bytes(buf);
    if n < 1 {
        return Err(DomainError::InvalidLength(n));
    }
    usize::try_from(n).map_err(|_| DomainError::InvalidLength(n))
}

#[cfg(test)]
mod tests {
    use super::{DomainSet, DomainSetBuilder, DomainTrie, valid_and_split_domain};
    use std::io::Cursor;

    #[test]
    fn domain_validation_rejects_malformed_patterns() {
        assert!(valid_and_split_domain("").is_err());
        assert!(valid_and_split_domain("example.com.").is_err());
        assert!(valid_and_split_domain(" example.com").is_err());
        assert!(valid_and_split_domain("example.com ").is_err());
        assert!(valid_and_split_domain("a..b").is_err());
        assert!(valid_and_split_domain("+").is_err());
        assert!(valid_and_split_domain("a.+.com").is_err());
        assert!(valid_and_split_domain("*a.com").is_err());
        assert!(valid_and_split_domain("a*b.com").is_err());

        assert_eq!(
            valid_and_split_domain("+.Google.COM").unwrap(),
            vec!["+", "google", "com"]
        );
        assert_eq!(
            valid_and_split_domain(".example.com").unwrap(),
            vec!["", "example", "com"]
        );
    }

    #[test]
    fn domain_matching_uses_pinned_simple_lowercase() {
        let mut trie = DomainTrie::new();
        trie.insert("+.İ.example", ()).unwrap();
        trie.insert("\u{1DF40}.example", ()).unwrap();
        let set = trie.to_domain_set().unwrap();

        for matching in ["i.example", "sub.İ.example", "\u{1DF40}.example"] {
            assert_eq!(trie.search(matching), Some(&()), "{matching}");
            assert!(set.has(matching), "{matching}");
        }
        for unmatched in ["i\u{0307}.example", "\u{1DF41}.example"] {
            assert_eq!(trie.search(unmatched), None, "{unmatched}");
            assert!(!set.has(unmatched), "{unmatched}");
        }
    }

    #[test]
    fn trie_and_domain_set_agree_on_wildcards_and_unicode() {
        let patterns = [
            "example.com",
            "+.google.com",
            ".sub.org",
            "*.wildcard.net",
            "a.*.deep.io",
            "+.测试.example",
        ];

        let mut trie = DomainTrie::new();
        let mut builder = DomainSetBuilder::new();
        for pat in patterns {
            trie.insert(pat, pat).unwrap();
            builder.insert(pat).unwrap();
        }
        let ds_from_builder = builder.build().unwrap();
        let ds_from_trie = trie.to_domain_set().unwrap();
        assert_eq!(ds_from_builder, ds_from_trie);

        let queries = [
            ("example.com", true),
            ("sub.example.com", false),
            ("google.com", true),
            ("www.google.com", true),
            ("a.b.google.com", true),
            ("sub.org", false),
            ("a.sub.org", true),
            ("a.b.sub.org", true),
            ("wildcard.net", false),
            ("one.wildcard.net", true),
            ("two.one.wildcard.net", false),
            ("a.x.deep.io", true),
            ("a.x.y.deep.io", false),
            ("b.x.deep.io", false),
            ("测试.example", true),
            ("sub.测试.example", true),
            ("WWW.GOOGLE.COM", true),
        ];

        for (q, expected) in queries {
            assert_eq!(
                trie.search(q).is_some(),
                expected,
                "DomainTrie mismatch for {q}"
            );
            assert_eq!(
                ds_from_builder.has(q),
                expected,
                "DomainSet mismatch for {q}"
            );
        }

        // Binary roundtrip
        let mut buf = Vec::new();
        ds_from_builder.write_bin(&mut buf).unwrap();
        let decoded = DomainSet::read_bin(&mut Cursor::new(&buf)).unwrap();
        assert_eq!(decoded, ds_from_builder);
    }

    #[test]
    fn trie_rejects_malformed_prefixes_before_wildcard_fallback() {
        let mut trie = DomainTrie::new();
        trie.insert("+.example", "suffix").unwrap();
        trie.insert("api.*.example", "wildcard").unwrap();
        trie.insert("only.dev.example", "exact").unwrap();
        assert_eq!(trie.search("only.DEV.example"), Some(&"exact"));
        assert_eq!(trie.search("api.dev.example"), Some(&"wildcard"));
        assert_eq!(trie.search("other.dev.example"), Some(&"suffix"));
        assert_eq!(trie.search("example"), Some(&"suffix"));
        for bad in [
            ".example",
            "a..example",
            "x.+.example",
            "a*.example",
            "　a.example",
        ] {
            assert_eq!(trie.search(bad), None, "{bad}");
        }
    }

    #[test]
    fn wildcard_backtracking_prefers_exact_then_falls_back() {
        let mut builder = DomainSetBuilder::new();
        builder.insert("foo.bar.com").unwrap();
        builder.insert("*.bar.com").unwrap();
        builder.insert("baz.*.com").unwrap();
        let ds = builder.build().unwrap();

        assert!(ds.has("foo.bar.com"));
        assert!(ds.has("other.bar.com"));
        assert!(ds.has("baz.bar.com"));
        assert!(ds.has("baz.qux.com"));
        assert!(!ds.has("a.baz.qux.com"));
        assert!(!ds.has("bar.com"));
    }

    #[test]
    fn domain_set_rejects_node_terminators_outside_the_layout() {
        let mut builder = DomainSetBuilder::new();
        builder.insert("a").unwrap();
        let original = builder.build().unwrap();
        for extra_bit in [3, 5, 63, 64] {
            let mut set = original.clone();
            super::set_bit(&mut set.label_bitmap, extra_bit, true);
            let mut bytes = Vec::new();
            set.write_bin(&mut bytes).unwrap();
            assert!(matches!(
                DomainSet::read_bin(&mut bytes.as_slice()),
                Err(super::DomainError::InvalidStructure)
            ));
        }
    }

    #[test]
    fn domain_layout_checks_early_closure_across_a_whole_word_of_edges() {
        // 64 个边、65 个节点；中途队列耗尽后即使末尾的置位总数正确也不能接受。
        assert!(super::check_node_layout(&[0, u64::MAX, 1], 64).is_ok());
        assert!(super::check_node_layout(&[2, u64::MAX, 0], 64).is_err());
        assert!(super::check_node_layout(&[0, u64::MAX, 0], 64).is_err());
    }

    #[test]
    fn unsorted_siblings_across_bitmap_words_still_match() {
        // 根节点有 65 条边，只有横跨第 63、64 位的两个相邻标签逆序。
        let mut labels = (b'-'..=b'm').collect::<Vec<_>>();
        labels.swap(63, 64);
        let set = super::RawDomainSet {
            leaves: vec![u64::MAX - 1, 3],
            label_bitmap: vec![0, u64::MAX - 1, 7],
            labels,
        }
        .finalize();
        assert!(set.has("l") && set.has("m"));
        assert!(!set.has("n"));
    }

    #[test]
    fn mihomo_domains_mrs_byte_exact_interop() {
        // Exact 58-byte payload decompressed from `reference/mihomo/bin/mihomo`
        // `convert-ruleset domain text` on ["example.com", "+.google.com"].
        let expected: &[u8] = &[
            0x01, // version = 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // leaves len = 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x20, 0x00, // leaves[0]
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // label_bitmap len = 1
            0x00, 0x00, 0x00, 0x07, 0x55, 0x55, 0x4a, 0xaa, // label_bitmap[0]
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, // labels len = 17
            b'm', b'o', b'c', b'.', b'e', b'l', b'g', b'p', b'o', b'm', b'o', b'a', b'g', b'x',
            b'.', b'e', b'+',
        ];

        let mut builder = DomainSetBuilder::new();
        builder.insert("example.com").unwrap();
        builder.insert("+.google.com").unwrap();
        let ds = builder.build().unwrap();

        let mut actual = Vec::new();
        ds.write_bin(&mut actual).unwrap();
        assert_eq!(
            actual, expected,
            "MRSv1 DomainSet payload must match mihomo byte-for-byte"
        );

        let decoded = DomainSet::read_bin(&mut Cursor::new(expected)).unwrap();
        assert_eq!(decoded, ds);
        assert!(decoded.has("example.com"));
        assert!(decoded.has("google.com"));
        assert!(decoded.has("mail.google.com"));
        assert!(!decoded.has("sub.example.com"));
    }

    #[test]
    fn domain_set_builder_ascii_fast_path_matches_valid_and_split() {
        let valid_inputs = [
            "Example.COM",
            "+.Google.COM",
            ".Dot.Example.Org",
            "*.Wild.Example.Net",
            "a.*.b.com",
            "localhost",
            "123.example.com",
        ];
        let invalid_inputs = [
            "",
            "example.com.",
            " example.com",
            "example.com ",
            "\texample.com",
            "a..b",
            "+",
            "+.",
            ".",
            "..example.com",
            "a.+.com",
            "+a.com",
            "a*.com",
        ];

        let mut fast = DomainSetBuilder::new();
        let mut ref_builder = DomainSetBuilder::new();
        for domain in valid_inputs {
            fast.insert(domain).unwrap();
            let mut parts = valid_and_split_domain(domain).unwrap();
            if parts[0] == super::COMPLEX_WILDCARD {
                ref_builder.insert_parts(&parts[1..]);
                ref_builder.insert_parts(&parts);
            } else {
                if parts[0] == super::DOT_WILDCARD {
                    parts[0] = super::COMPLEX_WILDCARD.to_owned();
                }
                ref_builder.insert_parts(&parts);
            }
        }
        assert_eq!(fast.build().unwrap(), ref_builder.build().unwrap());

        for domain in invalid_inputs {
            assert!(fast.insert(domain).is_err(), "accepted {domain:?}");
        }
    }

    #[test]
    fn domain_set_builder_dedups_and_trims_backing_vectors() {
        let mut builder = DomainSetBuilder::new();
        for pat in [
            "+.example.com",
            "+.EXAMPLE.COM",
            "example.com",
            ".sub.测试.org",
            "+.测试.org",
            "*.cdn.example.net",
        ] {
            builder.insert(pat).unwrap();
        }
        builder.reset();
        assert!(builder.is_empty());
        assert!(builder.build().is_none());

        for i in 0..200 {
            builder.insert(&format!("+.host-{i}.example.com")).unwrap();
        }
        builder.insert("+.测试.example").unwrap();
        builder.insert(".only-sub.测试.org").unwrap();
        let ds = builder.build().unwrap();

        assert_eq!(ds.leaves.capacity(), ds.leaves.len());
        assert_eq!(ds.label_bitmap.capacity(), ds.label_bitmap.len());
        assert_eq!(ds.labels.capacity(), ds.labels.len());
        assert!(ds.has("host-42.example.com"));
        assert!(ds.has("a.host-42.example.com"));
        assert!(ds.has("测试.example"));
        assert!(ds.has("sub.测试.example"));
        assert!(!ds.has("only-sub.测试.org"));
        assert!(ds.has("a.only-sub.测试.org"));

        let mut buf = Vec::new();
        ds.write_bin(&mut buf).unwrap();
        let decoded = DomainSet::read_bin(&mut Cursor::new(&buf)).unwrap();
        assert_eq!(decoded, ds);
        assert_eq!(decoded.leaves.capacity(), decoded.leaves.len());
        assert_eq!(decoded.label_bitmap.capacity(), decoded.label_bitmap.len());
        assert_eq!(decoded.labels.capacity(), decoded.labels.len());
    }

    #[test]
    fn select_in_word_and_large_domain_set_match_trie() {
        for word in [
            1u64,
            1u64 << 63,
            u64::MAX,
            0xAAAA_AAAA_AAAA_AAAA,
            0x5555_5555_5555_5555,
            0x8000_0001_0001_0001,
            0x0123_4567_89AB_CDEF,
        ] {
            let mut expected = Vec::new();
            for bit in 0..64 {
                if (word >> bit) & 1 != 0 {
                    expected.push(bit);
                }
            }
            for (rank, &bit) in expected.iter().enumerate() {
                assert_eq!(
                    super::select_in_word(word, rank),
                    bit,
                    "word={word:#x} rank={rank}"
                );
            }
        }

        // Large set exercising multiple select_samples buckets and beyond FAST_NODE_CACHE_LIMIT.
        let mut trie = DomainTrie::new();
        let mut builder = DomainSetBuilder::new();
        for i in 0..2_000 {
            let pat = format!("+.sub{i:04}.zone{}.example.com", i % 17);
            trie.insert(&pat, i).unwrap();
            builder.insert(&pat).unwrap();
        }
        trie.insert("*.wild.example.org", 9999).unwrap();
        builder.insert("*.wild.example.org").unwrap();
        let ds = builder.build().unwrap();
        assert!(ds.sorted_edges);

        for i in [0, 1, 333, 1024, 1999] {
            let hit = format!("a.b.sub{i:04}.zone{}.example.com", i % 17);
            assert!(ds.has(&hit), "missing hit {hit}");
            assert_eq!(trie.search(&hit), Some(&i));
        }
        assert!(ds.has("node1.wild.example.org"));
        assert!(!ds.has("a.b.wild.example.org"));
        assert!(!ds.has("sub9999.zone0.example.com"));
        assert_eq!(trie.search("sub9999.zone0.example.com"), None);
    }
}
