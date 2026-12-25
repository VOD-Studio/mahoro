//! Domain validation, `DomainTrie<T>`, and MRSv1 succinct LOUDS `DomainSet`.
//!
//! Ported from `reference/mihomo/component/trie/` (`domain.go`, `domain_set.go`,
//! `domain_set_bin.go`). Produces byte-for-byte identical MRSv1 binary payloads
//! to mihomo's `DomainSet.WriteBin` and supports exact wildcard backtracking.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read, Write};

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
    children: HashMap<String, TrieNode<T>>,
}

impl<T> Default for TrieNode<T> {
    fn default() -> Self {
        Self {
            data: None,
            children: HashMap::new(),
        }
    }
}

/// Reverse-label domain trie supporting exact, `*`, `.`, and `+.` patterns.
///
/// Mirrors `component/trie.DomainTrie[T]`.
#[derive(Debug, Clone)]
pub struct DomainTrie<T> {
    root: TrieNode<T>,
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
            self.insert_parts(suffix, data.clone());
            self.insert_parts(&domain[1..], data);
        } else {
            self.insert_parts(&domain, data);
        }
        Ok(())
    }

    fn insert_parts(&mut self, domain: &str, data: T) {
        let mut node = &mut self.root;
        for part in domain.rsplit('.') {
            node = node.children.entry(part.to_owned()).or_default();
        }
        node.data = Some(data);
    }

    /// Searches for `domain` with priority: static label > `*` wildcard > `.` dot-wildcard.
    #[must_use]
    pub fn search(&self, domain: &str) -> Option<&T> {
        if self.is_empty() || domain.starts_with('.') {
            return None;
        }
        // Check the entire name before a suffix wildcard can accept it.
        validate_domain(domain).ok()?;
        Self::search_node(&self.root, &go_to_lower_cow(domain))
    }

    fn search_node<'a>(node: &'a TrieNode<T>, domain: &str) -> Option<&'a T> {
        if domain.is_empty() {
            return node.data.as_ref();
        }
        let (rest, last) = domain.rsplit_once('.').unwrap_or(("", domain));
        if let Some(child) = node.children.get(last)
            && let Some(found) = Self::search_node(child, rest)
        {
            return Some(found);
        }
        if last != WILDCARD
            && let Some(child) = node.children.get(WILDCARD)
            && let Some(found) = Self::search_node(child, rest)
        {
            return Some(found);
        }
        node.children.get(DOT_WILDCARD)?.data.as_ref()
    }

    /// Returns `true` if no entries have been inserted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.root.children.is_empty()
    }

    /// Iterates over all stored patterns (exact and leading-`.` suffix entries) until `f` returns `false`.
    pub fn foreach<F>(&self, mut f: F)
    where
        F: FnMut(String, &T) -> bool,
    {
        for (key, node) in &self.root.children {
            let mut items = vec![key.as_str()];
            if !Self::foreach_rec(&mut items, node, &mut f) {
                return;
            }
            if let Some(ref data) = node.data
                && !f(key.clone(), data)
            {
                return;
            }
        }
    }

    fn foreach_rec<'a, F>(items: &mut Vec<&'a str>, node: &'a TrieNode<T>, f: &mut F) -> bool
    where
        F: FnMut(String, &T) -> bool,
    {
        for (key, child) in &node.children {
            items.insert(0, key.as_str());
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
        };
        ds.init_index();
        ds
    }
}

/// Immutable, succinct LOUDS trie for domain matching and MRSv1 serialization.
///
/// Mirrors `component/trie.DomainSet` (`domain_set.go`, `domain_set_bin.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSet {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
    /// Prefix sum of set bits (`1`s) before each 64-bit word of `label_bitmap`.
    /// Length is `label_bitmap.len() + 1`, with `ranks[0] = 0`.
    ranks: Vec<u32>,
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
        let mut stack: Vec<(usize, usize)> = Vec::new(); // (bm_idx, index)

        let mut i: usize = 0;
        while i < len {
            let mut restart = true;
            while restart {
                restart = false;
                let c = rev_lower_at(key, i);

                loop {
                    if get_bit(&self.label_bitmap, bm_idx) {
                        let mut resumed = false;
                        while let Some((cursor_bm, cursor_idx)) = stack.pop() {
                            let next_node_id = self.count_zeros(cursor_bm + 1);
                            let mut j = cursor_idx;
                            while j < len && rev_lower_at(key, j) != DOMAIN_STEP_BYTE {
                                j += 1;
                            }
                            if j == len {
                                if get_bit(&self.leaves, next_node_id) {
                                    return true;
                                }
                                continue;
                            }
                            let mut next_bm_idx = self.select_ith_one(next_node_id - 1) + 1;
                            while !get_bit(&self.label_bitmap, next_bm_idx) {
                                if self.labels[next_bm_idx - next_node_id] == DOMAIN_STEP_BYTE {
                                    bm_idx = next_bm_idx;
                                    node_id = next_node_id;
                                    i = j;
                                    resumed = true;
                                    break;
                                }
                                next_bm_idx += 1;
                            }
                            if resumed {
                                break;
                            }
                        }
                        if resumed {
                            restart = true;
                            break;
                        }
                        return false;
                    }

                    let edge_label = self.labels[bm_idx - node_id];
                    if edge_label == COMPLEX_WILDCARD_BYTE {
                        return true;
                    } else if edge_label == WILDCARD_BYTE {
                        stack.push((bm_idx, i));
                    } else if edge_label == c {
                        break;
                    }
                    bm_idx += 1;
                }

                if restart {
                    continue;
                }

                node_id = bm_idx - node_id + 1;
                if i == len - 1 {
                    if get_bit(&self.leaves, node_id) {
                        return true;
                    }
                    if stack.is_empty() {
                        return false;
                    }
                    bm_idx = self.select_ith_one(node_id);
                    restart = true;
                    continue;
                }
                bm_idx = self.select_ith_one(node_id - 1) + 1;
            }
            i += 1;
        }

        get_bit(&self.leaves, node_id)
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
        // Find the word whose cumulative ones strictly exceed `i`.
        let target = i as u32;
        let word_idx = self.ranks.partition_point(|&r| r <= target) - 1;
        let mut rem = i - self.ranks[word_idx] as usize;
        let mut word = self.label_bitmap[word_idx];
        loop {
            let tz = word.trailing_zeros() as usize;
            if rem == 0 {
                return (word_idx << 6) + tz;
            }
            word &= word - 1;
            rem -= 1;
        }
    }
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
    if bits.div_ceil(64) > bitmap.len() {
        return Err(DomainError::InvalidStructure);
    }
    let mut pending = 1usize;
    for index in 0..bits {
        if get_bit(bitmap, index) {
            pending -= 1;
            if pending == 0 {
                return if index == bits - 1 {
                    Ok(())
                } else {
                    Err(DomainError::InvalidStructure)
                };
            }
        } else {
            pending += 1;
        }
    }
    Err(DomainError::InvalidStructure)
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
    };
    ds.init_index();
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
}
