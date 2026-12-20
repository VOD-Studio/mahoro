//! Domain validation, `DomainTrie<T>`, and MRSv1 succinct LOUDS `DomainSet`.
//!
//! Ported from `reference/mihomo/component/trie/` (`domain.go`, `domain_set.go`,
//! `domain_set_bin.go`). Produces byte-for-byte identical MRSv1 binary payloads
//! to mihomo's `DomainSet.WriteBin` and supports exact wildcard backtracking.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read, Write};

use crate::case::go_to_lower;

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

    let lowered = go_to_lower(domain);
    let parts: Vec<String> = lowered.split(DOMAIN_STEP).map(str::to_owned).collect();

    if parts.len() == 1 {
        if parts[0].is_empty() {
            return Err(invalid_domain(domain, "domain is empty"));
        }
    } else {
        for (idx, part) in parts[1..].iter().enumerate() {
            if part.is_empty() {
                return Err(invalid_domain(
                    domain,
                    format!("label {} is empty", idx + 2),
                ));
            }
        }
    }

    for (idx, part) in parts.iter().enumerate() {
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
            if parts.len() == 1 {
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

    Ok(parts)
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
        let mut parts = valid_and_split_domain(domain)?;
        if parts[0] == COMPLEX_WILDCARD {
            self.insert_parts(&parts[1..], data.clone());
            parts[0] = DOT_WILDCARD.to_owned();
            self.insert_parts(&parts, data);
        } else {
            self.insert_parts(&parts, data);
        }
        Ok(())
    }

    fn insert_parts(&mut self, parts: &[String], data: T) {
        let mut node = &mut self.root;
        for part in parts.iter().rev() {
            node = node.children.entry(part.clone()).or_default();
        }
        node.data = Some(data);
    }

    /// Searches for `domain` with priority: static label > `*` wildcard > `.` dot-wildcard.
    #[must_use]
    pub fn search(&self, domain: &str) -> Option<&T> {
        let parts = valid_and_split_domain(domain).ok()?;
        if parts[0].is_empty() {
            return None;
        }
        Self::search_node(&self.root, &parts).and_then(|n| n.data.as_ref())
    }

    fn search_node<'a>(node: &'a TrieNode<T>, parts: &[String]) -> Option<&'a TrieNode<T>> {
        let Some((last, rest)) = parts.split_last() else {
            return Some(node);
        };

        if let Some(child) = node.children.get(last.as_str())
            && let Some(found) = Self::search_node(child, rest)
            && found.data.is_some()
        {
            return Some(found);
        }

        if let Some(child) = node.children.get(WILDCARD)
            && let Some(found) = Self::search_node(child, rest)
            && found.data.is_some()
        {
            return Some(found);
        }

        node.children.get(DOT_WILDCARD)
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
        let mut keys = Vec::new();
        self.foreach(|domain, _| {
            let internal = if domain.starts_with(DOMAIN_STEP) {
                format!("{COMPLEX_WILDCARD}{domain}")
            } else {
                domain
            };
            keys.push(reverse_runes(&internal));
            true
        });
        build_domain_set(keys)
    }
}

/// Incremental builder for an immutable succinct [`DomainSet`].
#[derive(Debug, Default)]
pub struct DomainSetBuilder {
    keys: Vec<String>,
}

impl DomainSetBuilder {
    /// Creates an empty [`DomainSetBuilder`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates and adds a domain pattern (same syntax as [`DomainTrie::insert`]).
    pub fn insert(&mut self, domain: &str) -> Result<(), DomainError> {
        if domain.is_ascii() {
            validate_ascii_domain(domain)?;
            let bytes = domain.as_bytes();
            if bytes.starts_with(b"+.") {
                self.keys.push(reverse_ascii_lower(&bytes[2..], None));
                self.keys.push(reverse_ascii_lower(bytes, None));
            } else if bytes.starts_with(b".") {
                self.keys
                    .push(reverse_ascii_lower(bytes, Some(COMPLEX_WILDCARD_BYTE)));
            } else {
                self.keys.push(reverse_ascii_lower(bytes, None));
            }
            return Ok(());
        }
        let mut parts = valid_and_split_domain(domain)?;
        if parts[0] == COMPLEX_WILDCARD {
            self.insert_parts(&parts[1..]);
            self.insert_parts(&parts);
        } else {
            if parts[0] == DOT_WILDCARD {
                parts[0] = COMPLEX_WILDCARD.to_owned();
            }
            self.insert_parts(&parts);
        }
        Ok(())
    }

    fn insert_parts(&mut self, parts: &[String]) {
        self.keys.push(reverse_runes(&parts.join(DOMAIN_STEP)));
    }

    /// Returns `true` if no domain patterns have been collected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Discards all collected domain patterns.
    pub fn reset(&mut self) {
        self.keys.clear();
    }

    /// Consumes accumulated patterns and constructs an immutable [`DomainSet`].
    #[must_use]
    pub fn build(&mut self) -> Option<DomainSet> {
        let keys = std::mem::take(&mut self.keys);
        build_domain_set(keys)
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
    ranks: Vec<usize>,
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

        let mut ds = Self {
            leaves,
            label_bitmap,
            labels,
            ranks: Vec::new(),
        };
        ds.init_index();
        Ok(ds)
    }

    fn init_index(&mut self) {
        self.ranks = Vec::with_capacity(self.label_bitmap.len() + 1);
        let mut acc: usize = 0;
        self.ranks.push(0);
        for &word in &self.label_bitmap {
            acc += word.count_ones() as usize;
            self.ranks.push(acc);
        }
    }

    /// Counts the number of `0` bits strictly before bit index `i` in `label_bitmap`.
    #[inline]
    fn count_zeros(&self, i: usize) -> usize {
        let word_idx = i >> 6;
        let bit_idx = i & 63;
        let mut ones = self.ranks[word_idx];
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
        let word_idx = self.ranks.partition_point(|&r| r <= i) - 1;
        let mut rem = i - self.ranks[word_idx];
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

fn validate_ascii_domain(domain: &str) -> Result<(), DomainError> {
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

    let mut parts = domain.split(DOMAIN_STEP);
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

    for (idx, part) in domain.split(DOMAIN_STEP).enumerate() {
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

fn reverse_ascii_lower(bytes: &[u8], suffix: Option<u8>) -> String {
    let mut out = Vec::with_capacity(bytes.len() + usize::from(suffix.is_some()));
    out.extend(bytes.iter().rev().map(u8::to_ascii_lowercase));
    if let Some(byte) = suffix {
        out.push(byte);
    }
    String::from_utf8(out).expect("ASCII bytes are valid UTF-8")
}

fn build_domain_set(mut keys: Vec<String>) -> Option<DomainSet> {
    if keys.is_empty() {
        return None;
    }
    keys.sort_unstable();
    keys.dedup();

    let mut leaves: Vec<u64> = Vec::new();
    let mut label_bitmap: Vec<u64> = Vec::new();
    let mut labels: Vec<u8> = Vec::new();

    let mut l_idx: usize = 0;
    let mut node_id: usize = 0;
    let mut queue: Vec<(usize, usize)> = Vec::with_capacity(keys.len());
    queue.push((0, keys.len()));
    let mut next: Vec<(usize, usize)> = Vec::with_capacity(keys.len());

    let mut col: usize = 0;
    while !queue.is_empty() {
        for &(mut s, e) in &queue {
            if col == keys[s].len() {
                s += 1;
                set_bit(&mut leaves, node_id, true);
            }
            let mut j = s;
            while j < e {
                let frm = j;
                let byte = keys[frm].as_bytes()[col];
                while j < e && keys[j].as_bytes()[col] == byte {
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
            let fast_err = fast.insert(domain).unwrap_err().to_string();
            let ref_err = valid_and_split_domain(domain).unwrap_err().to_string();
            assert_eq!(fast_err, ref_err, "error mismatch for {domain:?}");
        }
    }
}
