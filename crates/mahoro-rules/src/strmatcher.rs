//! String and domain matchers (`Full`, `Substr`, `Domain`, `Regex`) and indexed matcher groups.
//!
//! Ported from `reference/mihomo/component/geodata/strmatcher/` (`strmatcher.go`, `matchers.go`,
//! `mph_matcher.go`). Uses linear-time RE2-compatible `regex::Regex` matching Go's `regexp`.

use std::collections::HashMap;
use std::fmt;

use regex::Regex;

/// Matcher kind mirroring `component/geodata/strmatcher.Type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MatcherType {
    /// Exact full-string match.
    Full,
    /// Substring (`contains`) match.
    Substr,
    /// Domain or subdomain suffix match (`a.example.com` and `example.com`, not `badexample.com`).
    Domain,
    /// Regular expression match (case-sensitive RE2 semantics).
    Regex,
}

/// Compiled single-pattern string matcher mirroring `strmatcher.Matcher`.
#[derive(Debug, Clone)]
pub enum StrMatcher {
    /// Exact string equality.
    Full(String),
    /// Substring match.
    Substr(String),
    /// Domain suffix match.
    Domain(String),
    /// Compiled RE2-compatible regex.
    Regex(Regex),
}

impl StrMatcher {
    /// Compiles a new matcher for `pattern` of kind `matcher_type`.
    pub fn new(matcher_type: MatcherType, pattern: &str) -> Result<Self, regex::Error> {
        match matcher_type {
            MatcherType::Full => Ok(Self::Full(pattern.to_owned())),
            MatcherType::Substr => Ok(Self::Substr(pattern.to_owned())),
            MatcherType::Domain => Ok(Self::Domain(pattern.to_owned())),
            MatcherType::Regex => Ok(Self::Regex(Regex::new(pattern)?)),
        }
    }

    /// Returns `true` if `s` matches this pattern.
    #[must_use]
    pub fn is_match(&self, s: &str) -> bool {
        match self {
            Self::Full(pat) => s == pat,
            Self::Substr(pat) => s.contains(pat.as_str()),
            Self::Domain(pat) => match_domain_suffix(pat, s),
            Self::Regex(re) => re.is_match(s),
        }
    }
}

impl fmt::Display for StrMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full(p) => write!(f, "full:{p}"),
            Self::Substr(p) => write!(f, "keyword:{p}"),
            Self::Domain(p) => write!(f, "domain:{p}"),
            Self::Regex(re) => write!(f, "regexp:{}", re.as_str()),
        }
    }
}

#[inline]
fn match_domain_suffix(pattern: &str, s: &str) -> bool {
    if !s.ends_with(pattern) {
        return false;
    }
    s.len() == pattern.len() || s.as_bytes()[s.len() - pattern.len() - 1] == b'.'
}

/// Multi-pattern indexed matcher group mirroring `strmatcher.MphMatcherGroup` / `IndexMatcher`.
///
/// Full and domain-suffix patterns are indexed in O(1) hash tables by domain/suffix labels;
/// substring and regex patterns are scanned sequentially. Returns 1-based pattern IDs matching
/// mihomo's `AddPattern` convention.
#[derive(Debug, Default)]
pub struct MatcherGroup {
    next_id: u32,
    full_map: HashMap<String, Vec<u32>>,
    domain_map: HashMap<String, Vec<u32>>,
    linear: Vec<(u32, StrMatcher)>,
}

impl MatcherGroup {
    /// Creates an empty [`MatcherGroup`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a pattern and returns its 1-based identifier.
    pub fn add_pattern(
        &mut self,
        pattern: &str,
        matcher_type: MatcherType,
    ) -> Result<u32, regex::Error> {
        self.next_id += 1;
        let id = self.next_id;
        match matcher_type {
            MatcherType::Full => {
                self.full_map
                    .entry(pattern.to_owned())
                    .or_default()
                    .push(id);
            }
            MatcherType::Domain => {
                self.domain_map
                    .entry(pattern.to_owned())
                    .or_default()
                    .push(id);
            }
            MatcherType::Substr | MatcherType::Regex => {
                let matcher = StrMatcher::new(matcher_type, pattern)?;
                self.linear.push((id, matcher));
            }
        }
        Ok(id)
    }

    /// Returns all pattern IDs that match `input`.
    #[must_use]
    pub fn match_ids(&self, input: &str) -> Vec<u32> {
        let mut out = Vec::new();
        if let Some(ids) = self.full_map.get(input) {
            out.extend_from_slice(ids);
        }

        // Check `input` itself and every dot-delimited suffix against `domain_map`.
        if !self.domain_map.is_empty() {
            if let Some(ids) = self.domain_map.get(input) {
                out.extend_from_slice(ids);
            }
            let bytes = input.as_bytes();
            for (idx, &b) in bytes.iter().enumerate() {
                if b == b'.'
                    && idx + 1 < bytes.len()
                    && let Some(ids) = self.domain_map.get(&input[idx + 1..])
                {
                    out.extend_from_slice(ids);
                }
            }
        }

        for (id, matcher) in &self.linear {
            if matcher.is_match(input) {
                out.push(*id);
            }
        }

        out
    }

    /// Returns `true` if any pattern in the group matches `input`.
    #[must_use]
    pub fn is_match(&self, input: &str) -> bool {
        if self.full_map.contains_key(input) {
            return true;
        }
        if !self.domain_map.is_empty() {
            if self.domain_map.contains_key(input) {
                return true;
            }
            let bytes = input.as_bytes();
            for (idx, &b) in bytes.iter().enumerate() {
                if b == b'.'
                    && idx + 1 < bytes.len()
                    && self.domain_map.contains_key(&input[idx + 1..])
                {
                    return true;
                }
            }
        }
        self.linear.iter().any(|(_, m)| m.is_match(input))
    }

    /// Returns the total number of patterns added to this group.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.next_id as usize
    }

    /// Returns `true` if no patterns have been added.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.next_id == 0
    }
}

#[cfg(test)]
mod tests {
    use super::{MatcherGroup, MatcherType, StrMatcher};

    #[test]
    fn single_matchers_semantics() {
        let full = StrMatcher::new(MatcherType::Full, "example.com").unwrap();
        assert!(full.is_match("example.com"));
        assert!(!full.is_match("www.example.com"));
        assert_eq!(full.to_string(), "full:example.com");

        let sub = StrMatcher::new(MatcherType::Substr, "google").unwrap();
        assert!(sub.is_match("www.google.co.jp"));
        assert!(!sub.is_match("example.com"));
        assert_eq!(sub.to_string(), "keyword:google");

        let dom = StrMatcher::new(MatcherType::Domain, "example.com").unwrap();
        assert!(dom.is_match("example.com"));
        assert!(dom.is_match("a.b.example.com"));
        assert!(!dom.is_match("badexample.com"));
        assert_eq!(dom.to_string(), "domain:example.com");

        let re = StrMatcher::new(MatcherType::Regex, r"^cdn[0-9]+\.example\.com$").unwrap();
        assert!(re.is_match("cdn42.example.com"));
        assert!(!re.is_match("CDN42.example.com"));
        assert!(!re.is_match("cdn.example.com"));
    }

    #[test]
    fn matcher_group_indexes_all_four_types() {
        let mut g = MatcherGroup::new();
        let id_full = g.add_pattern("exact.org", MatcherType::Full).unwrap();
        let id_dom = g.add_pattern("google.com", MatcherType::Domain).unwrap();
        let id_sub = g.add_pattern("tracker", MatcherType::Substr).unwrap();
        let id_re = g
            .add_pattern(r"^api-[0-9]+\.net$", MatcherType::Regex)
            .unwrap();

        assert_eq!(g.len(), 4);
        assert_eq!(g.match_ids("exact.org"), vec![id_full]);
        assert_eq!(g.match_ids("mail.google.com"), vec![id_dom]);
        assert!(!g.is_match("notgoogle.com"));
        assert_eq!(g.match_ids("ad.tracker.example"), vec![id_sub]);
        assert_eq!(g.match_ids("api-7.net"), vec![id_re]);
        assert!(g.match_ids("unmatched.test").is_empty());
    }
}
