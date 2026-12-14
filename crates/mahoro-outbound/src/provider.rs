//! Shared proxy provider snapshots and mihomo's ordered name filters.

use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fancy_regex::{CompileError, Error, ParseError, Regex};

use crate::adapter::ProxyAdapter;

/// How a provider obtains its entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VehicleType {
    File,
    Http,
    Compatible,
    Inline,
}

impl VehicleType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "File",
            Self::Http => "HTTP",
            Self::Compatible => "Compatible",
            Self::Inline => "Inline",
        }
    }
}

/// The kind of entries exposed by a provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderType {
    Proxy,
    Rule,
}

impl ProviderType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "Proxy",
            Self::Rule => "Rule",
        }
    }
}

/// One immutable generation of a provider's proxies.
pub type ProxySnapshot = Arc<[Arc<dyn ProxyAdapter>]>;

/// The last time a group used a provider, shared with its lazy health checks.
#[derive(Default)]
pub struct ProviderActivity(Mutex<Option<Instant>>);

impl ProviderActivity {
    pub fn touch(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
    }

    pub fn used_within(&self, interval: Duration) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|time| time.elapsed() < interval)
    }
}

pub trait ProxySource: Send + Sync {
    fn proxies(&self) -> ProxySnapshot;

    fn health_url(&self) -> &str {
        ""
    }

    fn register_health_check(
        &self,
        _url: &str,
        _expected: &[RangeInclusive<u16>],
        _filter: &Arc<NameFilters>,
        _interval: Option<Duration>,
    ) {
    }

    fn touch(&self) {}
}

#[derive(Default)]
pub struct NameFilters(Vec<Regex>);

/// Provider filter and rename diagnostics are exposed by controller config reloads.
pub fn provider_regex(pattern: &str) -> Result<Regex, String> {
    Regex::new(pattern).map_err(|error| {
        let detail = match &error {
            Error::ParseError(_, ParseError::UnclosedOpenParen) => "missing closing )".into(),
            Error::ParseError(_, ParseError::InvalidClass) => "unterminated [] set".into(),
            Error::ParseError(_, ParseError::TrailingBackslash) => {
                r"illegal \ at end of pattern".into()
            }
            Error::ParseError(_, ParseError::InvalidEscape(escape)) => {
                format!("unrecognized escape sequence {escape}")
            }
            Error::ParseError(_, ParseError::UnknownFlag(flag)) => {
                format!("unrecognized grouping construct: {flag}")
            }
            Error::ParseError(pos, ParseError::GeneralParseError(_))
                if pattern.as_bytes().get(*pos) == Some(&b')') =>
            {
                "unexpected )".into()
            }
            Error::ParseError(pos, ParseError::TargetNotRepeatable) => {
                if *pos > 0
                    && matches!(
                        pattern.as_bytes().get(*pos - 1),
                        Some(b'*' | b'?' | b'+' | b'}')
                    )
                {
                    "invalid nested repetition operator".into()
                } else {
                    "missing argument to repetition operator".into()
                }
            }
            Error::CompileError(kind) => match &**kind {
                CompileError::InvalidBackref(index) => {
                    format!("reference to undefined group number {index}")
                }
                CompileError::InvalidGroupNameBackref(name) => {
                    format!("reference to undefined group name {name}")
                }
                _ => error.to_string(),
            },
            _ => error.to_string(),
        };
        format!("error parsing regexp: {detail} in `{pattern}`")
    })
}

impl NameFilters {
    pub fn parse(value: &str) -> Result<Self, String> {
        if value.is_empty() {
            return Ok(Self::default());
        }
        value
            .split('`')
            .map(provider_regex)
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn matches(&self, name: &str) -> bool {
        self.0
            .iter()
            .any(|regex| regex.is_match(name).unwrap_or(false))
    }

    /// Health checks trim each group filter and discard empty alternatives.
    /// Membership continues to use the original expressions.
    pub fn for_health_check(self: &Arc<Self>) -> Option<Arc<Self>> {
        if self.is_empty() {
            return None;
        }
        let patterns = self.0.iter().map(Regex::as_str);
        if patterns.clone().all(|s| !s.is_empty() && s == s.trim()) {
            return Some(self.clone());
        }
        let filters = Self(
            patterns
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .filter_map(|s| provider_regex(s).ok())
                .collect(),
        );
        (!filters.is_empty()).then(|| Arc::new(filters))
    }

    pub(crate) fn match_count(&self, name: &str) -> usize {
        self.0
            .iter()
            .filter(|regex| regex.is_match(name).unwrap_or(false))
            .count()
    }

    /// Each filter visits all candidates. With no filter, one pass accepts every name.
    pub fn passes(&self) -> impl ExactSizeIterator<Item = impl Fn(&str) -> bool> {
        (0..self.len().max(1)).map(|index| {
            let pattern = self.0.get(index);
            move |name: &str| pattern.is_none_or(|regex| regex.is_match(name).unwrap_or(false))
        })
    }

    /// Returns the first match for each name, preserving filter order first and source order second.
    pub fn ordered_indices(&self, names: &[&str]) -> Vec<usize> {
        let mut seen = HashSet::new();
        let mut ordered = Vec::new();
        for accepts in self.passes() {
            for (index, name) in names.iter().enumerate() {
                if accepts(name) && seen.insert(*name) {
                    ordered.push(index);
                }
            }
        }
        ordered
    }
}

/// Parses the expected HTTP status ranges used by provider checks and delay endpoints.
pub fn parse_expected_status(value: &str) -> Result<Vec<RangeInclusive<u16>>, String> {
    mahoro_common::integer_ranges::parse_unsigned_ranges(value, |status| status as u16)
        .map_err(|_| "invalid expected status".to_owned())
}
