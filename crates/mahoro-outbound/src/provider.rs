//! Shared proxy provider snapshots and mihomo's ordered name filters.

use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fancy_regex::Regex;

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

impl NameFilters {
    pub fn parse(value: &str) -> Result<Self, String> {
        if value.is_empty() {
            return Ok(Self::default());
        }
        value
            .split('`')
            .map(|pattern| Regex::new(pattern).map_err(|error| error.to_string()))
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

    pub(crate) fn match_count(&self, name: &str) -> usize {
        self.0
            .iter()
            .filter(|regex| regex.is_match(name).unwrap_or(false))
            .count()
    }

    /// Returns the first match for each name, preserving filter order first and source order second.
    pub fn ordered_indices(&self, names: &[&str]) -> Vec<usize> {
        let mut seen = HashSet::new();
        let mut ordered = Vec::new();
        if self.0.is_empty() {
            return names
                .iter()
                .enumerate()
                .filter_map(|(index, name)| seen.insert(*name).then_some(index))
                .collect();
        }
        for regex in &self.0 {
            for (index, name) in names.iter().enumerate() {
                if regex.is_match(name).unwrap_or(false) && seen.insert(*name) {
                    ordered.push(index);
                }
            }
        }
        ordered
    }
}

/// Parses the expected HTTP status ranges used by provider checks and delay endpoints.
pub fn parse_expected_status(value: &str) -> Result<Vec<RangeInclusive<u16>>, String> {
    let expected = value.trim();
    let mut ranges = Vec::new();
    if !matches!(expected, "" | "*") {
        let parts: Vec<_> = expected.split(['/', ',']).collect();
        if parts.len() > 28 {
            return Err("invalid expected status".to_owned());
        }
        for item in parts.into_iter().filter(|part| !part.is_empty()) {
            let item = item.trim();
            let (start, end) = if item.is_empty() {
                ("0", "0")
            } else {
                item.split_once('-').unwrap_or((item, item))
            };
            let parse_number = |number: &str| -> Result<u16, String> {
                let number = number.trim_matches(['[', ']', ' ']);
                if number.starts_with('+') {
                    return Err("invalid expected status".to_owned());
                }
                number
                    .parse::<u64>()
                    .map(|n| n as u16)
                    .map_err(|_| "invalid expected status".to_owned())
            };
            let start = parse_number(start)?;
            let end = parse_number(end)?;
            ranges.push(start.min(end)..=end.max(start));
        }
    }
    Ok(ranges)
}
