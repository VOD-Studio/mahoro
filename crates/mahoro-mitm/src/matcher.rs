//! Hostname and port matching policy for MITM Interception.

use std::net::IpAddr;
use std::ops::RangeInclusive;

use ipnet::IpNet;

use crate::MitmError;

/// Compiled hostname and port inclusion/exclusion matcher.
///
/// Any matching exclusion rule (`-`-prefixed) always overrides any inclusion rule
/// regardless of order in the configured list.
#[derive(Debug, Clone)]
pub struct HostPortMatcher {
    includes: Vec<HostRule>,
    excludes: Vec<HostRule>,
    ports: Vec<RangeInclusive<u16>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HostRule {
    pattern: HostPattern,
    port: Option<u16>,
}

impl HostRule {
    fn parse(raw: &str) -> Result<Self, MitmError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(MitmError::InvalidConfig(
                "hostname pattern must not be empty".to_owned(),
            ));
        }
        if trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(MitmError::InvalidConfig(format!(
                "invalid hostname pattern {raw:?}: contains whitespace or control characters"
            )));
        }

        let (host_part, port) = split_optional_host_port(trimmed, raw)?;
        let pattern = HostPattern::parse(host_part)?;
        Ok(Self { pattern, port })
    }

    fn matches_host(
        &self,
        normalized_host: &str,
        host_ip: Option<IpAddr>,
        dst_ip: Option<IpAddr>,
    ) -> bool {
        self.pattern.matches(normalized_host, host_ip, dst_ip)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostPattern {
    Any,
    Exact(String),
    Glob(String),
    Cidr(IpNet),
}

impl HostPattern {
    fn parse(raw: &str) -> Result<Self, MitmError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(MitmError::InvalidConfig(
                "hostname pattern must not be empty".to_owned(),
            ));
        }
        if trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(MitmError::InvalidConfig(format!(
                "invalid hostname pattern {raw:?}: contains whitespace or control characters"
            )));
        }

        let unbracketed = strip_brackets(trimmed);
        if unbracketed.contains('/') {
            let net = unbracketed.parse::<IpNet>().map_err(|error| {
                MitmError::InvalidConfig(format!("invalid CIDR pattern {raw:?}: {error}"))
            })?;
            return Ok(Self::Cidr(canonical_net(net)));
        }
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return Ok(Self::Cidr(IpNet::from(ip.to_canonical())));
        }

        let normalized = unbracketed.trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(MitmError::InvalidConfig(format!(
                "invalid hostname pattern {raw:?}"
            )));
        }
        if normalized.contains('*') {
            let collapsed = collapse_stars(&normalized);
            if collapsed == "*" {
                Ok(Self::Any)
            } else {
                Ok(Self::Glob(collapsed))
            }
        } else {
            Ok(Self::Exact(normalized))
        }
    }

    fn matches(
        &self,
        normalized_host: &str,
        host_ip: Option<IpAddr>,
        dst_ip: Option<IpAddr>,
    ) -> bool {
        match self {
            Self::Any => !normalized_host.is_empty() || host_ip.is_some() || dst_ip.is_some(),
            Self::Exact(pattern) => !normalized_host.is_empty() && normalized_host == pattern,
            Self::Glob(pattern) => {
                !normalized_host.is_empty()
                    && glob_match(pattern.as_bytes(), normalized_host.as_bytes())
            }
            Self::Cidr(net) => {
                host_ip.is_some_and(|ip| net.contains(&ip))
                    || dst_ip.is_some_and(|ip| net.contains(&ip))
            }
        }
    }
}

fn split_optional_host_port<'a>(
    trimmed: &'a str,
    raw: &str,
) -> Result<(&'a str, Option<u16>), MitmError> {
    let unbracketed = strip_brackets(trimmed);
    // Unbracketed IPv6 addresses and CIDR blocks contain `:` without a port suffix.
    if unbracketed.contains('/') || unbracketed.parse::<IpAddr>().is_ok() {
        return Ok((trimmed, None));
    }
    if let Some(after_open) = trimmed.strip_prefix('[')
        && let Some((host, tail)) = after_open.split_once(']')
    {
        if tail.is_empty() {
            return Ok((trimmed, None));
        }
        if let Some(port_str) = tail.strip_prefix(':') {
            let port = parse_nonzero_port(port_str, raw)?;
            return Ok((host, Some(port)));
        }
        return Err(MitmError::InvalidConfig(format!(
            "invalid bracketed hostname pattern {raw:?}"
        )));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        if host.is_empty() {
            return Err(MitmError::InvalidConfig(format!(
                "invalid hostname pattern {raw:?}"
            )));
        }
        let port = parse_nonzero_port(port_str, raw)?;
        return Ok((host, Some(port)));
    }
    Ok((trimmed, None))
}

impl HostPortMatcher {
    /// Compiles hostname rules and port specifications into a matcher.
    pub fn new(
        hostnames: &[impl AsRef<str>],
        ports: &[impl AsRef<str>],
    ) -> Result<Self, MitmError> {
        let mut includes = Vec::new();
        let mut excludes = Vec::new();
        for entry in hostnames {
            let trimmed = entry.as_ref().trim();
            if trimmed.is_empty() {
                return Err(MitmError::InvalidConfig(
                    "hostname pattern must not be empty".to_owned(),
                ));
            }
            if let Some(rest) = trimmed.strip_prefix('-') {
                let rule = HostRule::parse(rest).map_err(|_| {
                    MitmError::InvalidConfig(format!(
                        "invalid hostname exclusion pattern {trimmed:?}"
                    ))
                })?;
                excludes.push(rule);
            } else {
                includes.push(HostRule::parse(trimmed)?);
            }
        }

        let mut parsed_ports = Vec::with_capacity(ports.len());
        for entry in ports {
            parsed_ports.push(parse_port_range(entry.as_ref())?);
        }

        Ok(Self {
            includes,
            excludes,
            ports: parsed_ports,
        })
    }

    /// Returns `true` when the matcher can never match any connection.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.includes.is_empty()
            || (self.ports.is_empty() && !self.includes.iter().any(|rule| rule.port.is_some()))
    }

    /// Returns `true` if `port` falls within any configured port entry.
    #[must_use]
    pub fn matches_port(&self, port: u16) -> bool {
        port != 0 && self.ports.iter().any(|range| range.contains(&port))
    }

    /// Returns `true` if `host` (or optional `dst_ip`) matches an inclusion and no exclusion.
    #[must_use]
    pub fn matches_host(&self, host: &str, dst_ip: Option<IpAddr>) -> bool {
        if self.includes.is_empty() {
            return false;
        }
        let (normalized_host, host_ip, dst_ip) = normalize_lookup(host, dst_ip);

        if self
            .excludes
            .iter()
            .any(|rule| rule.port.is_none() && rule.matches_host(&normalized_host, host_ip, dst_ip))
        {
            return false;
        }
        self.includes
            .iter()
            .any(|rule| rule.matches_host(&normalized_host, host_ip, dst_ip))
    }

    /// Returns `true` if `host` and `port` match the MITM policy.
    #[must_use]
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.matches_target(host, None, port)
    }

    /// Returns `true` if `host` (or optional `dst_ip`) and `port` match the MITM policy.
    #[must_use]
    pub fn matches_target(&self, host: &str, dst_ip: Option<IpAddr>, port: u16) -> bool {
        if port == 0 || self.includes.is_empty() {
            return false;
        }
        let (normalized_host, host_ip, dst_ip) = normalize_lookup(host, dst_ip);
        if self.excludes.iter().any(|rule| {
            rule.port.is_none_or(|p| p == port)
                && rule.matches_host(&normalized_host, host_ip, dst_ip)
        }) {
            return false;
        }
        let port_allowed = self.matches_port(port);
        self.includes.iter().any(|rule| {
            let port_ok = match rule.port {
                Some(p) => p == port,
                None => port_allowed,
            };
            port_ok && rule.matches_host(&normalized_host, host_ip, dst_ip)
        })
    }
}

fn normalize_lookup(
    host: &str,
    dst_ip: Option<IpAddr>,
) -> (String, Option<IpAddr>, Option<IpAddr>) {
    let unbracketed = strip_brackets(host.trim());
    let host_ip = unbracketed
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical());
    let normalized_host = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    let dst_ip = dst_ip.map(|ip| ip.to_canonical());
    (normalized_host, host_ip, dst_ip)
}

fn strip_brackets(value: &str) -> &str {
    value
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(value)
}

fn canonical_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V4(v4) => IpNet::V4(v4.trunc()),
        IpNet::V6(v6) => {
            if let Some(v4_addr) = v6.addr().to_ipv4_mapped()
                && v6.prefix_len() >= 96
                && let Ok(v4) = ipnet::Ipv4Net::new(v4_addr, v6.prefix_len() - 96)
            {
                return IpNet::V4(v4.trunc());
            }
            IpNet::V6(v6.trunc())
        }
    }
}

fn collapse_stars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_star = false;
    for ch in input.chars() {
        if ch == '*' {
            if !prev_star {
                out.push('*');
                prev_star = true;
            }
        } else {
            out.push(ch);
            prev_star = false;
        }
    }
    out
}

/// Linear-time two-pointer wildcard matcher where `*` matches zero or more bytes.
fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0, 0);
    let mut star_pi = None;
    let mut star_ti = 0;

    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn parse_port_range(raw: &str) -> Result<RangeInclusive<u16>, MitmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MitmError::InvalidConfig(
            "port entry must not be empty".to_owned(),
        ));
    }
    if trimmed == "*" {
        return Ok(1..=u16::MAX);
    }
    if let Some((start, end)) = trimmed.split_once('-') {
        let start = parse_nonzero_port(start.trim(), trimmed)?;
        let end = parse_nonzero_port(end.trim(), trimmed)?;
        if start > end {
            return Err(MitmError::InvalidConfig(format!(
                "invalid port range {raw:?}: start {start} exceeds end {end}"
            )));
        }
        return Ok(start..=end);
    }
    let port = parse_nonzero_port(trimmed, trimmed)?;
    Ok(port..=port)
}

fn parse_nonzero_port(value: &str, context: &str) -> Result<u16, MitmError> {
    let port = value.parse::<u16>().map_err(|_| {
        MitmError::InvalidConfig(format!("invalid port {context:?}: expected 1-65535"))
    })?;
    if port == 0 {
        return Err(MitmError::InvalidConfig(format!(
            "invalid port {context:?}: port 0 is not allowed"
        )));
    }
    Ok(port)
}
