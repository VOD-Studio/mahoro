//! Environment proxy selection for split Sudoku HTTPMask requests.

use std::borrow::Cow;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use percent_encoding::percent_decode_str;

use super::{valid_request_authority, valid_url_escapes};

const CGI_ERROR: &str =
    "refusing to use HTTP_PROXY value in CGI environment; see golang.org/s/cgihttpproxy";

static ENV_PROXY: OnceLock<EnvProxyConfig> = OnceLock::new();

/// Select a proxy for the logical HTTP destination, including a configured cover host.
/// Capture the process environment on the first lookup, like Go's ProxyFromEnvironment.
pub fn proxy_for(
    tls: bool,
    host: &str,
    port: Option<&str>,
) -> io::Result<Option<&'static ProxyEndpoint>> {
    ENV_PROXY
        .get_or_init(|| {
            EnvProxyConfig::from_lookup(|key| {
                std::env::var_os(key).map(|value| value.to_string_lossy().into_owned())
            })
        })
        .select(tls, host, port)
}

pub struct EnvProxyConfig {
    http: Option<ProxyEndpoint>,
    https: Option<ProxyEndpoint>,
    exclusions: Vec<Exclusion>,
    cgi: bool,
}

impl EnvProxyConfig {
    pub fn from_values(http: &str, https: &str, no_proxy: &str, cgi: bool) -> Self {
        let mut exclusions = Vec::new();
        for entry in no_proxy
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
        {
            if entry == "*" {
                exclusions.clear();
                exclusions.push(Exclusion::All);
                break;
            }
            if let Some(rule) = Exclusion::parse(entry) {
                exclusions.push(rule);
            }
        }
        Self {
            http: parse_proxy(http),
            https: parse_proxy(https),
            exclusions,
            cgi,
        }
    }

    fn from_lookup(mut lookup: impl FnMut(&str) -> Option<String>) -> Self {
        let mut get = |keys: &[&str]| {
            keys.iter()
                .find_map(|key| lookup(key).filter(|value| !value.is_empty()))
                .unwrap_or_default()
        };
        let http = get(&["HTTP_PROXY", "http_proxy"]);
        let https = get(&["HTTPS_PROXY", "https_proxy"]);
        let no_proxy = get(&["NO_PROXY", "no_proxy"]);
        let cgi = !get(&["REQUEST_METHOD"]).is_empty();
        Self::from_values(&http, &https, &no_proxy, cgi)
    }

    pub fn select(
        &self,
        tls: bool,
        host: &str,
        port: Option<&str>,
    ) -> io::Result<Option<&ProxyEndpoint>> {
        let proxy = if tls { &self.https } else { &self.http };
        let Some(proxy) = proxy else {
            return Ok(None);
        };
        if !tls && self.cgi {
            return Err(io::Error::other(CGI_ERROR));
        }
        let host = idna_ascii(unbracket(host));
        let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        if host == "localhost" || ip.is_some_and(|ip| ip.is_loopback()) {
            return Ok(None);
        }
        let port = port
            .filter(|port| !port.is_empty())
            .unwrap_or(if tls { "443" } else { "80" });
        let host = go_lowercase(host.trim());
        if self
            .exclusions
            .iter()
            .any(|rule| rule.matches(&host, port, ip))
        {
            return Ok(None);
        }
        Ok(Some(proxy))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyKind {
    Http,
    Https,
    Socks5,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyEndpoint {
    pub scheme: String,
    /// The proxy hostname, with IPv6 brackets removed and DNS names converted to ASCII.
    pub host: String,
    /// Explicit or scheme-default port. The source keeps the text, including leading zeros.
    pub port: String,
    pub credentials: Option<ProxyCredentials>,
}

impl ProxyEndpoint {
    pub fn kind(&self) -> ProxyKind {
        match self.scheme.as_str() {
            "https" => ProxyKind::Https,
            "socks5" | "socks5h" => ProxyKind::Socks5,
            _ => ProxyKind::Http,
        }
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ProxyCredentials {
    pub username: Vec<u8>,
    pub password: Vec<u8>,
}

impl fmt::Debug for ProxyCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProxyCredentials { .. }")
    }
}

fn parse_proxy(value: &str) -> Option<ProxyEndpoint> {
    if value.is_empty() {
        return None;
    }
    let parsed = ProxyUrl::parse(value);
    if let Some(parsed) = parsed.filter(|parsed| !parsed.scheme.is_empty() && parsed.has_host()) {
        return Some(parsed.into_endpoint());
    }
    let with_scheme = format!("http://{value}");
    ProxyUrl::parse(&with_scheme)
        .or(parsed)
        .map(ProxyUrl::into_endpoint)
}

/// The parts of Go's parsed proxy URL that its transport reads.
#[derive(Clone, Copy, Default)]
struct ProxyUrl<'a> {
    scheme: &'a str,
    host: &'a str,
    port: Option<&'a str>,
    userinfo: Option<&'a str>,
}

impl<'a> ProxyUrl<'a> {
    fn parse(value: &'a str) -> Option<Self> {
        let (value, fragment) = value.split_once('#').unwrap_or((value, ""));
        if value.bytes().any(|byte| byte.is_ascii_control())
            || !valid_url_escapes(fragment.as_bytes())
            || value.starts_with(':')
        {
            return None;
        }
        let (scheme, rest) = value
            .split_once(':')
            .filter(|(scheme, _)| is_scheme(scheme))
            .unwrap_or(("", value));
        let (path, _) = rest.split_once('?').unwrap_or((rest, ""));
        let mut parsed = Self {
            scheme,
            ..Self::default()
        };
        if !path.starts_with('/') {
            if !scheme.is_empty() {
                return Some(parsed);
            }
            if path
                .split('/')
                .next()
                .is_some_and(|segment| segment.contains(':'))
            {
                return None;
            }
        }
        let path = match path.strip_prefix("//") {
            Some(rest) if !scheme.is_empty() || !path.starts_with("///") => {
                let end = rest.find('/').unwrap_or(rest.len());
                let (authority, path) = rest.split_at(end);
                // The reference's go.mod keeps Go's historical last-colon port parsing.
                if !valid_request_authority(authority.as_bytes(), b"") {
                    return None;
                }
                let (userinfo, host) = authority
                    .rsplit_once('@')
                    .map_or((None, authority), |(user, host)| (Some(user), host));
                let (host, port) = if let Some(end) = host.rfind(']')
                    && host.starts_with('[')
                {
                    let (host, tail) = host.split_at(end + 1);
                    (unbracket(host), tail.strip_prefix(':'))
                } else {
                    host.rsplit_once(':')
                        .map_or((host, None), |(host, port)| (host, Some(port)))
                };
                parsed.host = host;
                parsed.port = port;
                parsed.userinfo = userinfo;
                path
            }
            _ => path,
        };
        valid_url_escapes(path.as_bytes()).then_some(parsed)
    }

    fn has_host(&self) -> bool {
        !self.host.is_empty() || self.port.is_some()
    }

    fn into_endpoint(self) -> ProxyEndpoint {
        let scheme = self.scheme.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" => "80",
            "https" => "443",
            "socks5" | "socks5h" => "1080",
            _ => "",
        };
        let port = self
            .port
            .filter(|port| !port.is_empty())
            .unwrap_or(default_port)
            .to_owned();
        let host = percent_decode_str(self.host).decode_utf8_lossy();
        let host = idna_ascii(&host).into_owned();
        let credentials = self.userinfo.map(|userinfo| {
            let (username, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
            ProxyCredentials {
                username: percent_decode_str(username).collect(),
                password: percent_decode_str(password).collect(),
            }
        });
        ProxyEndpoint {
            scheme,
            host,
            port,
            credentials,
        }
    }
}

fn is_scheme(scheme: &str) -> bool {
    scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
}

fn unbracket(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

fn idna_ascii(host: &str) -> Cow<'_, str> {
    if host.is_ascii() {
        Cow::Borrowed(host)
    } else {
        idna::domain_to_ascii(host).map_or(Cow::Borrowed(host), Cow::Owned)
    }
}

fn go_lowercase(value: &str) -> String {
    value
        .chars()
        .map(|ch| ch.to_lowercase().next().unwrap_or(ch))
        .collect()
}

enum Exclusion {
    All,
    Network(IpRange),
    Address {
        ip: IpAddr,
        port: String,
    },
    Domain {
        suffix: String,
        port: String,
        includes_apex: bool,
    },
}

impl Exclusion {
    fn parse(entry: &str) -> Option<Self> {
        let entry = go_lowercase(entry);
        if let Some(range) = IpRange::parse(&entry) {
            return Some(Self::Network(range));
        }
        let (host, port) = split_host_port(&entry).unwrap_or((&entry, ""));
        if host.is_empty() {
            return None;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(Self::Address {
                ip: ip.to_canonical(),
                port: port.to_owned(),
            });
        }
        let host = host.strip_prefix("*.").map_or(host, |_| &host[1..]);
        let includes_apex = !host.starts_with('.');
        let suffix = if includes_apex {
            format!(".{host}")
        } else {
            host.to_owned()
        };
        let suffix = idna_ascii(&suffix);
        Some(Self::Domain {
            suffix: suffix.into_owned(),
            port: port.to_owned(),
            includes_apex,
        })
    }

    fn matches(&self, host: &str, port: &str, ip: Option<IpAddr>) -> bool {
        match self {
            Self::All => true,
            Self::Network(range) => ip.is_some_and(|ip| range.contains(ip)),
            Self::Address {
                ip: rule,
                port: expected,
            } => ip == Some(*rule) && (expected.is_empty() || expected == port),
            Self::Domain {
                suffix,
                port: expected,
                includes_apex,
            } => {
                ip.is_none()
                    && (expected.is_empty() || expected == port)
                    && (host.ends_with(suffix) || (*includes_apex && host == &suffix[1..]))
            }
        }
    }
}

fn split_host_port(authority: &str) -> Option<(&str, &str)> {
    let (host, port) = authority.rsplit_once(':')?;
    let host = if host.starts_with('[') {
        host.strip_prefix('[')?.strip_suffix(']')?
    } else if host.contains(':') {
        return None;
    } else {
        host
    };
    (!host.contains(['[', ']']) && !port.contains(['[', ']'])).then_some((host, port))
}

struct IpRange {
    network: IpAddr,
    prefix: u8,
}

impl IpRange {
    fn parse(value: &str) -> Option<Self> {
        let (ip, prefix) = value.split_once('/')?;
        if !prefix.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let prefix: u8 = prefix.parse().ok()?;
        match ip.parse::<IpAddr>().ok()? {
            IpAddr::V4(ip) if prefix <= 32 => Some(Self {
                network: Ipv4Addr::from(mask(u32::from(ip).into(), 32, prefix) as u32).into(),
                prefix,
            }),
            IpAddr::V6(ip) if prefix <= 128 => {
                let network =
                    IpAddr::V6(Ipv6Addr::from(mask(u128::from(ip), 128, prefix))).to_canonical();
                let prefix = if network.is_ipv4() {
                    prefix - 96
                } else {
                    prefix
                };
                Some(Self { network, prefix })
            }
            _ => None,
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                u128::from(u32::from(network)) == mask(u32::from(ip).into(), 32, self.prefix)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                u128::from(network) == mask(u128::from(ip), 128, self.prefix)
            }
            _ => false,
        }
    }
}

fn mask(ip: u128, bits: u8, prefix: u8) -> u128 {
    let host_bits = u32::from(bits - prefix);
    ip.checked_shr(host_bits)
        .unwrap_or(0)
        .checked_shl(host_bits)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
