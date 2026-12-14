//! Mihomo DNS URL parsing. Go parses the URL before choosing the transport
//! and accepts some addresses that cannot be dialed until the first query.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

use hickory_proto::op::ResponseCode;
use indexmap::IndexSet;
use mahoro_common::{go_url, http_path::escape_path};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};
use url::Url;

use super::{
    DnsError, EcsOptions, NameServer, NameServerProtocol as Protocol, QuicSecurity,
    disabled_query_types,
};
use crate::doh::basic_authorization;
use crate::upstream::RESPECT_RULES_TAG;

/// Go compares the complete parameter map and the URL it rebuilt, even when
/// two entries produce the same wire request. Discard these details after
/// parsing the list, so the resolver need not carry them on every lookup.
#[derive(Default, PartialEq, Eq, Hash)]
struct SourceDetails {
    params: Vec<(String, String)>,
    endpoint: Option<String>,
}

fn normalize(raw: &str) -> Cow<'_, str> {
    if raw == "system" {
        return Cow::Borrowed("system://");
    }
    if raw.contains("://") {
        return Cow::Borrowed(raw);
    }
    let address = raw.split_once('%').map_or(raw, |(address, _)| address);
    if address.parse::<Ipv6Addr>().is_ok() && !raw.ends_with('%') {
        format!("udp://[{raw}]").into()
    } else {
        format!("udp://{raw}").into()
    }
}

/// Only a missing port gets the transport default. Preserve a non-dialable
/// port as a deferred error so that it never wraps to a different service.
fn endpoint<'a>(authority: &'a str, default: &'static str) -> Result<(&'a str, &'a str), DnsError> {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((host, suffix)) = rest.rsplit_once(']')
    {
        let port = suffix.strip_prefix(':').unwrap_or(default);
        return Ok((host, port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, _)) if host.contains(':') => {
            return Err(DnsError::NameServerUrl(format!(
                "address {authority}: too many colons in address"
            )));
        }
        Some((host, port)) => (host, port),
        None => (authority, default),
    };
    if host.contains(']') {
        let address = if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:{default}")
        };
        return Err(DnsError::NameServerUrl(format!(
            "address {address}: unexpected ']' in address"
        )));
    }
    Ok((host, port))
}

// The reference rebuilds a URL from decoded userinfo, Host and Path. It
// drops the query, fragment and RawPath, but retains an explicit empty path.
fn http_address(raw: &str, scheme: &str, host_port: &str, path: &str) -> String {
    const USER: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~')
        .remove(b'$')
        .remove(b'&')
        .remove(b'+')
        .remove(b',')
        .remove(b';')
        .remove(b'=');
    const HOST: &AsciiSet = &USER
        .remove(b'!')
        .remove(b'"')
        .remove(b'\'')
        .remove(b'(')
        .remove(b')')
        .remove(b'*')
        .remove(b':')
        .remove(b'<')
        .remove(b'>')
        .remove(b'[')
        .remove(b']');

    let mut address = format!("{scheme}://");
    if let Some((_, rest)) = raw.split_once("://")
        && let Some((userinfo, _)) = rest
            .split(['/', '?', '#'])
            .next()
            .and_then(|s| s.rsplit_once('@'))
    {
        for (index, field) in userinfo.splitn(2, ':').enumerate() {
            if index != 0 {
                address.push(':');
            }
            let decoded: Cow<'_, [u8]> = percent_decode_str(field).into();
            address.extend(percent_encode(&decoded, USER));
        }
        address.push('@');
    }
    address.extend(percent_encode(host_port.as_bytes(), HOST));
    address.push_str(path);
    address
}

fn has_ip_host(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    if port.contains([']', '[']) {
        return false;
    }
    let host = match host
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'))
    {
        Some(host) => host,
        None if host.contains(':') => return false,
        None => host,
    };
    host.parse::<IpAddr>().is_ok()
}

impl NameServer {
    /// Follow config.parseDNS: try SplitHostPort, then inspect the parsed
    /// URL's authority. A failed URL parse skips the second check. This also
    /// permits a link-local IPv6 endpoint with a zone in square brackets.
    #[must_use]
    pub fn valid_for_bootstrap(&self) -> bool {
        let address = match self.protocol {
            Protocol::System => return true,
            Protocol::Http | Protocol::Https | Protocol::Http3 => {
                return self.host.parse::<IpAddr>().is_ok();
            }
            Protocol::Rcode(_) | Protocol::Dhcp | Protocol::EasyTier | Protocol::Tailscale => {
                Cow::Borrowed(self.host.as_str())
            }
            _ if self.host.parse::<IpAddr>().is_ok() => return true,
            _ if self.host.contains(':') => format!("[{}]:{}", self.host, self.port).into(),
            _ => format!("{}:{}", self.host, self.port).into(),
        };
        has_ip_host(&address)
            || match go_url::parse(&address) {
                Ok(url) => url.host.parse::<IpAddr>().is_ok() || has_ip_host(url.host),
                Err(_) => true,
            }
    }

    /// Parse an upstream spelling, keeping configuration errors distinct from
    /// endpoint errors that the reference encounters only during lookup.
    pub fn parse(raw: &str) -> Result<Self, DnsError> {
        Self::parse_inner(raw, None)
    }

    /// Preserve the first occurrence, retaining the original index for errors.
    pub fn parse_list<'a>(
        inputs: impl IntoIterator<Item = &'a str>,
        respect_rules: bool,
    ) -> Result<Vec<Self>, String> {
        Ok(Self::distinct(inputs, respect_rules)?
            .into_iter()
            .map(|(server, _)| server)
            .collect())
    }

    /// Return the exact config.NameServer.Addr strings alongside the resolvers.
    /// FakeIP list filters consume the whole address, including scheme or port.
    pub fn parse_list_with_addresses<'a>(
        inputs: impl IntoIterator<Item = &'a str>,
        respect_rules: bool,
    ) -> Result<(Vec<Self>, Vec<String>), String> {
        Ok(Self::distinct(inputs, respect_rules)?
            .into_iter()
            .map(|(server, source)| {
                let address = match server.protocol {
                    Protocol::System => String::new(),
                    _ => source.endpoint.unwrap_or_else(|| server.host.clone()),
                };
                (server, address)
            })
            .unzip())
    }

    fn distinct<'a>(
        inputs: impl IntoIterator<Item = &'a str>,
        respect_rules: bool,
    ) -> Result<IndexSet<(Self, SourceDetails)>, String> {
        let mut entries = IndexSet::new();
        for (index, raw) in inputs.into_iter().enumerate() {
            let mut details = SourceDetails::default();
            let mut server =
                Self::parse_inner(raw, Some(&mut details)).map_err(|error| match error {
                    DnsError::UnsupportedScheme(_) => format!("DNS NameServer[{index}] {error}"),
                    _ => format!("DNS NameServer[{index}] format error: {error}"),
                })?;
            if respect_rules && server.tag.is_none() {
                server.tag = Some(RESPECT_RULES_TAG.to_owned());
            }
            entries.insert((server, details));
        }
        Ok(entries)
    }

    fn parse_inner(raw: &str, mut source: Option<&mut SourceDetails>) -> Result<Self, DnsError> {
        let normalized = normalize(raw);
        let url = go_url::parse(&normalized).map_err(DnsError::NameServerUrl)?;
        let authority = percent_decode_str(url.host).decode_utf8_lossy();
        let fragment = percent_decode_str(url.fragment).decode_utf8_lossy();
        let mut tag = None;
        let mut params = HashMap::new();
        for part in fragment.split('&') {
            if let Some((name, value)) = part.split_once('=') {
                params.insert(name, value);
            } else {
                tag = (!part.is_empty()).then(|| part.to_owned());
            }
        }
        if let Some(source) = source.as_deref_mut() {
            source.params = params
                .iter()
                .map(|(&k, &v)| (k.to_owned(), v.to_owned()))
                .collect();
            source.params.sort_unstable();
        }
        let ecs = EcsOptions::from_params(&params);
        let h3_only = params.get("h3") == Some(&"true");
        let disable_tls_reuse = params.get("disable-reuse") == Some(&"true");
        let quic_security = QuicSecurity {
            skip_cert_verify: params.get("skip-cert-verify") == Some(&"true"),
            certificate_name: params
                .get("name-cert-verify")
                .filter(|name| !name.is_empty())
                .map(|name| (*name).to_owned()),
        };
        let mut server = Self {
            tag,
            ecs,
            disabled_types: disabled_query_types(params),
            ..Self::system()
        };
        let (protocol, default_port) = match url.scheme.as_str() {
            "udp" => (Protocol::Udp, "53"),
            "tcp" => (Protocol::Tcp, "53"),
            "tls" => (Protocol::Tls, "853"),
            "http" => (Protocol::Http, "80"),
            "https" if h3_only => (Protocol::Http3, "443"),
            "https" => (Protocol::Https, "443"),
            "quic" => (Protocol::Quic, "853"),
            "system" => return Ok(server),
            "dhcp" => {
                let interface = normalized.split_once("://").map_or("", |(_, value)| value);
                if interface != "system" {
                    server.protocol = Protocol::Dhcp;
                    server.host = interface.to_owned();
                }
                return Ok(server);
            }
            "rcode" => {
                let code = match authority.as_ref() {
                    "success" => ResponseCode::NoError,
                    "format_error" => ResponseCode::FormErr,
                    "server_failure" => ResponseCode::ServFail,
                    "name_error" => ResponseCode::NXDomain,
                    "not_implemented" => ResponseCode::NotImp,
                    "refused" => ResponseCode::Refused,
                    _ => return Err(DnsError::UnsupportedRcode(authority.into_owned())),
                };
                server.protocol = Protocol::Rcode(code);
                server.host = authority.into_owned();
                return Ok(server);
            }
            "ts" | "tailscale" | "et" | "easytier" => {
                let tailscale = matches!(url.scheme.as_str(), "ts" | "tailscale");
                if authority.is_empty() {
                    return Err(if tailscale {
                        DnsError::MissingTailscaleProxyName
                    } else {
                        DnsError::MissingEasyTierProxyName
                    });
                }
                server.protocol = if tailscale {
                    Protocol::Tailscale
                } else {
                    Protocol::EasyTier
                };
                // The full case-sensitive authority is the proxy's name.
                server.host = authority.into_owned();
                return Ok(server);
            }
            _ => return Err(DnsError::UnsupportedScheme(url.scheme)),
        };
        let (host, digits) = endpoint(&authority, default_port)?;
        let port = digits.parse().ok();
        server.protocol = protocol;
        server.host = host.to_owned();
        server.port = port.unwrap_or_default();
        if port.is_none() || host.is_empty() {
            server.invalid_endpoint = Some(authority.as_ref().into());
        }
        server.quic_security = quic_security;
        server.disable_tls_reuse = protocol == Protocol::Tls && disable_tls_reuse;
        if matches!(protocol, Protocol::Http | Protocol::Https | Protocol::Http3) {
            // Rebuild from the decoded path. The upstream ignores RawPath and query.
            let path: Cow<'_, [u8]> = percent_decode_str(url.path).into();
            server.path = Some(if path.is_empty() {
                "/".into()
            } else {
                escape_path(&path).to_string()
            });
            if raw.contains('@')
                && let Ok(url) = Url::parse(raw)
            {
                server.http_authorization = basic_authorization(&url);
            }
        }
        if let Some(source) = source {
            let address = if host.contains(':') {
                format!("[{host}]:{digits}")
            } else {
                format!("{host}:{digits}")
            };
            source.endpoint = Some(match server.path.as_deref() {
                Some(path) => http_address(
                    raw,
                    &url.scheme,
                    &address,
                    if url.path.is_empty() { "" } else { path },
                ),
                None => address,
            });
        }
        Ok(server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_identity_preserves_parameter_maps_and_original_error_positions() {
        let inputs = [
            "system",
            "dhcp://system",
            "system://ignored",
            "tcp://[::1]",
            "TCP://[::1]:53",
            "tcp://[::1]:053",
            "ts://Team",
            "tailscale://Team",
            "tailscale://team",
            "https://example/a%2Fb?noise",
            "https://example:443/a/b",
            "https://example/",
            "https://example",
            "192.0.2.1#a=b&c=d",
            "192.0.2.1#c=d&a=old&a=b",
            "192.0.2.1#a=b",
            "tcp://[2001:db8::0]",
            "tcp://[2001:db8::0]:53",
        ];
        let parsed = NameServer::parse_list(inputs, false).unwrap();
        let expected = [0, 3, 5, 6, 8, 9, 11, 12, 13, 15, 16]
            .map(|index| NameServer::parse(inputs[index]).unwrap());
        assert_eq!(parsed, expected);
        let tagged = format!("192.0.2.1#{RESPECT_RULES_TAG}");
        assert_eq!(
            NameServer::parse_list(["192.0.2.1", &tagged], true)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            NameServer::parse_list(["system", "system", "bad://x"], false).unwrap_err(),
            "DNS NameServer[2] unsupport scheme: bad"
        );
    }

    #[test]
    fn fallback_addresses_preserve_the_resolver_identity_for_fakeip() {
        let inputs = [
            "system",
            "dhcp://system",
            "dhcp://ifname#tag",
            "rcode://success",
            "et://Example.test#DIRECT",
            "ts://test",
            "tcp://[::1]",
            "tls://name:00853",
            "quic://name",
            "192.0.2.8",
            "udp://192.0.2.8:53",
            "http://site",
            "http://site/",
            "https://a:b%3Ac@site:00443/foo%2Fbar?q=1#h3=true",
            "https://[fe80::1%25lo]/dns-query",
            "tcp://name:",
            "tls://name:99999",
        ];
        let (servers, addresses) = NameServer::parse_list_with_addresses(inputs, false).unwrap();
        assert_eq!(servers, NameServer::parse_list(inputs, false).unwrap());
        assert_eq!(
            addresses,
            [
                "",
                "ifname#tag",
                "success",
                "Example.test",
                "test",
                "[::1]:53",
                "name:00853",
                "name:853",
                "192.0.2.8:53",
                "http://site:80",
                "http://site:80/",
                "https://a:b%3Ac@site:00443/foo/bar",
                "https://[fe80::1%25lo]:443/dns-query",
                "name:",
                "name:99999",
            ]
        );
    }

    #[test]
    fn missing_authority_and_wide_ports_cannot_dial_another_endpoint() {
        for raw in [
            "",
            "udp://",
            "tcp://:53",
            "https://",
            "127.0.0.1:65589",
            "tls://[::1]:",
        ] {
            let server = NameServer::parse(raw).unwrap();
            assert!(server.invalid_endpoint.is_some(), "{raw}");
            assert!(server.socket_addr().is_none(), "{raw}");
        }
        assert_eq!(NameServer::parse("127.0.0.1").unwrap().port, 53);
    }

    #[test]
    fn dns_urls_preserve_ipv6_tags_and_escaped_http_paths() {
        let server =
            NameServer::parse("https://[::1]/a%2fb?q=ignored#Space%20Here&h3=true").unwrap();
        assert_eq!(server.host, "::1");
        assert_eq!(server.protocol, Protocol::Http3);
        assert_eq!(server.path.as_deref(), Some("/a/b"));
        assert_eq!(server.tag.as_deref(), Some("Space Here"));
        assert!(
            matches!(NameServer::parse("H3://[::1]"), Err(DnsError::UnsupportedScheme(s)) if s == "h3")
        );
        assert_eq!(NameServer::parse("::1").unwrap().host, "::1");
        assert_eq!(
            NameServer::parse("udp://::1").unwrap_err().to_string(),
            "address ::1: too many colons in address"
        );
    }
}
