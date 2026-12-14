//! Mihomo DNS URL parsing. Go parses the URL before choosing the transport
//! and accepts some addresses that cannot be dialed until the first query.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::Ipv6Addr;

use hickory_proto::op::ResponseCode;
use mahoro_common::{go_url, http_path::escape_path};
use percent_encoding::percent_decode_str;
use url::Url;

use super::{
    DnsError, EcsOptions, NameServer, NameServerProtocol as Protocol, QuicSecurity,
    disabled_query_types,
};
use crate::doh::basic_authorization;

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
fn endpoint(authority: &str, default: u16) -> Result<(&str, Option<u16>), DnsError> {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((host, suffix)) = rest.rsplit_once(']')
    {
        let port = suffix
            .strip_prefix(':')
            .map_or(Some(default), |n| n.parse().ok());
        return Ok((host, port));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, _)) if host.contains(':') => {
            return Err(DnsError::NameServerUrl(format!(
                "address {authority}: too many colons in address"
            )));
        }
        Some((host, port)) => (host, port.parse().ok()),
        None => (authority, Some(default)),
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

impl NameServer {
    /// Parse an upstream spelling, keeping configuration errors distinct from
    /// endpoint errors that the reference encounters only during lookup.
    pub fn parse(raw: &str) -> Result<Self, DnsError> {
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
            "udp" => (Protocol::Udp, 53),
            "tcp" => (Protocol::Tcp, 53),
            "tls" => (Protocol::Tls, 853),
            "http" => (Protocol::Http, 80),
            "https" if h3_only => (Protocol::Http3, 443),
            "https" => (Protocol::Https, 443),
            "quic" => (Protocol::Quic, 853),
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
        let (host, port) = endpoint(&authority, default_port)?;
        server.protocol = protocol;
        server.host = host.to_owned();
        server.port = port.unwrap_or_default();
        if port.is_none() || host.is_empty() {
            server.invalid_endpoint = Some(authority.into_owned().into_boxed_str());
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
        Ok(server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
