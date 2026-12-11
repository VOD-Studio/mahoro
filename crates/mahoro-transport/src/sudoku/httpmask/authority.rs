//! URL, DNS and request-header names used by the pinned HTTPMask client.

use std::borrow::Cow;
use std::io;
use std::net::Ipv6Addr;

use idna::punycode::{decode_to_string, encode_str};
use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};

use super::valid_request_authority;

const URL_HOST_ESCAPES: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'?')
    .add(b'@')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// Go preserves ASCII input and uses its IDNA Lookup profile for international DNS names.
pub fn lookup_host(host: &str) -> Cow<'_, str> {
    if host.is_ascii() {
        return Cow::Borrowed(host);
    }
    Uts46::new()
        .to_ascii(
            host.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::Check,
            DnsLength::Ignore,
        )
        .unwrap_or(Cow::Borrowed(host))
}

/// Select the certificate name without a scope. Go matches IPv4-mapped names to IPv4 SANs.
pub fn tls_host(host: &str) -> Cow<'_, str> {
    let unscoped = host
        .split_once('%')
        .filter(|(_, scope)| !scope.is_empty())
        .map_or(host, |(address, _)| address);
    let Ok(address) = unscoped.parse::<Ipv6Addr>() else {
        return Cow::Borrowed(host);
    };
    match address.to_ipv4_mapped() {
        Some(ipv4) => Cow::Owned(ipv4.to_string()),
        None => Cow::Borrowed(unscoped),
    }
}

/// Build the serialized Go URL authority from its decoded host and exact port text.
pub fn url_authority(host: &str, port: &str) -> io::Result<String> {
    let escaped = utf8_percent_encode(host, URL_HOST_ESCAPES);
    let mut authority = if host.contains(':') {
        format!("[{escaped}]")
    } else {
        escaped.to_string()
    };
    if !port.is_empty() {
        authority.push(':');
        authority.push_str(port);
    }
    if !valid_request_authority(authority.as_bytes()) {
        return Err(invalid("invalid Sudoku HTTPMask URL authority"));
    }
    Ok(authority)
}

/// Convert the request's Host with the pinned HTTP Punycode profile.
/// HTTP/1 additionally removes any IPv6 zone from the value it writes.
pub fn wire_host(authority: &str) -> io::Result<Cow<'_, str>> {
    let authority = punycode_host(authority)?;
    match http1_host(&authority) {
        Some(Cow::Borrowed(_)) => Ok(authority),
        Some(Cow::Owned(host)) => Ok(Cow::Owned(host)),
        None => Err(invalid("invalid Sudoku HTTPMask Host header")),
    }
}

/// Go validates the Host before removing a zone for HTTP/1 writes.
pub(super) fn http1_host(authority: &str) -> Option<Cow<'_, str>> {
    if !authority
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"!$%&'()*+,-.:;=[]_~".contains(&byte))
    {
        return None;
    }
    if authority.starts_with('[')
        && let Some(close) = authority.rfind(']')
        && let Some(zone) = authority[..close].rfind('%')
    {
        return Some(Cow::Owned(format!(
            "{}{}",
            &authority[..zone],
            &authority[close..]
        )));
    }
    Some(Cow::Borrowed(authority))
}

/// The wire profile preserves ASCII case and splits labels only on the ASCII dot.
pub fn punycode_host(authority: &str) -> io::Result<Cow<'_, str>> {
    if authority.is_ascii() {
        return Ok(Cow::Borrowed(authority));
    }
    let (host, port) = split_host_port(authority).unwrap_or((authority, ""));
    let mut encoded = String::with_capacity(authority.len());
    for (index, label) in host.split('.').enumerate() {
        if index > 0 {
            encoded.push('.');
        }
        let label = if let Some(punycode) = label.strip_prefix("xn--") {
            Cow::Owned(
                decode_to_string(punycode)
                    .ok_or_else(|| invalid("invalid HTTPMask Punycode label"))?,
            )
        } else {
            Cow::Borrowed(label)
        };
        if label.is_ascii() {
            encoded.push_str(&label);
        } else {
            encoded.push_str("xn--");
            let punycode = encode_str(&label)
                .ok_or_else(|| invalid("HTTPMask Punycode label is too large"))?;
            encoded.push_str(&punycode);
        }
    }
    if !port.is_empty() {
        if encoded.contains(':') {
            encoded.insert(0, '[');
            encoded.push(']');
        }
        encoded.push(':');
        encoded.push_str(port);
    }
    Ok(Cow::Owned(encoded))
}

/// Separate an explicit port using Go's net.SplitHostPort bracket rules.
pub fn split_host_port(authority: &str) -> Option<(&str, &str)> {
    let (host, port) = authority.rsplit_once(':')?;
    let host = if host.starts_with('[') {
        host.strip_prefix('[')?.strip_suffix(']')?
    } else {
        if host.contains(':') {
            return None;
        }
        host
    };
    (!host.contains(['[', ']']) && !port.contains(['[', ']'])).then_some((host, port))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests;
