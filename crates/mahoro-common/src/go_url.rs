//! Validate a URL reference using Go's net/url rules before dispatching by scheme.
//! Keep paths and host escapes intact until the caller chooses a wire encoding.

use crate::{diagnostic::quote, ip_literal};

#[derive(Debug, PartialEq, Eq)]
pub struct UrlParts<'a> {
    pub scheme: String,
    pub host: &'a str,
    pub path: &'a str,
    pub fragment: &'a str,
}

/// Go reports a bad authority or path without the fragment, but includes it
/// when the error is in the fragment itself.
pub fn parse(raw: &str) -> Result<UrlParts<'_>, String> {
    let (base, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let (scheme, host, path) =
        components(base).map_err(|reason| format!("parse {}: {reason}", quote(base)))?;
    validate_escapes(fragment, Component::Other)
        .map_err(|reason| format!("parse {}: {reason}", quote(raw)))?;
    Ok(UrlParts {
        scheme,
        host,
        path,
        fragment,
    })
}

fn components(base: &str) -> Result<(String, &str, &str), String> {
    if base.bytes().any(|byte| byte.is_ascii_control()) {
        return Err("net/url: invalid control character in URL".to_owned());
    }
    let path = base.split_once('?').map_or(base, |(path, _)| path);
    let (scheme, rest) = match path.split_once(':') {
        Some(("", _)) => return Err("missing protocol scheme".to_owned()),
        Some((prefix, rest))
            if prefix.as_bytes()[0].is_ascii_alphabetic()
                && prefix.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')
                }) =>
        {
            (prefix.to_ascii_lowercase(), rest)
        }
        Some((prefix, _)) if !prefix.contains('/') => {
            return Err("first path segment in URL cannot contain colon".to_owned());
        }
        _ => (String::new(), path),
    };
    if !scheme.is_empty() && !rest.starts_with('/') {
        return Ok((scheme, "", ""));
    }
    let (host, path) = if let Some(authority) = rest.strip_prefix("//")
        && (!scheme.is_empty() || !authority.starts_with('/'))
    {
        let (authority, path) = authority.split_at(authority.find('/').unwrap_or(authority.len()));
        let (user, host) = authority.rsplit_once('@').unwrap_or(("", authority));
        validate_host(host)?;
        if !user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&byte))
        {
            return Err("net/url: invalid userinfo".to_owned());
        }
        let (name, password) = user.split_once(':').unwrap_or((user, ""));
        validate_escapes(name, Component::Other)?;
        validate_escapes(password, Component::Other)?;
        (host, path)
    } else {
        ("", rest)
    };
    validate_escapes(path, Component::Other)?;
    Ok((scheme, host, path))
}

fn validate_host(host: &str) -> Result<(), String> {
    let port = |part: &str| {
        if part.is_empty()
            || part
                .strip_prefix(':')
                .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_digit()))
        {
            Ok(())
        } else {
            Err(format!("invalid port {} after host", quote(part)))
        }
    };
    match host.rfind('[') {
        Some(0) => {
            let (address, suffix) = host[1..].rsplit_once(']').ok_or("missing ']' in host")?;
            port(suffix)?;
            let zone = address.find("%25").unwrap_or(address.len());
            validate_escapes(&address[..zone], Component::Host)?;
            validate_escapes(&address[zone..], Component::Zone)?;
            let normalized = percent_encoding::percent_decode_str(address).decode_utf8_lossy();
            ip_literal::validate(&normalized)
                .map_err(|reason| format!("invalid host: {reason}"))?;
            if !normalized.contains(':') {
                return Err("invalid IP-literal".to_owned());
            }
            Ok(())
        }
        Some(_) => Err("invalid IP-literal".to_owned()),
        None => {
            if let Some(index) = host.rfind(':') {
                port(&host[index..])?;
            }
            validate_escapes(host, Component::Host)
        }
    }
}

#[derive(Clone, Copy)]
enum Component {
    Host,
    Zone,
    Other,
}

fn valid_host_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!\"$&'()*+,-.:;<=>[]_~".contains(&byte)
}

fn validate_escapes(value: &str, component: Component) -> Result<(), String> {
    let mut bytes = value.as_bytes();
    while let Some(&byte) = bytes.first() {
        if byte == b'%' {
            let escape = &bytes[..bytes.len().min(3)];
            let decoded = escape[1..]
                .split_first_chunk::<2>()
                .and_then(|([a, b], _)| {
                    let high = char::from(*a).to_digit(16)?;
                    let low = char::from(*b).to_digit(16)?;
                    Some((high * 16 + low) as u8)
                });
            if !decoded.is_some_and(|byte| match component {
                Component::Host => byte == b'%' || !byte.is_ascii(),
                Component::Zone => matches!(byte, b'%' | b' ') || valid_host_byte(byte),
                Component::Other => true,
            }) {
                return Err(format!(
                    "invalid URL escape {}",
                    quote(&String::from_utf8_lossy(escape))
                ));
            }
            bytes = &bytes[3..];
        } else {
            if !matches!(component, Component::Other) && byte.is_ascii() && !valid_host_byte(byte) {
                return Err(format!(
                    "invalid character {} in host name",
                    quote(&char::from(byte).to_string())
                ));
            }
            bytes = &bytes[1..];
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_authority_path_and_fragment_before_decoding() {
        assert_eq!(
            parse("TcP://user@Resolver:80000/a%2Fb?ignore=%zz#o%23ne").unwrap(),
            UrlParts {
                scheme: "tcp".into(),
                host: "Resolver:80000",
                path: "/a%2Fb",
                fragment: "o%23ne"
            }
        );
    }

    #[test]
    fn parse_errors_include_only_the_failing_part_of_the_url() {
        for (url, expected) in [
            (
                "udp://foo:bad#tag",
                r#"parse "udp://foo:bad": invalid port ":bad" after host"#,
            ),
            (
                "tls://[bad#tag",
                r#"parse "tls://[bad": missing ']' in host"#,
            ),
            (
                "http://abc/#%x",
                r#"parse "http://abc/#%x": invalid URL escape "%x""#,
            ),
        ] {
            assert_eq!(parse(url).unwrap_err(), expected);
        }
    }
}
