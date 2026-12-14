//! Listener-time parsing of Hysteria 2 masquerade URLs. net/url accepts
//! relative and opaque references, and validates escapes before scheme dispatch.

use std::path::PathBuf;

use super::Hysteria2Masquerade;
use crate::config::{diagnostic::quote, listen_address};

pub(super) fn parse(raw: &str) -> Result<Option<Hysteria2Masquerade>, String> {
    if raw.is_empty() {
        return Ok(None);
    }
    let (base, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let failure =
        |input: &str, reason| format!("parse masquerade URL: parse {}: {reason}", quote(input));
    let (scheme, host, path) = components(base).map_err(|reason| failure(base, reason))?;
    validate_escapes(fragment, Component::Other).map_err(|reason| failure(raw, reason))?;
    match scheme.as_str() {
        "file" => Ok(Some(Hysteria2Masquerade::Files(file_path(path)))),
        "http" | "https" => {
            // Go accepts an absent authority or a port outside the TCP range.
            // Such targets fail on the request with 502, without blocking startup.
            let upstream = if host.is_empty() {
                None
            } else {
                url::Url::parse(raw).ok()
            };
            Ok(Some(Hysteria2Masquerade::Upstream(upstream)))
        }
        _ => Err(format!("unknown masquerade URL scheme: {scheme}")),
    }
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
            listen_address::validate(&normalized)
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

fn file_path(path: &str) -> PathBuf {
    let decoded = percent_encoding::percent_decode_str(path);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(decoded.collect()))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(decoded.decode_utf8_lossy().as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_precedes_scheme_dispatch_and_keeps_raw_query_escapes() {
        for (raw, reason) in [
            ("relative", "unknown masquerade URL scheme: "),
            ("ftp://localhost", "unknown masquerade URL scheme: ftp"),
            (
                "file:///tmp/%zz",
                r#"parse masquerade URL: parse "file:///tmp/%zz": invalid URL escape "%zz""#,
            ),
            (
                "http://host:x#fragment",
                r#"parse masquerade URL: parse "http://host:x": invalid port ":x" after host"#,
            ),
            (
                "http://[::1]/#%xx",
                r#"parse masquerade URL: parse "http://[::1]/#%xx": invalid URL escape "%xx""#,
            ),
        ] {
            assert_eq!(parse(raw).err().as_deref(), Some(reason), "{raw}");
        }
        assert!(matches!(
            parse("https:///missing"),
            Ok(Some(Hysteria2Masquerade::Upstream(None)))
        ));
        assert!(matches!(
            parse("http://host:99999"),
            Ok(Some(Hysteria2Masquerade::Upstream(None)))
        ));
        assert!(
            matches!(parse("https://[::1]/p?q=%zz"), Ok(Some(Hysteria2Masquerade::Upstream(Some(url)))) if url.query()==Some("q=%zz"))
        );
        assert!(
            matches!(parse("file://host/tmp/a%20b"), Ok(Some(Hysteria2Masquerade::Files(path))) if path == std::path::Path::new("/tmp/a b"))
        );
    }
}
