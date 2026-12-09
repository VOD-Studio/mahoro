//! URL authority and Go string encoding shared by the top-level proxy listeners.

use std::net::Ipv6Addr;

use percent_encoding::percent_decode_str;

#[derive(Default)]
pub(super) struct ListenerUrl {
    pub listen: String,
    pub username: Vec<u8>,
    pub password: Vec<u8>,
}

impl ListenerUrl {
    pub(super) fn parse(value: &str) -> Option<Self> {
        let (value, fragment) = value.split_once('#').unwrap_or((value, ""));
        if value.bytes().any(|byte| byte.is_ascii_control()) || !valid_escapes(fragment) {
            return None;
        }
        let value = value.split_once('?').map_or(value, |(url, _)| url);
        let scheme = value.split_once(':').filter(|(scheme, _)| {
            let mut bytes = scheme.bytes();
            bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
                && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
        });
        let rest = scheme.map_or(value, |(_, rest)| rest);
        if scheme.is_some() && !rest.starts_with('/') {
            // mhurl treats these URLs as opaque and leaves the authority empty.
            return Some(Self::default());
        }
        if scheme.is_none()
            && rest
                .split('/')
                .next()
                .is_some_and(|part| part.contains(':'))
        {
            return None;
        }
        let authority = rest
            .strip_prefix("//")
            .filter(|_| scheme.is_some() || !rest.starts_with("///"));
        let Some(authority) = authority else {
            return valid_escapes(rest).then(Self::default);
        };
        let (authority, path) = authority.split_once('/').unwrap_or((authority, ""));
        let (userinfo, hosts) = authority.rsplit_once('@').unwrap_or(("", authority));
        if !valid_escapes(path)
            || !valid_escapes(userinfo)
            || !userinfo
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&byte))
        {
            return None;
        }
        let listen = hosts
            .split(',')
            .map(parse_host)
            .collect::<Option<Vec<_>>>()?
            .join(",");
        let (username, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        Some(Self {
            listen,
            username: percent_decode_str(username).collect(),
            password: percent_decode_str(password).collect(),
        })
    }
}

pub(super) fn go_utf8(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
        // encoding/json consumes one byte for each UTF-8 decoding error.
        text.extend(std::iter::repeat_n('\u{fffd}', chunk.invalid().len()));
    }
    text
}

fn parse_host(value: &str) -> Option<String> {
    if let Some(literal) = value.strip_prefix('[') {
        let (host, port) = literal.rsplit_once(']')?;
        if literal.contains('[') || !valid_optional_port(port) {
            return None;
        }
        let (ip, zone) = host
            .split_once("%25")
            .map_or((host, None), |(ip, zone)| (ip, Some(zone)));
        let ip = unescape_host(ip, false)?;
        ip.parse::<Ipv6Addr>().ok()?;
        let zone = if let Some(zone) = zone {
            let zone = unescape_host(zone, true)?;
            if zone.is_empty() {
                return None;
            }
            format!("%{zone}")
        } else {
            String::new()
        };
        Some(format!("[{ip}{zone}]{port}"))
    } else {
        if value.contains('[') {
            return None;
        }
        let port = &value[value.find(':').unwrap_or(value.len())..];
        if !valid_optional_port(port) {
            return None;
        }
        unescape_host(value, false)
    }
}

fn valid_optional_port(value: &str) -> bool {
    value.is_empty()
        || value
            .strip_prefix(':')
            .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
}

fn valid_escapes(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.iter().enumerate().all(|(index, byte)| {
        *byte != b'%'
            || bytes
                .get(index + 1..index + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    })
}

fn host_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || br#"!"$&'()*+,-.:;=<>[]_~"#.contains(&byte)
}

fn unescape_host(value: &str, zone: bool) -> Option<String> {
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            let decoded = ((high << 4) | low) as u8;
            let valid = decoded == b'%'
                || if zone {
                    decoded == b' ' || host_byte(decoded)
                } else {
                    !decoded.is_ascii()
                };
            if !valid {
                return None;
            }
        } else if byte.is_ascii() && !host_byte(byte) {
            return None;
        }
    }
    percent_decode_str(value)
        .decode_utf8()
        .ok()
        .map(|host| host.into_owned())
}

pub(super) fn go_json_string(value: &str) -> String {
    serde_json::to_string(value)
        .expect("JSON string encoding is infallible")
        .replace('<', r"\u003c")
        .replace('>', r"\u003e")
        .replace('&', r"\u0026")
        .replace('\u{2028}', r"\u2028")
        .replace('\u{2029}', r"\u2029")
}
