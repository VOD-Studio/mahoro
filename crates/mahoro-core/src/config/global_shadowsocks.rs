//! Top-level Shadowsocks listener URL and controller representation.

use std::net::Ipv6Addr;

use percent_encoding::percent_decode_str;

use super::NamedShadowsocks;

// The controller returns the serialized Go ShadowsocksServer value as a string.
// The nested listener options stay at their Go zero values for ss-config URLs.
const DEFAULT_OPTIONS: &str = concat!(
    r#","Udp":true,"mux-option":{"brutal":{"enabled":false}}"#,
    r#","shadow-tls":{"Enable":false,"Version":0,"Password":"","Users":null,"Handshake":{"Dest":"","Proxy":""},"HandshakeForServerName":null,"StrictMode":false,"WildcardSNI":""}"#,
    r#","res-tls":{"Enable":false,"Dest":"","Password":"","RestlsScript":"","MinRecordLen":0,"RateLimit":0,"Proxy":""}"#,
    r#","jls-config":{"Enable":false,"Users":null,"SNI":"","Dest":"","ALPN":null,"Proxy":"","RateLimit":0}"#,
    r#","kcp-tun":{"enable":false,"key":"","crypt":"","mode":"","conn":0,"autoexpire":0,"scavengettl":0,"mtu":0,"ratelimit":0,"sndwnd":0,"rcvwnd":0,"datashard":0,"parityshard":0,"dscp":0,"nocomp":false,"acknodelay":false,"nodelay":0,"interval":0,"resend":0,"nc":0,"sockbuf":0,"smuxver":0,"smuxbuf":0,"framesize":0,"streambuf":0,"keepalive":0}"#,
    r#","simple-obfs":{"Enable":false,"Mode":""}"#,
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalShadowsocksConfig {
    /// The comma-separated authority after URL unescaping.
    pub listen: String,
    pub options: NamedShadowsocks,
}

impl GlobalShadowsocksConfig {
    /// Extracts the listener authority and credentials in the same form as mhurl.
    pub fn parse(value: &str) -> Option<Self> {
        let (value, fragment) = value.split_once('#').unwrap_or((value, ""));
        if value.bytes().any(|byte| byte.is_ascii_control()) || !valid_escapes(fragment) {
            return None;
        }
        let value = value.split_once('?').map_or(value, |(url, _)| url);
        let value = if let Some(authority) = value.strip_prefix("//") {
            authority
        } else {
            let (scheme, authority) = value.split_once("://")?;
            let mut scheme = scheme.bytes();
            if !scheme.next()?.is_ascii_alphabetic()
                || !scheme.all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
            {
                return None;
            }
            authority
        };
        let (authority, path) = value.split_once('/').unwrap_or((value, ""));
        let (userinfo, hosts) = authority.rsplit_once('@')?;
        if hosts.is_empty()
            || !valid_escapes(path)
            || !valid_escapes(userinfo)
            || !userinfo
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&byte))
        {
            return None;
        }
        let (method, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        let method = percent_decode_str(method).decode_utf8().ok()?.into_owned();
        if method.is_empty() {
            return None;
        }
        let password = percent_decode_str(password).collect();
        let listen = hosts
            .split(',')
            .map(parse_host)
            .collect::<Option<Vec<_>>>()?
            .join(",");
        Some(Self {
            listen,
            options: NamedShadowsocks::new(method, password, Vec::new()),
        })
    }

    #[must_use]
    pub fn is_supported(&self) -> bool {
        self.options.is_supported()
    }

    /// Returns the pinned Go JSON value used by GET /configs for an active listener.
    #[must_use]
    pub fn controller_config(&self) -> String {
        format!(
            r#"{{"Enable":true,"Listen":{},"Password":{},"Cipher":{}{DEFAULT_OPTIONS}}}"#,
            go_json_string(&self.listen),
            go_json_string(&go_utf8(&self.options.password)),
            go_json_string(&self.options.method),
        )
    }
}

fn go_utf8(bytes: &[u8]) -> String {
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

fn go_json_string(value: &str) -> String {
    serde_json::to_string(value)
        .expect("JSON string encoding is infallible")
        .replace('<', r"\u003c")
        .replace('>', r"\u003e")
        .replace('&', r"\u0026")
        .replace('\u{2028}', r"\u2028")
        .replace('\u{2029}', r"\u2029")
}

#[cfg(test)]
mod tests {
    use super::GlobalShadowsocksConfig;

    #[test]
    fn parses_authority_variants_and_credentials() {
        for value in [
            "//AES-128-CFB:secret%3Aplus+%40last@:1080,localhost:1081,[::1]:1082",
            "other://AES-128-CFB:secret:plus+@last@:1080,localhost:1081,[::1]:1082/ignored?key=value#fragment",
        ] {
            let config = GlobalShadowsocksConfig::parse(value).unwrap();
            assert_eq!(config.listen, ":1080,localhost:1081,[::1]:1082");
            assert_eq!(config.options.method, "AES-128-CFB");
            assert_eq!(config.options.password, b"secret:plus+@last");
            assert!(config.is_supported());
            assert!(!format!("{config:?}").contains("secret"));
        }
        let config = GlobalShadowsocksConfig::parse("ss://DUMMY@[fe80::1%25eth%200]:1234").unwrap();
        assert_eq!(config.listen, "[fe80::1%eth 0]:1234");
        assert!(config.is_supported());
    }

    #[test]
    fn ignores_invalid_urls_and_preserves_unknown_ciphers_for_fallback() {
        for value in [
            "",
            "ss://[127.0.0.1]:1080",
            "ss://aes-128-cfb:secret@[bogus]:1080",
            "ss://aes-128-cfb:secret@127.0.0.1:wrong",
            "ss://aes-128-cfb:secret@127.0.0.1:1080,%31ocalhost:1080",
            "ss://aes-128-cfb:bad%2@127.0.0.1:1080",
            "ss://aes-128-cfb:secret@127.0.0.1:1080/bad%2",
            "ss://aes-128-cfb:secret@127.0.0.1:1080/#bad%2",
            "{\"Enable\":true,\"Cipher\":\"aes-128-cfb\"}",
        ] {
            assert!(GlobalShadowsocksConfig::parse(value).is_none(), "{value}");
        }
        assert!(
            !GlobalShadowsocksConfig::parse("ss://rabbit128-poly1305:local@127.0.0.1:1080")
                .unwrap()
                .is_supported()
        );
    }

    #[test]
    fn reports_the_controller_string_in_go_field_order() {
        let config = GlobalShadowsocksConfig::parse(
            "ss://AES-128-CFB:fixture%3C%26%3E%E2%80%A8%E2%80%A9@127.0.0.1:1080",
        )
        .unwrap();
        let expected = concat!(
            r#"{"Enable":true,"Listen":"127.0.0.1:1080","Password":"fixture\u003c\u0026\u003e\u2028\u2029","Cipher":"AES-128-CFB","Udp":true,"mux-option":{"brutal":{"enabled":false}},"#,
            r#""shadow-tls":{"Enable":false,"Version":0,"Password":"","Users":null,"Handshake":{"Dest":"","Proxy":""},"HandshakeForServerName":null,"StrictMode":false,"WildcardSNI":""},"#,
            r#""res-tls":{"Enable":false,"Dest":"","Password":"","RestlsScript":"","MinRecordLen":0,"RateLimit":0,"Proxy":""},"#,
            r#""jls-config":{"Enable":false,"Users":null,"SNI":"","Dest":"","ALPN":null,"Proxy":"","RateLimit":0},"#,
            r#""kcp-tun":{"enable":false,"key":"","crypt":"","mode":"","conn":0,"autoexpire":0,"scavengettl":0,"mtu":0,"ratelimit":0,"sndwnd":0,"rcvwnd":0,"datashard":0,"parityshard":0,"dscp":0,"nocomp":false,"acknodelay":false,"nodelay":0,"interval":0,"resend":0,"nc":0,"sockbuf":0,"smuxver":0,"smuxbuf":0,"framesize":0,"streambuf":0,"keepalive":0},"#,
            r#""simple-obfs":{"Enable":false,"Mode":""}}"#,
        );
        assert_eq!(config.controller_config(), expected);
    }
}
