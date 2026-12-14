//! Top-level Shadowsocks listener URL and controller representation.

use super::global_listener::{ListenerUrl, go_json_string, go_utf8};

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
        let ListenerUrl {
            listen,
            username,
            password,
        } = ListenerUrl::parse(value)?;
        let method = String::from_utf8(username).ok()?;
        if method.is_empty() || listen.is_empty() {
            return None;
        }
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
    fn ignores_invalid_urls_and_preserves_unknown_ciphers_for_listener_startup() {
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
