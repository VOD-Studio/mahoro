//! OpenVPN install-profile settings and inline control keys.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::cipher_policy::DataCipher;
use crate::client_control::Protection;
use crate::client_options::Transport;
use crate::tls_auth::{Digest, TlsAuth};
use crate::tls_crypt::{Role, TlsCrypt, decode_static_key};
use crate::tls_crypt_v2::TlsCryptV2;

#[derive(Default)]
pub struct ClientConfig<'a> {
    pub host: &'a str,
    pub port: u16,
    pub proto: &'a str,
    pub dev: &'a str,
    pub cipher: &'a str,
    pub auth: &'a str,
    pub comp_lzo: &'a str,
    pub ca: &'a [u8],
    pub cert: &'a [u8],
    pub key: &'a [u8],
    pub tls_auth: &'a [u8],
    pub tls_crypt: &'a [u8],
    pub tls_crypt_v2: &'a [u8],
    pub key_direction: &'a str,
    pub username: &'a str,
    pub password: &'a str,
    pub ping_interval: i64,
    pub ping_restart: i64,
    pub transition_window: Option<i64>,
}

pub struct PreparedClient<'a> {
    pub host: &'a str,
    pub port: u16,
    pub transport: Transport,
    pub cipher: DataCipher,
    pub auth: &'static str,
    pub comp_lzo: bool,
    pub ca: &'a [u8],
    pub identity: Option<(&'a [u8], &'a [u8])>,
    pub username: &'a str,
    pub password: &'a str,
    pub protection: Protection,
    pub ping_interval: Duration,
    pub ping_restart: Duration,
    pub transition_window: Option<Duration>,
}

impl<'a> ClientConfig<'a> {
    pub fn prepare(&self) -> io::Result<PreparedClient<'a>> {
        let host = self.host.trim();
        if host.is_empty() || self.port == 0 {
            return Err(input_error("openvpn config requires remote host and port"));
        }
        if !self.dev.is_empty() && !self.dev.trim().eq_ignore_ascii_case("tun") {
            return Err(input_error(format!(
                "unsupported openvpn dev {:?}: only dev tun is supported",
                self.dev.trim().to_ascii_lowercase()
            )));
        }
        let transport = match self.proto.trim().to_ascii_lowercase().as_str() {
            "" | "udp" | "udp4" => Transport::Udp,
            "tcp" | "tcp-client" | "tcp4" | "tcp4-client" => Transport::Tcp,
            other => {
                return Err(input_error(format!(
                    "unsupported openvpn proto {other:?}: only udp and tcp are supported"
                )));
            }
        };
        let cipher = DataCipher::parse(self.cipher).ok_or_else(|| {
            input_error(format!(
                "unsupported openvpn cipher {:?}: only AES-128-GCM, AES-192-GCM, AES-256-GCM, AES-128-CBC, AES-192-CBC, AES-256-CBC and CHACHA20-POLY1305 are supported",
                self.cipher.trim().to_ascii_uppercase()
            ))
        })?;
        let auth = Digest::parse(self.auth)
            .map_err(|_| {
                input_error(format!(
                    "unsupported openvpn auth {:?}: only MD5, SHA1, SHA256, SHA384 and SHA512 are supported",
                    self.auth.trim().to_ascii_uppercase()
                ))
            })?
            .name();
        if !matches!(self.key_direction, "" | "0" | "1") {
            return Err(input_error(format!(
                "unsupported openvpn key-direction {:?}: only '1' and '0' are supported",
                self.key_direction
            )));
        }

        let tls_auth = present(self.tls_auth);
        let tls_crypt = present(self.tls_crypt);
        let tls_crypt_v2 = present(self.tls_crypt_v2);
        if tls_auth && tls_crypt {
            return Err(input_error(
                "openvpn tls-auth and tls-crypt are mutually exclusive",
            ));
        }
        if tls_crypt_v2 && (tls_auth || tls_crypt) {
            return Err(input_error(
                "openvpn tls-crypt-v2 is mutually exclusive with tls-auth and tls-crypt",
            ));
        }

        if !present(self.ca) {
            return Err(input_error("openvpn config requires inline <ca> block"));
        }
        check_pem("ca", self.ca)?;
        let identity = match (present(self.cert), present(self.key)) {
            (true, true) => {
                check_pem("cert", self.cert)?;
                check_pem("key", self.key)?;
                Some((self.cert, self.key))
            }
            (false, false) if !self.username.trim().is_empty() => None,
            (false, false) => {
                return Err(input_error(
                    "openvpn requires either cert+key or username (auth-user-pass)",
                ));
            }
            _ => {
                return Err(input_error(
                    "openvpn cert and key must both be set when using client certificate auth",
                ));
            }
        };

        let ping_interval = seconds(self.ping_interval, "ping interval", "positive")?;
        let ping_restart = seconds(self.ping_restart, "ping restart", "positive")?;
        let transition_window = self
            .transition_window
            .map(|value| seconds(value, "transition window", "non-negative"))
            .transpose()?;
        let protection =
            if tls_auth {
                let key = static_key("tls-auth", self.tls_auth)?;
                Protection::Auth(TlsAuth::new(&key, self.key_direction, auth)?)
            } else if tls_crypt {
                let key = static_key("tls-crypt", self.tls_crypt)?;
                Protection::Crypt(TlsCrypt::new(&key, Role::Client))
            } else if tls_crypt_v2 {
                Protection::CryptV2(TlsCryptV2::from_pem(self.tls_crypt_v2).map_err(|cause| {
                    input_error(format!("parse tls-crypt-v2 client key: {cause}"))
                })?)
            } else {
                Protection::Plain
            };
        Ok(PreparedClient {
            host,
            port: self.port,
            transport,
            cipher,
            auth,
            comp_lzo: self.comp_lzo.trim().eq_ignore_ascii_case("yes")
                || self.comp_lzo.trim().eq_ignore_ascii_case("adaptive"),
            ca: self.ca,
            identity,
            username: self.username,
            password: self.password,
            protection,
            ping_interval,
            ping_restart,
            transition_window,
        })
    }
}

impl PreparedClient<'_> {
    pub fn tls_config(
        &self,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> io::Result<crate::client_tls::ClientTls> {
        crate::client_tls::ClientTls::new(self.ca, self.identity, provider)
    }
}

fn input_error(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn present(value: &[u8]) -> bool {
    std::str::from_utf8(value).map_or(true, |value| !value.trim().is_empty())
}

fn check_pem(name: &str, value: &[u8]) -> io::Result<()> {
    pem::parse(value)
        .map(|_| ())
        .map_err(|_| input_error(format!("inline <{name}> block is not PEM")))
}

fn static_key(
    name: &str,
    value: &[u8],
) -> io::Result<zeroize::Zeroizing<[u8; crate::tls_crypt::STATIC_KEY_LEN]>> {
    std::str::from_utf8(value)
        .map_err(|cause| input_error(format!("parse {name} key: {cause}")))
        .and_then(|key| {
            decode_static_key(key)
                .map_err(|cause| input_error(format!("parse {name} key: {cause}")))
        })
}

fn seconds(value: i64, field: &str, expectation: &str) -> io::Result<Duration> {
    let value = u64::try_from(value)
        .map_err(|_| input_error(format!("openvpn {field} must be {expectation}")))?;
    if value > i64::MAX as u64 / 1_000_000_000 {
        return Err(input_error(format!("openvpn {field} is too large")));
    }
    Ok(Duration::from_secs(value))
}
