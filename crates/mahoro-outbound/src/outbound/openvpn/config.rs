use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_dns::resolver::{NameServer, NameServerProtocol};
use mahoro_net::dialer::DialOptions;
use mahoro_tls::ca::default_crypto_provider;
use mahoro_tun::ip_stack::TcpCongestion;
use openvpn_framing_rs::cipher_policy::{CipherPolicy, DataCipher};
use openvpn_framing_rs::client_config::ClientConfig;
use openvpn_framing_rs::client_control::Protection;
use openvpn_framing_rs::client_options::{Transport, install_options, install_peer_info};
use openvpn_framing_rs::client_tls::ClientTls;

use crate::adapter::{DialContext, DirectIpPreference};

pub(super) struct Config {
    pub(super) server: String,
    pub(super) port: u16,
    pub(super) transport: Transport,
    pub(super) protection: Protection,
    tls: io::Result<ClientTls>,
    pub(super) options: String,
    pub(super) peer_info: String,
    pub(super) username: String,
    pub(super) password: String,
    pub(super) auth: &'static str,
    pub(super) comp_lzo: bool,
    pub(super) ping: Duration,
    pub(super) ping_restart: Duration,
    pub(super) transition_window: Option<Duration>,
    pub(super) handshake_timeout: Option<Duration>,
    mtu: u32,
    pub(super) congestion: Option<TcpCongestion>,
    pub(super) preference: DirectIpPreference,
    pub(super) nameservers: Vec<NameServer>,
    cipher: DataCipher,
    preferred: Vec<String>,
    fallback: Option<String>,
    interface: Option<String>,
    routing_mark: Option<u32>,
    multipath: bool,
    fast_open: bool,
}

impl Config {
    pub(super) fn parse(fields: &StructureDecoder<'_>) -> Result<Self, String> {
        let string = |key| {
            fields
                .get_string_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let flag = |key| {
            fields
                .get_bool_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let number = |key| {
            fields
                .get_i64_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let list = |key| {
            fields
                .get_string_slice_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let timeout = number("handshake-timeout")?;
        if timeout < 0 {
            return Err("openvpn handshake timeout must be non-negative".to_owned());
        }
        if timeout > i64::MAX / 1_000_000_000 {
            return Err(
                "OpenVPN handshake timeout outside the supported duration is unavailable"
                    .to_owned(),
            );
        }
        let transition_window = fields
            .get_i64_opt("tran-window")
            .map_err(|error| error.to_string())?;
        if transition_window.is_some_and(|value| value < 0) {
            return Err("openvpn tran-window must be non-negative".to_owned());
        }
        if transition_window.is_some_and(|value| value > i64::MAX / 1_000_000_000) {
            return Err("openvpn tran-window is too large".to_owned());
        }
        let congestion = match super::super::ip_stack_config::tcp_congestion(fields) {
            Err(error) if error.starts_with("gVisor IP stack") => {
                return Err("OpenVPN gVisor IP stack is unavailable".to_owned());
            }
            other => other?,
        };
        let mtu = number("mtu")?;
        let mtu = if congestion.is_none() {
            match mtu {
                0 => 1500,
                value => u16::try_from(value)
                    .ok()
                    .filter(|value| *value >= 128)
                    .map(u32::from)
                    .ok_or("OpenVPN MTU outside the supported range is unavailable")?,
            }
        } else {
            let mtu = mtu as u32;
            // tcpip needs at least 48 payload bytes plus IPv4 and timestamped TCP headers.
            if (68..100).contains(&mtu) {
                return Err("OpenVPN MTU 68 through 99 is unavailable".to_owned());
            }
            mtu
        };
        let host = string("server")?;
        let proto = string("proto")?;
        let dev = string("dev")?;
        let cipher = string("cipher")?;
        let auth = string("auth")?;
        let comp_lzo = string("comp-lzo")?;
        let ca = string("ca")?;
        let cert = string("cert")?;
        let key = string("key")?;
        let tls_auth = string("tls-auth")?;
        let tls_crypt = string("tls-crypt")?;
        let tls_crypt_v2 = string("tls-crypt-v2")?;
        let key_direction = string("key-direction")?;
        let username = string("username")?;
        let password = string("password")?;
        let prepared = ClientConfig {
            host: &host,
            port: number("port")? as u16,
            proto: &proto,
            dev: &dev,
            cipher: &cipher,
            auth: &auth,
            comp_lzo: &comp_lzo,
            ca: ca.as_bytes(),
            cert: cert.as_bytes(),
            key: key.as_bytes(),
            tls_auth: tls_auth.as_bytes(),
            tls_crypt: tls_crypt.as_bytes(),
            tls_crypt_v2: tls_crypt_v2.as_bytes(),
            key_direction: &key_direction,
            username: &username,
            password: &password,
            ping_interval: number("ping")?,
            ping_restart: number("ping-restart")?,
            transition_window,
        }
        .prepare()
        .map_err(|error| error.to_string())?;
        let remote_dns = flag("remote-dns-resolve")?;
        let mut nameservers = Vec::new();
        for (index, value) in list("dns")?.iter().enumerate().filter(|_| remote_dns) {
            if let Some((scheme, _)) = value.split_once("://")
                && matches!(scheme.to_ascii_lowercase().as_str(), "tailscale" | "ts")
            {
                return Err("OpenVPN Tailscale nameserver is unavailable".to_owned());
            }
            let server = NameServer::parse(value)
                .map_err(|error| format!("DNS NameServer[{index}] format error: {error}"))?;
            let supported = match server.protocol {
                NameServerProtocol::Udp
                | NameServerProtocol::Tcp
                | NameServerProtocol::Tls
                | NameServerProtocol::Http
                | NameServerProtocol::Https
                | NameServerProtocol::Quic
                | NameServerProtocol::Rcode(_) => true,
                // Go only rewrites the exact bare aliases to system DNS. In
                // particular, system#... itself denotes a tunneled UDP hostname.
                NameServerProtocol::System => {
                    matches!(value.as_str(), "system" | "dhcp://system")
                        || value
                            .split_once("://")
                            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("system"))
                }
                // The reference uses the raw DHCP URL tail as the interface name.
                NameServerProtocol::Dhcp => {
                    value.strip_prefix("dhcp://") == Some(server.host.as_str())
                }
                NameServerProtocol::Http3 => value.trim_start().starts_with("https://"),
                _ => false,
            };
            if !supported {
                return Err(format!(
                    "OpenVPN {:?} nameserver is unavailable",
                    server.protocol
                ));
            }
            if !nameservers.contains(&server) {
                nameservers.push(server);
            }
        }
        // The Go adapter advertises UDP independently of the decoded setting.
        flag("udp")?;
        let preferred = list("data-ciphers")?;
        let fallback = string("data-ciphers-fallback")?;
        let fallback = (!fallback.is_empty()).then_some(fallback);
        let mut peer_info = BTreeMap::new();
        match fields.get("peer-info") {
            None | Some(DynValue::Null) => {}
            Some(DynValue::Map(map)) => {
                for (name, value) in map {
                    peer_info.insert(
                        name.clone(),
                        fields
                            .decode_string_value(name, value)
                            .map_err(|error| error.to_string())?,
                    );
                }
            }
            Some(_) => return Err("OpenVPN peer-info must be a map".to_owned()),
        }
        let advertised = preferred
            .first()
            .map_or(prepared.cipher.name(), String::as_str);
        let options = install_options(
            prepared.transport,
            advertised,
            prepared.auth,
            prepared.comp_lzo,
        )
        .map_err(|error| error.to_string())?;
        let peer_info =
            install_peer_info(prepared.cipher, &preferred, prepared.comp_lzo, &peer_info);
        // Pinned config validation checks the PEM envelopes and defers DER and
        // key-pair checks to the transport handshake.
        let tls = prepared.tls_config(default_crypto_provider());
        let interface = string("interface-name")?;
        let routing_mark = number("routing-mark")? as u32;
        Ok(Self {
            server: prepared.host.to_owned(),
            port: prepared.port,
            transport: prepared.transport,
            protection: prepared.protection,
            tls,
            options,
            peer_info,
            username: username.trim().to_owned(),
            auth: prepared.auth,
            comp_lzo: prepared.comp_lzo,
            ping: prepared.ping_interval,
            ping_restart: prepared.ping_restart,
            transition_window: prepared.transition_window,
            handshake_timeout: (timeout > 0).then(|| Duration::from_secs(timeout as u64)),
            mtu,
            congestion,
            preference: DirectIpPreference::from_config(&string("ip-version")?),
            nameservers,
            cipher: prepared.cipher,
            preferred,
            fallback,
            interface: (!interface.is_empty()).then_some(interface),
            routing_mark: (routing_mark != 0).then_some(routing_mark),
            multipath: flag("mptcp")?,
            fast_open: flag("tfo")?,
            password,
        })
    }

    pub(super) fn cipher_policy(&self) -> CipherPolicy<'_, String> {
        CipherPolicy {
            primary: self.cipher,
            preferred: &self.preferred,
            fallback: self.fallback.clone(),
        }
    }

    pub(super) fn tls(&self) -> io::Result<&ClientTls> {
        self.tls
            .as_ref()
            .map_err(|error| io::Error::new(error.kind(), error.to_string()))
    }

    pub(super) fn stack_mtu(&self, ipv6: bool) -> io::Result<u16> {
        // The reference passes the uint32 conversion to mipstack after PUSH
        // selects the address families. A wrapped zero also selects its default.
        let mtu = if self.mtu == 0 { 1500 } else { self.mtu };
        let mtu = u16::try_from(mtu)
            .ok()
            .filter(|mtu| *mtu >= 68)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "create OpenVPN stack device: mipstack: MTU must be between 68 and 65535",
                )
            })?;
        if self.congestion.is_some() && ipv6 && mtu < 1280 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "create OpenVPN stack device: mipstack: IPv6 requires an MTU of at least 1280",
            ));
        }
        Ok(mtu)
    }

    pub(super) fn dial_options(&self, context: &DialContext) -> DialOptions {
        let mut options = context.dialer.default_options().clone();
        if let Some(interface) = &self.interface {
            options.interface_name = Some(interface.clone());
        }
        if self.routing_mark.is_some() {
            options.routing_mark = self.routing_mark;
        }
        options.multipath = self.multipath;
        options.fast_open = self.fast_open;
        options
    }
}
