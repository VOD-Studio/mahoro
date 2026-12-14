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
    mtu: i64,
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
            let (scheme, tail) = value.split_once("://").unwrap_or(("", ""));
            if !crate::TAILSCALE_ENABLED
                && (scheme.eq_ignore_ascii_case("tailscale") || scheme.eq_ignore_ascii_case("ts"))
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
                | NameServerProtocol::EasyTier
                | NameServerProtocol::Tailscale
                | NameServerProtocol::Rcode(_) => true,
                // Go only rewrites the exact bare aliases to system DNS. In
                // particular, system#... itself denotes a tunneled UDP hostname.
                NameServerProtocol::System => {
                    value == "system"
                        || (scheme.eq_ignore_ascii_case("dhcp") && tail == "system")
                        || scheme.eq_ignore_ascii_case("system")
                }
                // The reference uses the raw DHCP URL tail as the interface name.
                NameServerProtocol::Dhcp => {
                    scheme.eq_ignore_ascii_case("dhcp") && tail == server.host
                }
                NameServerProtocol::Http3 => scheme.trim_start().eq_ignore_ascii_case("https"),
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
        stack_mtu(self.mtu, self.congestion.is_none(), ipv6)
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

fn stack_mtu(configured: i64, gvisor: bool, ipv6: bool) -> io::Result<u16> {
    // OpenVPN sets the default before handing the uint32 conversion to the
    // chosen stack. Only MIP sets a second default when conversion yields 0.
    let mtu = if configured == 0 {
        1500
    } else {
        configured as u32
    };
    if gvisor {
        // gVisor accepts a u32 link size, including values below either IP
        // minimum. No supported IP packet needs more than 65535 bytes.
        return Ok(u16::try_from(mtu).unwrap_or(u16::MAX));
    }
    let mtu = if mtu == 0 { 1500 } else { mtu };
    let mtu = u16::try_from(mtu)
        .ok()
        .filter(|mtu| *mtu >= 68)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "create OpenVPN stack device: mipstack: MTU must be between 68 and 65535",
            )
        })?;
    if ipv6 && mtu < 1280 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "create OpenVPN stack device: mipstack: IPv6 requires an MTU of at least 1280",
        ));
    }
    Ok(mtu)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gvisor_accepts_wrapped_link_sizes_and_defaults_only_before_conversion() {
        for (raw, expected) in [
            (0, 1500),
            (1, 1),
            (67, 67),
            (68, 68),
            (1279, 1279),
            (65535, 65535),
            (65536, 65535),
            (-1, 65535),
            (1i64 << 32, 0),
            ((1i64 << 32) + 68, 68),
        ] {
            assert_eq!(stack_mtu(raw, true, true).unwrap(), expected, "{raw}");
        }
    }

    #[test]
    fn mip_validates_each_negotiated_family_after_conversion() {
        assert_eq!(stack_mtu(1i64 << 32, false, true).unwrap(), 1500);
        assert_eq!(stack_mtu(68, false, false).unwrap(), 68);
        assert_eq!(stack_mtu(1280, false, true).unwrap(), 1280);
        for raw in [67, 65536, -1] {
            assert!(stack_mtu(raw, false, false).is_err());
        }
        assert!(stack_mtu(1279, false, true).is_err());
    }
}
