//! YAML `proxies:` factory parser (`adapter.ParseProxy`), validation hooks, and proxy wrapper.

use std::io;
use std::path::Path;
use std::sync::Arc;

use hickory_proto::op::Message;
use indexmap::IndexMap;
use mahoro_common::metadata::Metadata;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_transport::socks5::Socks5User;

use super::config::plain_tls_opts;
use super::direct::DirectConfig;
#[cfg(feature = "proto-easytier")]
use super::easytier;
use super::http::parse_http_connect_headers;
#[cfg(feature = "proto-masque")]
use super::masque;
#[cfg(feature = "proto-naive")]
use super::naive;
#[cfg(feature = "proto-openvpn")]
use super::openvpn;
#[cfg(feature = "proto-ssh")]
use super::ssh;
#[cfg(native_tailscale)]
use super::tailscale;
#[cfg(feature = "proto-wireguard")]
use super::wireguard;
#[cfg(feature = "proto-zerotier")]
use super::zerotier;
use super::{
    DirectAdapter, HttpAdapter, RejectAdapter, ShadowsocksAdapter, Socks5Adapter, TrojanAdapter,
    VlessAdapter, VmessAdapter, anytls, dns, get_bool, get_str, get_u16, gost, hysteria, hysteria2,
    mieru, rematch, shadowquic, sing_mux, snell, sudoku, trusttunnel, tuic,
};
use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, DirectIpPreference,
    ProxyAdapter, ProxyType, RematchTarget, TrackedDatagram,
};

struct ConfiguredProxy {
    adapter: Arc<dyn ProxyAdapter>,
    upstream: Option<Arc<crate::adapter::DialHop>>,
    multipath: bool,
    fast_open: bool,
}

impl ConfiguredProxy {
    fn wrap(
        adapter: Arc<dyn ProxyAdapter>,
        upstream: Option<String>,
        multipath: bool,
        fast_open: bool,
    ) -> Arc<dyn ProxyAdapter> {
        if multipath || fast_open || upstream.is_some() {
            Arc::new(Self {
                upstream: upstream.map(|name| {
                    Arc::new(crate::adapter::DialHop {
                        name: name.into(),
                        landing: Arc::downgrade(&adapter),
                    })
                }),
                adapter,
                multipath,
                fast_open,
            })
        } else {
            adapter
        }
    }

    fn dial_context(&self, context: &DialContext) -> DialContext {
        if let Some(upstream) = &self.upstream {
            return context.via_proxy(upstream);
        }
        // This adapter opens the transport itself. Named upstreams use their
        // own socket options when they dial the transport.
        let mut context = context.clone();
        if self.multipath || self.fast_open {
            context.dialer = Arc::new(
                context
                    .dialer
                    .as_ref()
                    .clone()
                    .with_tcp_options(self.multipath, self.fast_open),
            );
        }
        context
    }
}

impl ProxyAdapter for ConfiguredProxy {
    fn name(&self) -> &str {
        self.adapter.name()
    }

    fn proxy_type(&self) -> ProxyType {
        self.adapter.proxy_type()
    }

    fn support_udp(&self) -> bool {
        self.adapter.support_udp()
    }

    fn is_l3_protocol(&self, metadata: &Metadata) -> bool {
        self.adapter.is_l3_protocol(metadata)
    }

    fn dialer_proxy(&self) -> Option<&str> {
        self.upstream.as_ref().map(|hop| hop.name.as_ref())
    }

    #[cfg(feature = "embed")]
    fn watch_tailscale_login<'a>(
        &'a self,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<crate::adapter::TailscaleLoginStream>> {
        Box::pin(async move {
            self.adapter
                .watch_tailscale_login(&self.dial_context(ctx))
                .await
        })
    }

    fn exchange_dns<'a>(
        &'a self,
        request: &'a Message,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<Message>> {
        Box::pin(async move {
            self.adapter
                .exchange_dns(request, &self.dial_context(ctx))
                .await
        })
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            self.adapter
                .dial_tcp(metadata, &self.dial_context(ctx))
                .await
        })
    }
    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        Box::pin(async move {
            self.adapter
                .dial_datagram(metadata, &self.dial_context(ctx))
                .await
        })
    }

    fn record_delay(&self, delay: u16) {
        self.adapter.record_delay(delay);
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.adapter.delay_history()
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        self.adapter.delay_store()
    }

    fn info(&self) -> crate::adapter::ProxyInfo {
        let mut info = self.adapter.info();
        info.mptcp = self.multipath;
        info.tfo = self.fast_open;
        info
    }
}

/// Parses a mihomo YAML `proxies:` mapping entry into a live [`ProxyAdapter`].
pub fn parse_proxy(map: &IndexMap<String, DynValue>) -> Result<Arc<dyn ProxyAdapter>, String> {
    parse_proxy_at(map, Path::new("."))
}

/// Collects ZeroTier option errors before the shared proxy option errors.
pub fn zerotier_field_errors(fields: &StructureDecoder<'_>, errors: &mut Vec<String>) {
    #[cfg(feature = "proto-zerotier")]
    zerotier::config::field_errors(fields, errors);
    #[cfg(not(feature = "proto-zerotier"))]
    let _ = (fields, errors);
}

/// Checks the profile and its optional planet file without opening sockets or creating state.
pub fn validate_zerotier(
    name: &str,
    fields: &StructureDecoder<'_>,
    home: Option<&Path>,
) -> Result<(), String> {
    #[cfg(feature = "proto-zerotier")]
    return zerotier::ZeroTier::validate(name, fields, home);
    #[cfg(not(feature = "proto-zerotier"))]
    {
        let _ = (name, fields, home);
        Err("zerotier outbound is unavailable".to_owned())
    }
}

/// Runs the EasyTier checks mihomo applies while it builds the proxy list. State paths are checked
/// later, when the configuration home is known.
pub fn validate_easytier(name: &str, decoder: &StructureDecoder<'_>) -> Result<(), String> {
    #[cfg(feature = "proto-easytier")]
    return easytier::EasyTier::validate(name, decoder);
    #[cfg(not(feature = "proto-easytier"))]
    {
        let _ = (name, decoder);
        Ok(())
    }
}

/// Validates the pinned SSH profile without opening a connection.
pub fn validate_ssh(fields: &StructureDecoder<'_>, home: Option<&Path>) -> Result<(), String> {
    #[cfg(feature = "proto-ssh")]
    return ssh::validate(fields, home);
    #[cfg(not(feature = "proto-ssh"))]
    {
        let _ = (fields, home);
        Err("ssh outbound is unavailable".to_owned())
    }
}

/// Validates the supported private native Tailscale profile without opening a connection.
pub fn validate_tailscale(
    map: &IndexMap<String, DynValue>,
    home: Option<&Path>,
) -> Result<(), String> {
    #[cfg(native_tailscale)]
    return tailscale::Tailscale::validate(map, home);
    #[cfg(not(native_tailscale))]
    {
        let _ = (map, home);
        Err("tailscale outbound is unavailable".to_owned())
    }
}

/// Validates TrustTunnel's required ALPN for the selected HTTP version.
pub fn validate_trusttunnel(decoder: &StructureDecoder<'_>) -> Result<(), String> {
    trusttunnel::parse_alpn(decoder).map(drop)
}

/// Validates NaiveProxy outbound configuration without opening a network connection.
pub fn validate_naive(
    server: &str,
    port: i64,
    decoder: &StructureDecoder<'_>,
) -> Result<(), String> {
    #[cfg(feature = "proto-naive")]
    return naive::Naive::validate(server, port, decoder);
    #[cfg(not(feature = "proto-naive"))]
    {
        let _ = (server, port, decoder);
        Err("Naive support is disabled by the no_naive build tag".to_owned())
    }
}

/// Validates the supported Mieru outbound profile without opening its carrier.
pub fn validate_mieru(name: &str, decoder: &StructureDecoder<'_>) -> Result<(), String> {
    mieru::Config::parse(name, decoder).map(drop)
}

/// Uses the caller's string quoting rules for Mieru option diagnostics.
pub fn validate_mieru_with_quote(
    name: &str,
    decoder: &StructureDecoder<'_>,
    quote: fn(&str) -> String,
) -> Result<(), String> {
    mieru::Config::parse_with_quote(name, decoder, quote).map(drop)
}

/// Validates OpenVPN's local configuration without negotiating with its peer.
pub fn validate_openvpn(decoder: &StructureDecoder<'_>) -> Result<(), String> {
    #[cfg(feature = "proto-openvpn")]
    return openvpn::OpenVpn::validate(decoder);
    #[cfg(not(feature = "proto-openvpn"))]
    {
        let _ = decoder;
        Err("openvpn outbound is unavailable".to_owned())
    }
}

/// Parses a proxy whose relative file references use the configuration home.
pub fn parse_proxy_at(
    map: &IndexMap<String, DynValue>,
    home: &Path,
) -> Result<Arc<dyn ProxyAdapter>, String> {
    parse_proxy_in_scope(map, home, None)
}

pub fn parse_proxy_from_provider(
    map: &IndexMap<String, DynValue>,
    home: &Path,
    provider_name: &str,
) -> Result<Arc<dyn ProxyAdapter>, String> {
    parse_proxy_in_scope(map, home, Some(provider_name))
}

fn parse_proxy_in_scope(
    map: &IndexMap<String, DynValue>,
    home: &Path,
    provider_name: Option<&str>,
) -> Result<Arc<dyn ProxyAdapter>, String> {
    let adapter = sing_mux::SingMuxAdapter::wrap(
        parse_base_proxy(map, home, provider_name)?,
        &StructureDecoder::new_proxy_or_inbound(map),
        provider_name.unwrap_or_default(),
    )?;
    #[cfg(feature = "embed")]
    adapter
        .delay_store()
        .ok_or("configured proxy has no node storage")?
        .capture_definition(map)?;
    Ok(adapter)
}

fn parse_base_proxy(
    map: &IndexMap<String, DynValue>,
    home: &Path,
    provider_name: Option<&str>,
) -> Result<Arc<dyn ProxyAdapter>, String> {
    #[cfg(not(feature = "proto-ssh"))]
    let _ = provider_name;
    let name = get_str(map, "name").ok_or("proxy entry missing `name`")?;
    let proxy_type = get_str(map, "type")
        .ok_or_else(|| format!("proxy `{name}` missing `type`"))?
        .to_ascii_lowercase();
    let decoder = StructureDecoder::new_proxy_or_inbound(map);
    let multipath = decoder
        .get_bool_opt("mptcp")
        .map_err(|error| error.to_string())?
        .unwrap_or(false);
    let fast_open = decoder
        .get_bool_opt(if matches!(proxy_type.as_str(), "hysteria" | "tuic") {
            "fast-open"
        } else {
            "tfo"
        })
        .map_err(|error| error.to_string())?
        .unwrap_or(false);
    if proxy_type == "reject" {
        return Ok(Arc::new(RejectAdapter::named(name)));
    }
    if proxy_type == "rematch" {
        let target = RematchTarget::from_config(&name, &decoder)?;
        return Ok(Arc::new(rematch::RematchAdapter::new(name, target)));
    }
    if proxy_type == "dns" {
        decoder
            .get_string_opt("interface-name")
            .map_err(|error| error.to_string())?;
        decoder
            .get_i64_opt("routing-mark")
            .map_err(|error| error.to_string())?;
        decoder
            .get_string_opt("ip-version")
            .map_err(|error| error.to_string())?;
        decoder
            .get_string_opt("dialer-proxy")
            .map_err(|error| error.to_string())?;
        return Ok(ConfiguredProxy::wrap(
            Arc::new(dns::DnsAdapter::new(name)),
            None,
            multipath,
            fast_open,
        ));
    }
    if proxy_type == "gost-relay" {
        let adapter = gost::GostRelay::from_config(name, &decoder, home)?;
        let upstream = get_str(map, "dialer-proxy").filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    if proxy_type == "sudoku" {
        let adapter = sudoku::SudokuAdapter::from_config(name, &decoder)?;
        let upstream = get_str(map, "dialer-proxy").filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    if proxy_type == "mieru" {
        let adapter = mieru::Mieru::from_config(name, &decoder)?;
        let upstream = decoder
            .get_string_opt("dialer-proxy")
            .map_err(|error| error.to_string())?
            .filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(feature = "proto-openvpn")]
    if proxy_type == "openvpn" {
        let adapter = openvpn::OpenVpn::from_config(name, &decoder)?;
        let upstream = decoder
            .get_string_opt("dialer-proxy")
            .map_err(|error| error.to_string())?
            .filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(feature = "proto-wireguard")]
    if proxy_type == "wireguard" {
        let adapter = wireguard::WireGuard::from_config(name, &decoder)?;
        let upstream = get_str(map, "dialer-proxy").filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(feature = "proto-easytier")]
    if proxy_type == "easytier" {
        let adapter = easytier::EasyTier::from_config(name, &decoder, home)?;
        let upstream = get_str(map, "dialer-proxy").filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(native_tailscale)]
    if proxy_type == "tailscale" {
        let adapter = tailscale::Tailscale::from_config(name, map, home)?;
        let upstream = decoder
            .get_string_opt("dialer-proxy")
            .map_err(|error| error.to_string())?
            .filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(feature = "proto-zerotier")]
    if proxy_type == "zerotier" {
        let adapter = zerotier::ZeroTier::from_config(&name, &decoder, home)?;
        let upstream = decoder
            .get_string_opt("dialer-proxy")
            .map_err(|error| error.to_string())?
            .filter(|name| !name.is_empty());
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            upstream,
            multipath,
            fast_open,
        ));
    }
    #[cfg(not(feature = "proto-naive"))]
    if proxy_type == "naive" {
        return Err("Naive support is disabled by the no_naive build tag".to_owned());
    }
    if (!crate::ZEROTIER_ENABLED && proxy_type == "zerotier")
        || (!crate::SSH_ENABLED && proxy_type == "ssh")
        || (!crate::TAILSCALE_ENABLED && proxy_type == "tailscale")
        || (!cfg!(feature = "proto-openvpn") && proxy_type == "openvpn")
        || (!cfg!(feature = "proto-wireguard") && proxy_type == "wireguard")
        || (!cfg!(feature = "proto-easytier") && proxy_type == "easytier")
        || (!cfg!(feature = "proto-masque") && proxy_type == "masque")
    {
        return Err(format!("{proxy_type} outbound is unavailable"));
    }
    if proxy_type == "direct" {
        let string = |key| {
            decoder
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let config = DirectConfig {
            interface: string("interface-name")?.filter(|value| !value.is_empty()),
            routing_mark: decoder
                .get_i64_opt("routing-mark")
                .map_err(|error| error.to_string())?
                .map(|mark| mark as u32)
                .filter(|mark| *mark != 0),
            ip_preference: DirectIpPreference::from_config(
                &string("ip-version")?.unwrap_or_default(),
            ),
        };
        let adapter = DirectAdapter::with_config(name, ProxyType::Direct, config);
        return Ok(ConfiguredProxy::wrap(
            Arc::new(adapter),
            None,
            multipath,
            fast_open,
        ));
    }
    let server =
        get_str(map, "server").ok_or_else(|| format!("proxy `{name}` missing `server`"))?;
    let port = get_u16(map, "port")
        .or_else(|| {
            (matches!(proxy_type.as_str(), "hysteria" | "hysteria2")
                && matches!(decoder.get("port"), None | Some(DynValue::Null)))
            .then_some(0)
        })
        .ok_or_else(|| format!("proxy `{name}` missing valid `port`"))?;
    let udp = get_bool(map, "udp", false);

    let adapter: Arc<dyn ProxyAdapter> = match proxy_type.as_str() {
        "anytls" => Arc::new(anytls::AnyTlsAdapter::from_config(
            name, server, port, map, home,
        )?),
        "hysteria" => Arc::new(hysteria::Hysteria::from_config(
            name, server, port, &decoder, home,
        )?),
        "hysteria2" => Arc::new(hysteria2::Hysteria2::from_config(
            name, server, port, &decoder, home,
        )?),
        "trusttunnel" => Arc::new(trusttunnel::TrustTunnel::from_config(
            name, server, port, &decoder, home,
        )?),
        #[cfg(feature = "proto-naive")]
        "naive" => Arc::new(naive::Naive::from_config(name, server, port, &decoder)?),
        #[cfg(feature = "proto-masque")]
        "masque" => masque::from_config(name, server, port, &decoder)?,
        "snell" => Arc::new(snell::SnellAdapter::from_config(
            name, server, port, &decoder, home,
        )?),
        "http" => {
            let tls = get_bool(map, "tls", false).then(|| plain_tls_opts(map, &server));
            Arc::new(HttpAdapter::new(
                name,
                server,
                port,
                get_str(map, "username"),
                get_str(map, "password"),
                tls,
                parse_http_connect_headers(&decoder)?,
            ))
        }
        "socks5" => {
            let user = get_str(map, "username")
                .filter(|username| !username.is_empty())
                .map(|username| Socks5User {
                    username,
                    password: get_str(map, "password").unwrap_or_default(),
                });
            let tls = get_bool(map, "tls", false).then(|| plain_tls_opts(map, &server));
            Arc::new(Socks5Adapter::new(name, server, port, user, tls, udp))
        }
        "ssr" => Arc::new(ShadowsocksAdapter::new_ssr(name, server, port, &decoder)?),
        "ss" => Arc::new(ShadowsocksAdapter::from_ss_config(
            name, server, port, udp, map, &decoder, home,
        )?),
        "trojan" => Arc::new(TrojanAdapter::from_config(
            name, server, port, udp, map, home,
        )?),
        "vless" => Arc::new(VlessAdapter::from_config(
            name, server, port, udp, map, home,
        )?),
        "vmess" => VmessAdapter::from_config(name, server, port, udp, map, home)?,
        #[cfg(feature = "proto-ssh")]
        "ssh" => Arc::new(ssh::Ssh::from_config(
            name,
            server,
            port,
            &decoder,
            home,
            provider_name,
        )?),
        "shadowquic" => Arc::new(shadowquic::ShadowQuic::from_config(
            name, server, port, &decoder,
        )?),
        "tuic" => Arc::new(tuic::Tuic::from_config(name, server, port, &decoder, home)?),
        other => return Err(format!("unsupported proxy type `{other}` for `{name}`")),
    };
    let upstream = get_str(map, "dialer-proxy").filter(|name| !name.is_empty());
    Ok(ConfiguredProxy::wrap(
        adapter, upstream, multipath, fast_open,
    ))
}
