//! Concrete outbound proxy adapters (`DIRECT`, `REJECT`, `REJECT-DROP`, `PASS`, `HTTP`,
//! `SOCKS5`, `Shadowsocks`, `Trojan`, `VLESS`, `VMess`) and YAML `proxies:` factory parser.
//!
//! Ported from `reference/mihomo/adapter/outbound/`.

use mahoro_transport::simple_obfs::SimpleObfsMode;

mod anytls;
mod config;
mod direct;
mod dns;
#[cfg(feature = "proto-easytier")]
mod easytier;
mod ech;
mod factory;
mod gost;
mod http;
mod hysteria;
mod hysteria2;
#[cfg(any(
    feature = "proto-wireguard",
    feature = "proto-masque",
    feature = "proto-openvpn",
    feature = "proto-zerotier"
))]
mod ip_stack_config;
mod kcptun;
#[cfg(feature = "proto-masque")]
mod masque;
mod mekya;
mod mieru;
#[cfg(feature = "proto-naive")]
mod naive;
#[cfg(feature = "proto-openvpn")]
mod openvpn;
mod quic_socket;
mod reject;
mod rematch;
mod shadowquic;
mod shadowsocks;
mod shadowsocks_plugin;
mod sing_mux;
mod snell;
mod socks5;
#[cfg(feature = "proto-ssh")]
mod ssh;
mod sudoku;
#[cfg(native_tailscale)]
mod tailscale;
#[cfg(test)]
mod tests;
mod tlsmirror;
mod transport;
mod trojan;
mod trusttunnel;
mod tuic;
mod vless;
mod vmess;
mod websocket;
#[cfg(feature = "proto-wireguard")]
mod wireguard;
mod xhttp;
#[cfg(feature = "proto-zerotier")]
mod zerotier;

pub use direct::DirectAdapter;
pub(crate) use direct::DirectStream;
pub use factory::{
    parse_proxy, parse_proxy_at, parse_proxy_from_provider, validate_easytier, validate_mieru,
    validate_mieru_with_quote, validate_naive, validate_openvpn, validate_ssh, validate_tailscale,
    validate_trusttunnel, validate_zerotier, zerotier_field_errors,
};
pub use http::HttpAdapter;
pub use reject::RejectAdapter;
pub use shadowsocks::ShadowsocksAdapter;
pub use socks5::Socks5Adapter;
pub use transport::StreamNetwork;
pub use trojan::TrojanAdapter;
pub use vless::VlessAdapter;
pub use vmess::VmessAdapter;

use config::{
    configure_vless_shadow_tls, configured_browser_fingerprint, get_bool, get_str, get_str_list,
    get_u16, parse_jls_plugin, parse_proxy_jls, parse_reality, parse_restls, parse_restls_plugin,
    parse_shadow_tls, parse_shadow_tls_options, parse_shadow_tls_plugin, parse_tls_opts,
    parse_v2ray_jls, parse_v2ray_tls_opts,
};
use direct::{DatagramRelay, DirectDatagram};
use transport::{
    ClientKeyFiles, JlsTransport, SimpleObfsOptions, StreamTls, TlsLayer, TlsPlugin,
    connect_standard_tls, dial_server_stream, dial_server_transport, dial_server_with_alpn,
    metadata_to_socks_addr, proxy_query, resolve_proxy_addrs, resolve_proxy_peer,
    resolve_target_addrs, stream_alpn, wrap_server_tls,
};
