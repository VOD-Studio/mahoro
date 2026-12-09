//! Stream/packet transports, multiplexers, QUIC/congestion control, and obfuscation layers.

pub mod grpc;
pub mod h2stream;
pub mod http1stream;
mod http_path;
pub mod packet_stream;
pub mod packetaddr;
mod replay;
pub mod response_prefix;
pub mod restls;
pub mod shadow_tls;
pub mod shadowsocks;
pub mod simple_obfs;
pub mod sing_mux;
pub mod smux;
pub mod snell;
pub mod socks4;
pub mod socks5;
mod stream_limits;
pub mod trojan;
pub mod uot;
pub mod v2ray_mux;
pub mod vless;
pub mod vmess;
pub mod ws;
pub mod xudp;

/// Returns enabled transport compile-time feature tags (aligned with mihomo build tags).
#[must_use]
pub fn feature_tags() -> Vec<&'static str> {
    let mut tags = Vec::new();
    if !cfg!(feature = "proto-faketcp") {
        tags.push("no_fake_tcp");
    }
    tags
}
