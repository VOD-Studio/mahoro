//! Stream/packet transports, multiplexers, QUIC/congestion control, and obfuscation layers.

pub mod anytls;
pub mod gost;
pub mod grpc;
pub mod h2stream;
pub mod http1stream;
pub mod http_connect;
pub mod http_connection;
mod http_path;
mod http_tunnel;
pub mod hysteria;
pub mod hysteria2;
pub mod masque;
pub mod mekya;
pub mod mkcp;
pub mod naive;
pub mod packet_stream;
pub mod packetaddr;
mod quic_socket;
mod replay;
pub mod response_prefix;
pub mod restls;
pub mod shadow_tls;
pub mod shadowquic;
pub mod shadowsocks;
pub mod simple_obfs;
pub mod sing_mux;
pub mod smux;
pub mod snell;
pub mod socks4;
pub mod socks5;
pub mod ssr;
mod stream_limits;
pub mod sudoku;
pub mod tlsmirror;
pub mod trojan;
pub mod trusttunnel;
pub mod tuic;
pub mod uot;
pub mod uuid;
pub mod v2ray_mux;
pub mod vless;
pub mod vmess;
pub mod ws;
pub mod xhttp;
pub mod xudp;

pub use hysteria2::http3::{Http3Connection, Open as Http3OpenStreams};

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in data {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Returns enabled transport compile-time feature tags (aligned with mihomo build tags).
#[must_use]
pub fn feature_tags() -> Vec<&'static str> {
    let mut tags = Vec::new();
    if !cfg!(feature = "proto-faketcp") {
        tags.push("no_fake_tcp");
    }
    tags
}
