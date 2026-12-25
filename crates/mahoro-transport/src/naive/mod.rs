//! NaiveProxy HTTP/1.1, HTTP/2, and HTTP/3 CONNECT transport with padding framing.
//!
//! Ported from `reference/mihomo/listener/naive/`.

pub mod client;
pub mod padding;
pub mod quic;
pub mod server;

pub use padding::{FRAME_SIZE, PADDED_FRAMES, PaddingStream, negotiate_padding, padding_header};
