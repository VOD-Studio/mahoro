//! TUIC client transport (`transport/tuic/`).
//!
//! Congestion controllers are shared with ShadowQUIC, which reuses the reference's
//! `tuic/common.SetCongestionController`; see [`crate::shadowquic::CongestionOptions`].

pub mod pool;
pub mod v5;

/// How UDP packets travel over the QUIC connection (`types.UdpRelayMode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpRelayMode {
    /// Each packet travels on its own unidirectional stream.
    Quic,
    /// Packets travel as QUIC datagrams and are fragmented when too large.
    Native,
}

/// Stream receive window used when `recv-window-conn` is unset (`common.DefaultStreamReceiveWindow`).
pub const DEFAULT_STREAM_RECEIVE_WINDOW: u64 = 15_728_640;
/// Connection receive window used when `recv-window` is unset.
pub const DEFAULT_CONNECTION_RECEIVE_WINDOW: u64 = 67_108_864;
