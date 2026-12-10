//! TUIC client and server transport (`transport/tuic/`).
//!
//! Congestion controllers are shared with ShadowQUIC, which reuses the reference's
//! `tuic/common.SetCongestionController`; see [`crate::shadowquic::CongestionOptions`].

#[cfg(test)]
mod go_peer;
pub mod pool;
pub mod server;
pub mod types;
pub mod v4;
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

/// A field Go's `io.ReadFull` could not fill: it had no bytes at all (`EOF`) or only some
/// (`unexpected EOF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Short {
    Eof,
    UnexpectedEof,
}

/// Reads command fields with Go's `io.ReadFull` error split.
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pub(crate) position: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    pub(crate) fn byte(&mut self) -> Result<u8, Short> {
        Ok(self.exact(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Short> {
        let bytes = self.exact(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, Short> {
        let bytes = self.exact(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(crate) fn exact(&mut self, len: usize) -> Result<&'a [u8], Short> {
        let rest = &self.data[self.position..];
        if len == 0 {
            return Ok(&[]);
        }
        if rest.is_empty() {
            return Err(Short::Eof);
        }
        if rest.len() < len {
            return Err(Short::UnexpectedEof);
        }
        self.position += len;
        Ok(&rest[..len])
    }
}
