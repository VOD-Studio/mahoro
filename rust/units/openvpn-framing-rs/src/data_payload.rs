//! OpenVPN data payload framing after authentication or before encryption.

use std::borrow::Cow;
use std::io;

use zeroize::Zeroizing;

use crate::invalid;

const UNCOMPRESSED: u8 = 0xfa;
const COMPRESSED_LZO: u8 = 0x66;
// An ordinary IPv6 packet has a 40-byte header and a 16-bit payload length.
const MAX_IP_PACKET: usize = u16::MAX as usize + 40;

pub const PING_PACKET: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

#[derive(Debug, PartialEq, Eq)]
pub enum DataPayload {
    Ip(Vec<u8>),
    Ping,
}

pub struct PayloadCodec {
    comp_lzo: bool,
    decoded: Zeroizing<Vec<u8>>,
}

impl PayloadCodec {
    pub fn new(comp_lzo: bool) -> Self {
        Self {
            comp_lzo,
            decoded: Zeroizing::new(Vec::new()),
        }
    }

    pub fn encode<'a>(&self, payload: &'a [u8]) -> Cow<'a, [u8]> {
        if !self.comp_lzo {
            return Cow::Borrowed(payload);
        }
        let mut packet = Vec::with_capacity(1 + payload.len());
        packet.push(UNCOMPRESSED);
        packet.extend_from_slice(payload);
        Cow::Owned(packet)
    }

    /// Decodes payload bytes from an authenticated data packet.
    pub fn decode(&mut self, mut packet: Vec<u8>) -> io::Result<DataPayload> {
        if packet == PING_PACKET {
            return Ok(DataPayload::Ping);
        }
        if !self.comp_lzo || packet.is_empty() {
            return Ok(DataPayload::Ip(packet));
        }
        match packet[0] {
            UNCOMPRESSED => {
                packet.remove(0);
                Ok(DataPayload::Ip(packet))
            }
            COMPRESSED_LZO if packet.len() == 1 => Ok(DataPayload::Ip(Vec::new())),
            COMPRESSED_LZO => {
                self.decoded.resize(MAX_IP_PACKET, 0);
                let length = lzo::decompress_into(&packet[1..], &mut self.decoded)
                    .map_err(|_| invalid("OpenVPN LZO decompression failed"))?;
                Ok(DataPayload::Ip(self.decoded[..length].to_vec()))
            }
            _ => Err(invalid("OpenVPN LZO decompression failed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_a_ping_before_reading_the_compression_header() {
        let mut codec = PayloadCodec::new(true);
        assert_eq!(
            codec.decode(PING_PACKET.to_vec()).unwrap(),
            DataPayload::Ping
        );
        let framed = codec.encode(&PING_PACKET).into_owned();
        assert_eq!(
            codec.decode(framed).unwrap(),
            DataPayload::Ip(PING_PACKET.to_vec())
        );
    }

    #[test]
    fn preserves_empty_packets_and_applies_framing_only_when_enabled() {
        let mut enabled = PayloadCodec::new(true);
        for packet in [vec![], vec![UNCOMPRESSED], vec![COMPRESSED_LZO]] {
            assert_eq!(enabled.decode(packet).unwrap(), DataPayload::Ip(Vec::new()));
        }
        assert_eq!(enabled.encode(b"").as_ref(), &[UNCOMPRESSED]);
        let mut disabled = PayloadCodec::new(false);
        let packet = vec![UNCOMPRESSED, 0x45];
        assert_eq!(disabled.encode(&packet).as_ref(), &packet);
        assert_eq!(
            disabled.decode(packet.clone()).unwrap(),
            DataPayload::Ip(packet)
        );
    }
}
