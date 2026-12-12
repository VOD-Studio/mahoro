//! The two Kcptun plaintext UDP packet formats, without FEC.

use std::io;

const NONCE_LEN: usize = 16;
const CRC_LEN: usize = 4;
const NONE_OVERHEAD: usize = NONCE_LEN + CRC_LEN;
const MAX_UDP_MTU: u16 = 1500;
const MIN_KCP_MTU: u16 = 50;

/// The reference's `crypt` modes that carry a plaintext KCP datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlaintextEnvelope {
    /// Pass through the KCP datagram.
    Null,
    /// Prefix the KCP datagram with a random nonce and an IEEE CRC32 checksum.
    None,
}

impl PlaintextEnvelope {
    pub fn from_crypt(crypt: &str) -> Option<Self> {
        match crypt {
            "null" => Some(Self::Null),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    pub fn overhead(self) -> usize {
        match self {
            Self::Null => 0,
            Self::None => NONE_OVERHEAD,
        }
    }

    /// Calculate the MTU passed to the standard KCP session from a UDP payload MTU.
    pub fn kcp_mtu(self, udp_mtu: u16) -> Option<u16> {
        let mtu = udp_mtu
            .min(MAX_UDP_MTU)
            .checked_sub(self.overhead() as u16)?;
        (mtu >= MIN_KCP_MTU).then_some(mtu)
    }

    /// Append one UDP payload. `none` generates a fresh nonce for every packet.
    pub fn encode(self, datagram: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
        if self == Self::None {
            let mut nonce = [0; NONCE_LEN];
            getrandom::fill(&mut nonce).map_err(io::Error::other)?;
            output.extend_from_slice(&nonce);
            output.extend_from_slice(&crc32fast::hash(datagram).to_le_bytes());
        }
        output.extend_from_slice(datagram);
        Ok(())
    }

    /// Recover the borrowed KCP datagram after the optional checksum check.
    pub fn decode(self, packet: &[u8]) -> Option<&[u8]> {
        match self {
            Self::Null => Some(packet),
            Self::None => {
                let (_, remainder) = packet.split_first_chunk::<NONCE_LEN>()?;
                let (checksum, datagram) = remainder.split_first_chunk::<CRC_LEN>()?;
                (u32::from_le_bytes(*checksum) == crc32fast::hash(datagram)).then_some(datagram)
            }
        }
    }
}
