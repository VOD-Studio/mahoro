//! Optional mKCP wire prefixes.

use bytes::BufMut;

pub(super) enum Header {
    None,
    Srtp(u16),
    Utp(u16),
    Wechat(u32),
    Dtls {
        epoch: u16,
        sequence: u32,
        length: u16,
    },
    Wireguard,
}

impl Header {
    pub(super) fn new(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "srtp" => Self::Srtp(rand::random()),
            "utp" => Self::Utp(rand::random()),
            "wechat-video" | "wechat" => Self::Wechat(u32::from(rand::random::<u16>())),
            "dtls" => Self::Dtls {
                epoch: rand::random(),
                sequence: 0,
                length: 17,
            },
            "wireguard" => Self::Wireguard,
            _ => Self::None,
        }
    }

    pub(super) const fn len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Srtp(_) | Self::Utp(_) | Self::Wireguard => 4,
            Self::Wechat(_) | Self::Dtls { .. } => 13,
        }
    }

    pub(super) fn write(&mut self, output: &mut Vec<u8>) {
        match self {
            Self::None => {}
            Self::Srtp(sequence) => {
                *sequence = sequence.wrapping_add(1);
                output.put_u16(0xb5e8);
                output.put_u16(*sequence);
            }
            Self::Utp(id) => {
                output.put_u16(*id);
                output.extend_from_slice(&[1, 0]);
            }
            Self::Wechat(sequence) => {
                *sequence = sequence.wrapping_add(1);
                output.extend_from_slice(&[0xa1, 0x08]);
                output.put_u32(*sequence);
                output.extend_from_slice(&[0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Self::Dtls {
                epoch,
                sequence,
                length,
            } => {
                output.extend_from_slice(&[23, 254, 253]);
                output.put_u16(*epoch);
                output.put_u16(0);
                output.put_u32(*sequence);
                output.put_u16(*length);
                *sequence = sequence.wrapping_add(1);
                *length += 17;
                if *length > 100 {
                    *length -= 50;
                }
            }
            Self::Wireguard => output.extend_from_slice(&[4, 0, 0, 0]),
        }
    }
}
