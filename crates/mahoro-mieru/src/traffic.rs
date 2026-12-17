//! Effective Mieru traffic settings. Omitted fields use the pinned version's
//! deterministic per-host defaults, including for an omitted profile.

mod fields;
mod wire;
pub(crate) use wire::padding_bit;
pub(crate) const MAX_PACKET_PAYLOAD: usize = wire::MTU - wire::UDP_OVERHEAD;

use std::sync::LazyLock;

use fields::Fields;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficPattern {
    pub(crate) fragment: bool,
    pub(crate) max_sleep_ms: u8,
    pub(crate) nonce_type: i32,
    pub(crate) apply_all_udp: bool,
    pub(crate) nonce_min: u8,
    pub(crate) nonce_max: u8,
    pub(crate) custom_prefixes: Vec<Vec<u8>>,
    pub(crate) middle_padding: u8,
    pub(crate) end_padding: u8,
    pub(crate) mode: u8,
    pub(crate) rotation: u8,
}

fn fixed(hint: &[u8], versioned: bool) -> u32 {
    let mut hash = Sha256::new();
    hash.update(hint);
    if versioned {
        hash.update(b" 3.39.0");
    }
    let bytes = hash.finalize();
    u32::from_be_bytes([bytes[0] & 0x7f, bytes[1], bytes[2], bytes[3]])
}

static HOST: LazyLock<u32> = LazyLock::new(|| {
    #[cfg(unix)]
    let hostname = nix::unistd::gethostname().unwrap_or_default();
    #[cfg(not(unix))]
    let hostname = std::env::var_os("COMPUTERNAME").unwrap_or_default();
    fixed(hostname.as_encoded_bytes(), true)
});

impl Default for TrafficPattern {
    fn default() -> Self {
        Self::effective(Fields::default(), Vec::new())
    }
}

impl TrafficPattern {
    pub fn parse(encoded: &str) -> Result<Self, String> {
        let fields = Fields::parse(encoded)
            .map_err(|error| format!("failed to decode traffic pattern {encoded:?}: {error}"))?;
        let prefixes = fields
            .validate()
            .map_err(|error| format!("invalid traffic pattern {encoded:?}: {error}"))?;
        Ok(Self::effective(fields, prefixes))
    }

    fn effective(fields: Fields, custom_prefixes: Vec<Vec<u8>>) -> Self {
        let seed = fields
            .seed
            .unwrap_or_else(|| (*HOST % i32::MAX as u32) as i32);
        let generate = |name: &str, bound: i32| {
            fixed(format!("{seed}:{name}").as_bytes(), false) as i32 % bound
        };
        let unlock = fields.unlock_all;
        let nonce_min = fields.min_nonce.unwrap_or_else(|| {
            if unlock {
                generate("nonce.minLen", 13)
            } else {
                generate("nonce.minLen", 7) + 6
            }
        });
        let nonce_max = fields
            .max_nonce
            .unwrap_or_else(|| nonce_min + generate("nonce.maxLen", 13 - nonce_min));
        Self {
            fragment: fields
                .fragment
                .unwrap_or_else(|| unlock && generate("tcpFragment.enable", 2) == 1),
            max_sleep_ms: fields.sleep_ms.unwrap_or_else(|| {
                if unlock {
                    generate("tcpFragment.maxSleepMs", 100) + 1
                } else {
                    0
                }
            }) as u8,
            nonce_type: fields.nonce.unwrap_or_else(|| {
                if unlock {
                    generate("nonce.type", 3)
                } else {
                    generate("nonce.type", 2) + 1
                }
            }),
            apply_all_udp: fields
                .apply_all
                .unwrap_or_else(|| generate("nonce.applyToAllUDPPacket", 2) == 1),
            nonce_min: nonce_min as u8,
            nonce_max: nonce_max as u8,
            custom_prefixes,
            middle_padding: fields
                .middle
                .unwrap_or_else(|| (generate("padding.maxMiddlePaddingLen", 256) - 128).max(0))
                as u8,
            end_padding: fields.end.unwrap_or_else(|| {
                if unlock {
                    generate("padding.maxEndPaddingLen", 256)
                } else {
                    255
                }
            }) as u8,
            mode: fields.mode.unwrap_or_else(|| {
                if unlock {
                    generate("lowEntropy.mode", 5)
                } else {
                    0
                }
            }) as u8,
            rotation: fields.rotation.unwrap_or_else(|| {
                let index = generate("lowEntropy.maskRotation", 31);
                if index <= 15 {
                    index
                } else {
                    (index - 15) * 16
                }
            }) as u8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_settings_match_pinned_go_for_explicit_implicit_and_unlocked_fields() {
        let cases = include_str!("../go-traffic.txt");
        assert_eq!(cases.lines().count(), 28);
        for line in cases.lines() {
            let (text, expected) = line.split_once(' ').unwrap();
            let p = TrafficPattern::parse(text).unwrap();
            let actual = format!(
                "{} {} {} {} {} {} {} {} {} {}",
                p.fragment,
                p.max_sleep_ms,
                p.nonce_type,
                p.apply_all_udp,
                p.nonce_min,
                p.nonce_max,
                p.middle_padding,
                p.end_padding,
                p.mode,
                p.rotation
            );
            assert_eq!(actual, expected, "{text}");
            if p.nonce_type == 3 {
                assert_eq!(p.custom_prefixes, [vec![0xfa, 0xb3], vec![0, 1, 2]]);
            }
        }
    }

    #[test]
    fn fields_preserve_explicit_zeros_wrong_wire_types_and_decode_errors() {
        assert_eq!(
            TrafficPattern::parse("CgA=").unwrap(),
            TrafficPattern::default()
        );
        assert_eq!(
            TrafficPattern::parse("Cg\r\nA=").unwrap(),
            TrafficPattern::default()
        );
        for (input, reason) in [
            ("ab\n!", "illegal base64 data at input byte 3"),
            ("////", "cannot parse invalid wire-format data"),
            ("IgMqAf8=", "string field contains invalid UTF-8"),
            (
                "GgIQZQ==",
                "TCPFragment maxSleepMs 101 exceeds maximum value 100",
            ),
            ("IgQqAmoz", "encoding/hex: invalid byte: U+006A 'j'"),
            ("MgIIBQ==", "LowEntropyPattern mode 5 is invalid"),
        ] {
            assert!(
                TrafficPattern::parse(input).unwrap_err().ends_with(reason),
                "{input}"
            );
        }
    }
}
