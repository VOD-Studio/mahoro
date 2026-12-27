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
    pub(crate) fragment_target: u8,
    pub(crate) fragment_min_len: u16,
    pub(crate) fragment_max_len: u16,
    pub(crate) fragment_max_fragments: u8,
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
        hash.update(b" 3.41.0");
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
        let fragment_min_len = fields.fragment_min_len.unwrap_or_else(|| {
            if unlock {
                let mut upper = 64;
                if let Some(max) = fields.fragment_max_len
                    && max > 0
                    && max < upper
                {
                    upper = max;
                }
                generate("tcpFragment.minLen", upper + 1)
            } else {
                0
            }
        });
        let fragment_max_len = fields.fragment_max_len.unwrap_or_else(|| {
            if unlock {
                let upper = (fragment_min_len * 2).clamp(64, 1024);
                fragment_min_len + generate("tcpFragment.maxLen", upper - fragment_min_len + 1)
            } else {
                0
            }
        });
        let fragment_max_fragments = fields.fragment_max_fragments.unwrap_or_else(|| {
            if unlock {
                let v = generate("tcpFragment.maxFragments", 8);
                if v >= 1 { v + 1 } else { v }
            } else {
                0
            }
        });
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
            fragment_target: fields
                .fragment_target
                .unwrap_or_else(|| generate("tcpFragment.target", 2))
                as u8,
            fragment_min_len: fragment_min_len as u16,
            fragment_max_len: fragment_max_len as u16,
            fragment_max_fragments: fragment_max_fragments as u8,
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

        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        for (wire, reason) in [
            (&[0x1a, 2, 0x18, 2][..], "TCPFragment target 2 is invalid"),
            (
                &[0x1a, 3, 0x20, 0x81, 0x08][..],
                "TCPFragment minLen 1025 exceeds maximum value 1024",
            ),
            (
                &[
                    0x1a, 11, 0x28, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
                ][..],
                "TCPFragment maxLen -1 is negative",
            ),
            (
                &[0x1a, 4, 0x20, 40, 0x28, 10][..],
                "TCPFragment minLen 40 is greater than maxLen 10",
            ),
            (
                &[0x1a, 2, 0x30, 1][..],
                "TCPFragment maxFragments 1 must be 0 or at least 2",
            ),
            (
                &[0x1a, 2, 0x30, 17][..],
                "TCPFragment maxFragments 17 exceeds maximum value 16",
            ),
        ] {
            let encoded = STANDARD.encode(wire);
            assert!(
                TrafficPattern::parse(&encoded)
                    .unwrap_err()
                    .ends_with(reason),
                "{encoded}"
            );
        }
    }

    #[test]
    fn tcp_fragment_v341_fields_decode_explicit_and_unlock_defaults() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        // TrafficPattern { seed: 42, tcpFragment: { enable: true, target: FIRST_WRITE(1),
        //   minLen: 12, maxLen: 48, maxFragments: 4 } }
        let wire: &[u8] = &[
            0x08, 42, // seed = 42
            0x1a, 10, // tcpFragment (len 10)
            0x08, 1, // enable = true
            0x18, 1, // target = FIRST_WRITE
            0x20, 12, // minLen = 12
            0x28, 48, // maxLen = 48
            0x30, 4, // maxFragments = 4
        ];
        let explicit = TrafficPattern::parse(&STANDARD.encode(wire)).unwrap();
        assert!(explicit.fragment);
        assert_eq!(explicit.fragment_target, 1);
        assert_eq!(explicit.fragment_min_len, 12);
        assert_eq!(explicit.fragment_max_len, 48);
        assert_eq!(explicit.fragment_max_fragments, 4);

        // Unlocked defaults stay within v3.41.0 implicit bounds.
        let unlocked = TrafficPattern::parse("CCoQAQ==").unwrap();
        assert!(unlocked.fragment_target <= 1);
        assert!(unlocked.fragment_min_len <= 64);
        assert!(unlocked.fragment_max_len >= unlocked.fragment_min_len);
        assert!(unlocked.fragment_max_len <= 1024);
        assert!(
            unlocked.fragment_max_fragments == 0
                || (2..=8).contains(&unlocked.fragment_max_fragments)
        );
    }
}
