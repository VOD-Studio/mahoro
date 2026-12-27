use std::io;
use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::{HOST, TrafficPattern, fixed};
use crate::low_entropy::Encoding;
use crate::tcp_carrier::NONCE_LEN;

const COMMON: &[u8; 64] = b"CCOzB3KKr9NDAgVnJcCn9ib37T1JH6vRSVx8YaNnXbfo6yFU1EHPy2r3D5LM1Qi4";
pub(crate) const MTU: usize = 1400;
pub(crate) const UDP_OVERHEAD: usize = 88;
const TCP_OVERHEAD: usize = 64;

/// The fixed 16-byte nonce prefix also feeds user discovery. Apply all prefix
/// settings before computing the hint, never to the bytes reserved for it.
impl TrafficPattern {
    pub(crate) fn rewrite_nonce(&self, nonce: &mut [u8; NONCE_LEN]) {
        match self.nonce_type {
            1 | 2 => {
                let len = rand::random_range(self.nonce_min.min(self.nonce_max)..=self.nonce_max);
                for byte in &mut nonce[..usize::from(len)] {
                    *byte = if self.nonce_type == 2 {
                        COMMON[usize::from(*byte & 0x3f)]
                    } else {
                        rand::random_range(0x20..=0x7e)
                    };
                }
            }
            3 if !self.custom_prefixes.is_empty() => {
                let prefix =
                    &self.custom_prefixes[rand::random_range(0..self.custom_prefixes.len())];
                nonce[..prefix.len()].copy_from_slice(prefix);
            }
            _ => {}
        }
    }

    pub(crate) fn encoding(&self) -> io::Result<Option<Encoding>> {
        if self.mode == 0 {
            return Ok(None);
        }
        let mut mask = 0_u32;
        let mut positions: [u8; 32] = std::array::from_fn(|index| index as u8);
        for i in 0..4 * (3 + usize::from(self.mode)) {
            positions.swap(i, rand::random_range(i..32));
            mask |= 1 << positions[i];
        }
        Encoding::new(self.mode, self.rotation, mask).map(Some)
    }

    pub(crate) fn max_payload(&self, udp: bool) -> usize {
        let limit = if udp {
            MTU - UDP_OVERHEAD
        } else {
            u16::MAX as usize
        };
        let size = if self.mode == 0 {
            limit
        } else {
            limit / 8 * (3 + usize::from(self.mode))
        };
        size.min(32 * 1024)
    }

    pub(crate) fn padding(
        &self,
        user: &str,
        payload: usize,
        control: bool,
        udp: bool,
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let capacity = if udp {
            MTU.saturating_sub(UDP_OVERHEAD + payload)
        } else {
            usize::MAX
        };
        let prefix = if control {
            Vec::new()
        } else {
            random_padding(0, usize::from(self.middle_padding).min(capacity))?
        };
        let end = (capacity - prefix.len()).min(usize::from(self.end_padding));
        let suffix = if !control {
            random_padding(0, end)?
        } else if fixed(user.as_bytes(), true).is_multiple_of(2) {
            random_padding((24 + *HOST as usize % 17).min(end), end)?
        } else {
            let overhead = if udp { UDP_OVERHEAD } else { TCP_OVERHEAD };
            balanced_padding(overhead + payload, end)?
        };
        Ok((prefix, suffix))
    }

    /// Writes an encrypted TCP segment with v3.41.0 TCP fragmentation when enabled.
    pub(crate) async fn write_segment(
        &self,
        out: &mut (impl AsyncWrite + Unpin),
        mut bytes: &[u8],
        is_session: bool,
        first_write: bool,
    ) -> io::Result<()> {
        if !self.should_fragment_write(is_session, first_write)
            || bytes.len() <= 1
            || self.fragment_max_fragments == 1
        {
            return out.write_all(bytes).await;
        }
        let max_fragments = if self.fragment_max_fragments == 0 || self.fragment_max_fragments > 16
        {
            16
        } else {
            usize::from(self.fragment_max_fragments)
        };
        let (min_len, max_len) = tcp_fragment_bounds(
            bytes.len(),
            usize::from(self.fragment_min_len),
            usize::from(self.fragment_max_len),
        );
        let max_sleep_ms = self.max_sleep_ms.min(100);
        for frag_idx in 0.. {
            if bytes.is_empty() {
                break;
            }
            let len = if frag_idx + 1 >= max_fragments {
                bytes.len()
            } else {
                rand::random_range(min_len..=max_len).min(bytes.len())
            };
            out.write_all(&bytes[..len]).await?;
            bytes = &bytes[len..];
            if !bytes.is_empty() && max_sleep_ms > 0 {
                let ms = rand::random_range(1..=max_sleep_ms);
                tokio::time::sleep(Duration::from_millis(u64::from(ms))).await;
            }
        }
        Ok(())
    }

    fn should_fragment_write(&self, is_session: bool, first_write: bool) -> bool {
        if !self.fragment {
            return false;
        }
        match self.fragment_target {
            1 => first_write,
            _ => is_session,
        }
    }
}

fn tcp_fragment_bounds(total_len: usize, cfg_min: usize, cfg_max: usize) -> (usize, usize) {
    let auto_min = total_len.isqrt() + 1;
    match (cfg_min, cfg_max) {
        (0, 0) => (auto_min, auto_min.max(total_len / 2)),
        (0, max) => (auto_min.min((max / 2).max(1)), max),
        (min, 0) => (min, min.max(total_len / 2)),
        (min, max) => (min, min.max(max)),
    }
}

pub(crate) fn padding_bit() -> bool {
    !(*HOST).is_multiple_of(2)
}

fn skewed_length(min: usize, max: usize) -> usize {
    let draw = rand::random::<f64>();
    min + (rand::random_range(0..=max - min + 1) as f64 * (draw * draw * draw).sqrt()) as usize
}

fn random_padding(printable: usize, max: usize) -> io::Result<Vec<u8>> {
    let len = skewed_length(printable, max);
    let mut padding = vec![0; len];
    getrandom::fill(&mut padding).map_err(|e| io::Error::other(e.to_string()))?;
    if printable != 0 {
        let start = rand::random_range(0..(len - printable).max(1));
        for byte in &mut padding[start..start + printable] {
            *byte = rand::random_range(0x20..=0x7e);
        }
    }
    Ok(padding)
}

// Match the pinned 0.325 target for the minority bit. The sample represents
// independent random bytes of the same length as the encrypted control.
fn balanced_padding(encrypted: usize, max: usize) -> io::Result<Vec<u8>> {
    let mut sample = vec![0; encrypted];
    getrandom::fill(&mut sample).map_err(|e| io::Error::other(e.to_string()))?;
    let ones: usize = sample.iter().map(|b| b.count_ones() as usize).sum();
    let zeros = encrypted * 8 - ones;
    let minority = ones.min(zeros);
    let required = ((minority as f64 / 0.325 - (encrypted * 8) as f64) as usize).div_ceil(8);
    let len = skewed_length(required.min(max), max);
    let flip = (((encrypted + len) as f64 * 8.0 * 0.325) as usize)
        .saturating_sub(minority)
        .min(len * 8);
    let mut padding = vec![if ones < zeros { 0 } else { 255 }; len];
    for _ in 0..flip {
        let bit = rand::random_range(0..len * 8);
        if ones < zeros {
            padding[bit / 8] |= 1 << (bit % 8);
        } else {
            padding[bit / 8] &= !(1 << (bit % 8));
        }
    }
    Ok(padding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp_carrier;
    use crate::tcp_metadata::{DataDirection, SegmentKind, TcpMetadata};

    #[test]
    fn profiled_records_authenticate_after_fragmentation_and_nonce_rewrite() {
        let username = "fixture";
        let mut profile = TrafficPattern {
            nonce_type: 3,
            custom_prefixes: vec![b"fixed-prefix".to_vec()],
            middle_padding: 9,
            end_padding: 6,
            rotation: 240,
            ..TrafficPattern::default()
        };
        let minute = 30_000_000;
        for mode in 0..=4 {
            profile.mode = mode;
            let (mut reader, mut writer) =
                tcp_carrier::client(username, b"fixture-password", minute).unwrap();
            let keys = tcp_carrier::ServerKeys::new(username, b"fixture-password", minute).unwrap();
            for (sequence, size) in [15, profile.max_payload(false)].into_iter().enumerate() {
                let metadata = TcpMetadata {
                    minute,
                    session_id: 17,
                    sequence: sequence as u32,
                    payload_len: size as u16,
                    suffix_padding: 0,
                    kind: SegmentKind::Data {
                        direction: DataDirection::ClientToServer,
                        acknowledged_before: 0,
                        receive_window: 4096,
                        fragment: 0,
                        prefix_padding: 0,
                    },
                };
                let payload = vec![42; size];
                let mut wire = Vec::new();
                writer
                    .append_profiled(&mut wire, metadata, &payload, &profile, true)
                    .unwrap();
                if sequence == 0 {
                    assert!(wire.starts_with(b"fixed-prefix"));
                    assert!(keys.matches_hint(&wire));
                }
                assert!(
                    reader
                        .decode(&wire[..wire.len() - 1], minute)
                        .unwrap()
                        .is_none()
                );
                let record = reader.decode(&wire, minute).unwrap().unwrap();
                assert_eq!(record.payload, payload);
                assert_eq!(record.consumed, wire.len());
                assert_eq!(record.low_entropy, mode != 0);
                assert!(record.metadata.prefix_padding() <= 9);
                assert!(record.metadata.suffix_padding <= 6);
            }
        }
    }

    #[test]
    fn datagram_padding_and_chunk_sizes_fit_the_mtu() {
        for mode in 0..=4 {
            let profile = TrafficPattern {
                mode,
                ..TrafficPattern::default()
            };
            let max = profile.max_payload(true);
            let encoding = profile.encoding().unwrap();
            for len in [0, 1, max - 7, max] {
                let wire_len = encoding.map_or(len, |e| usize::from(e.wire_len(len).unwrap()));
                let (a, b) = profile.padding("peer", wire_len, false, true).unwrap();
                assert!(UDP_OVERHEAD + wire_len + a.len() + b.len() <= MTU);
            }
        }
    }

    #[test]
    fn tcp_fragment_bounds_and_targets_match_v341_rules() {
        assert_eq!(tcp_fragment_bounds(100, 0, 0), (11, 50));
        assert_eq!(tcp_fragment_bounds(100, 0, 10), (5, 10));
        assert_eq!(tcp_fragment_bounds(100, 0, 1), (1, 1));
        assert_eq!(tcp_fragment_bounds(100, 20, 0), (20, 50));
        assert_eq!(tcp_fragment_bounds(100, 60, 0), (60, 60));
        assert_eq!(tcp_fragment_bounds(100, 12, 32), (12, 32));

        let session_target = TrafficPattern {
            fragment: true,
            fragment_target: 0,
            ..TrafficPattern::default()
        };
        assert!(session_target.should_fragment_write(true, false));
        assert!(!session_target.should_fragment_write(false, true));

        let first_write_target = TrafficPattern {
            fragment: true,
            fragment_target: 1,
            ..TrafficPattern::default()
        };
        assert!(first_write_target.should_fragment_write(false, true));
        assert!(!first_write_target.should_fragment_write(true, false));
    }
}
