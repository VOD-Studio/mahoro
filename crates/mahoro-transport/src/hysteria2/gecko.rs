use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use super::salamander::{SALT_LEN, Salamander};
use crate::hysteria::udp::PacketBatch;

const FRAGMENT_FLAG: u8 = 0x80;
const HEADER_LEN: usize = 5;
const MIN_FRAGMENTS: usize = 2;
pub(crate) const MAX_FRAGMENTS: usize = 8;
const MAX_ON_WIRE: usize = 2048;
const REASSEMBLY_TTL: Duration = Duration::from_secs(8);
const MAX_REASSEMBLY: usize = 4096;
const MAX_PER_SOURCE: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GeckoPacketSize {
    min: usize,
    max: usize,
}

impl GeckoPacketSize {
    pub fn new(min: i64, max: i64) -> Result<Self, String> {
        let min = if min == 0 { 512 } else { min };
        let max = if max == 0 { 1200 } else { max };
        if min <= 0 || min > max || max > MAX_ON_WIRE as i64 {
            return Err("gecko: invalid packet size range".to_owned());
        }
        Ok(Self {
            min: min as usize,
            max: max as usize,
        })
    }
}

pub(crate) struct Gecko {
    salamander: Salamander,
    size: GeckoPacketSize,
    message_id: AtomicU8,
    reassembly: Mutex<Reassembly>,
}

impl Gecko {
    pub(crate) fn new(password: &[u8], size: GeckoPacketSize) -> Self {
        Self {
            salamander: Salamander::new(password),
            size,
            message_id: AtomicU8::new(0),
            reassembly: Mutex::new(Reassembly::new(Instant::now())),
        }
    }

    pub(crate) fn encode(&self, payload: &[u8], batch: &mut PacketBatch) {
        let Some(&first) = payload.first() else {
            return;
        };
        if first & FRAGMENT_FLAG == 0 {
            let wire = batch.add(payload.len() + SALT_LEN);
            self.salamander.encode(payload, wire);
            return;
        }

        let count = rand::random_range(MIN_FRAGMENTS..=MAX_FRAGMENTS);
        let id = self
            .message_id
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let chunk_size = payload.len() / count;
        for index in 0..count {
            let start = index * chunk_size;
            let end = if index + 1 == count {
                payload.len()
            } else {
                start + chunk_size
            };
            let fragment = &payload[start..end];
            let base = SALT_LEN + HEADER_LEN + fragment.len();
            let lower = self.size.min.max(base);
            let len = if lower <= self.size.max {
                rand::random_range(lower..=self.size.max)
            } else {
                base
            };
            let pad_len = len - base;
            let wire = batch.add(len);
            let frame = &mut wire[SALT_LEN..];
            frame[0] = FRAGMENT_FLAG;
            frame[1] = id;
            frame[2] = ((index as u8) << 4) | count as u8;
            frame[3..HEADER_LEN].copy_from_slice(&(pad_len as u16).to_be_bytes());
            rand::fill(&mut frame[HEADER_LEN..HEADER_LEN + pad_len]);
            frame[HEADER_LEN + pad_len..].copy_from_slice(fragment);
            self.salamander.encode_in_place(wire);
        }
    }

    pub(crate) fn decode(
        &self,
        wire: &mut [u8],
        source: SocketAddr,
        output: &mut [u8],
    ) -> Option<usize> {
        let frame = self.salamander.decode_in_place(wire);
        if frame.first()? & FRAGMENT_FLAG == 0 {
            output.get_mut(..frame.len())?.copy_from_slice(frame);
            return Some(frame.len());
        }
        let &[_, id, counts, pad_hi, pad_lo] = frame.first_chunk::<HEADER_LEN>()?;
        let index = usize::from(counts >> 4);
        let count = usize::from(counts & 0x0f);
        if !(MIN_FRAGMENTS..=MAX_FRAGMENTS).contains(&count) || index >= count {
            return None;
        }
        let start = HEADER_LEN + usize::from(u16::from_be_bytes([pad_hi, pad_lo]));
        let fragment = frame.get(start..)?;
        self.reassembly
            .lock()
            .expect("Gecko reassembly lock")
            .accept((source, id), index, count, fragment, output, Instant::now())
    }
}

type FragmentId = (SocketAddr, u8);

struct Reassembly {
    entries: HashMap<FragmentId, Entry>,
    per_source: HashMap<SocketAddr, usize>,
    last_sweep: Instant,
}

struct Entry {
    deadline: Instant,
    fragments: Vec<Option<Vec<u8>>>,
    remaining: usize,
    len: usize,
}

impl Reassembly {
    fn new(now: Instant) -> Self {
        Self {
            entries: HashMap::new(),
            per_source: HashMap::new(),
            last_sweep: now,
        }
    }

    fn accept(
        &mut self,
        key: FragmentId,
        index: usize,
        count: usize,
        fragment: &[u8],
        output: &mut [u8],
        now: Instant,
    ) -> Option<usize> {
        if now.duration_since(self.last_sweep) >= REASSEMBLY_TTL / 2 {
            // Keep the source counters in step with entries removed by the sweep.
            self.entries.retain(|(source, _), entry| {
                if now > entry.deadline {
                    decrement(&mut self.per_source, source);
                    false
                } else {
                    true
                }
            });
            self.last_sweep = now;
        }
        if fragment.len() > output.len() {
            return None;
        }
        if !self.entries.contains_key(&key) {
            if self.per_source.get(&key.0).copied().unwrap_or_default() >= MAX_PER_SOURCE {
                return None;
            }
            if self.entries.len() >= MAX_REASSEMBLY
                && let Some((&oldest, _)) =
                    self.entries.iter().min_by_key(|(_, entry)| entry.deadline)
            {
                self.remove(oldest);
            }
            self.entries.insert(
                key,
                Entry {
                    deadline: now + REASSEMBLY_TTL,
                    fragments: vec![None; count],
                    remaining: count,
                    len: 0,
                },
            );
            *self.per_source.entry(key.0).or_default() += 1;
        }
        let entry = self.entries.get_mut(&key)?;
        if entry.fragments.len() != count
            || entry.fragments[index].is_some()
            || entry.len + fragment.len() > output.len()
        {
            return None;
        }
        entry.fragments[index] = Some(fragment.to_vec());
        entry.remaining -= 1;
        entry.len += fragment.len();
        if entry.remaining != 0 {
            return None;
        }

        let entry = self.remove(key)?;
        let mut offset = 0;
        for fragment in entry.fragments.into_iter().flatten() {
            output[offset..offset + fragment.len()].copy_from_slice(&fragment);
            offset += fragment.len();
        }
        (offset > 0).then_some(offset)
    }

    fn remove(&mut self, key: FragmentId) -> Option<Entry> {
        let entry = self.entries.remove(&key)?;
        decrement(&mut self.per_source, &key.0);
        Some(entry)
    }
}

fn decrement(per_source: &mut HashMap<SocketAddr, usize>, source: &SocketAddr) {
    let count = per_source.get_mut(source).expect("Gecko source entry");
    *count -= 1;
    if *count == 0 {
        per_source.remove(source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_long_headers_and_preserves_short_headers() {
        let size = GeckoPacketSize::new(740, 740).unwrap();
        let codec = Gecko::new(b"fixture", size);
        let source = "127.0.0.1:1234".parse().unwrap();
        let mut payload = vec![0x11; 1200];
        payload[0] = 0xc0;
        let mut batch = PacketBatch::default();
        codec.encode(&payload, &mut batch);
        let mut fragments = Vec::new();
        while let Some(wire) = batch.current() {
            assert_eq!(wire.len(), 740);
            fragments.push(batch.take_current());
        }
        assert!((MIN_FRAGMENTS..=MAX_FRAGMENTS).contains(&fragments.len()));
        let mut output = vec![0; payload.len()];
        let duplicate = &mut fragments.last().unwrap().clone();
        assert_eq!(codec.decode(duplicate, source, &mut output), None);
        for (index, wire) in fragments.iter_mut().enumerate().rev() {
            assert_eq!(
                codec.decode(wire, source, &mut output),
                (index == 0).then_some(payload.len())
            );
        }
        assert_eq!(payload, output);

        let mut batch = PacketBatch::default();
        payload[0] = 0x40;
        codec.encode(&payload, &mut batch);
        let mut wire = batch.take_current();
        assert!(batch.current().is_none());
        assert_eq!(wire.len(), SALT_LEN + payload.len());
        assert_eq!(
            codec.decode(&mut wire, source, &mut output),
            Some(payload.len())
        );
        assert_eq!(payload, output);
    }

    #[test]
    fn isolates_sources_and_expires_incomplete_messages() {
        let start = Instant::now();
        let sources = [
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:1235".parse().unwrap(),
        ];
        let mut state = Reassembly::new(start);
        let mut output = [0; 32];
        for id in 0..MAX_PER_SOURCE as u8 {
            assert_eq!(
                state.accept((sources[0], id), 1, 2, b"last", &mut output, start),
                None
            );
        }
        let overflow = (sources[0], MAX_PER_SOURCE as u8);
        assert_eq!(
            state.accept(overflow, 0, 2, b"unused", &mut output, start),
            None
        );
        assert!(!state.entries.contains_key(&overflow));
        assert_eq!(
            state.accept((sources[1], 0), 0, 2, b"other", &mut output, start),
            None
        );
        assert_eq!(
            state.accept((sources[0], 0), 0, 3, b"ignored", &mut output, start),
            None
        );
        assert_eq!(
            state.accept((sources[0], 0), 0, 2, b"first", &mut output, start),
            Some(9)
        );
        assert_eq!(&output[..9], b"firstlast");
        assert_eq!(
            state.accept((sources[1], 0), 1, 2, b"peer", &mut output, start),
            Some(9)
        );
        assert_eq!(&output[..9], b"otherpeer");

        let after_expiry = start + REASSEMBLY_TTL + Duration::from_secs(1);
        assert_eq!(
            state.accept(overflow, 0, 2, b"fresh", &mut output, after_expiry),
            None
        );
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.per_source.get(&sources[0]), Some(&1));
    }
}
