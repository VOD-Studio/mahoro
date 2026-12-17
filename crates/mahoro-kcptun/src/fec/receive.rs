use std::io;

use super::autotune::AutoTune;
use super::{GroupCodec, MAX_SHARDS, Packet, Recovered, Shard, invalid_group};

const GROUP_LOOKBACK: i32 = 3;

/// Tracks recently received, aligned FEC groups at a configured shard ratio.
pub struct Receiver {
    codec: GroupCodec,
    groups: Vec<TrackedGroup>,
    newest: u32,
    autotune: Option<Box<AutoTune>>,
}

struct TrackedGroup {
    sequence: u32,
    packets: Vec<Option<Vec<u8>>>,
    present: usize,
}

impl Receiver {
    pub fn new(data_shards: usize, parity_shards: usize) -> io::Result<Self> {
        Ok(Self {
            codec: GroupCodec::new(data_shards, parity_shards)?,
            groups: Vec::with_capacity(GROUP_LOOKBACK as usize + 1),
            newest: 0,
            autotune: None,
        })
    }

    /// Begin observing the peer's shard ratio. Call this before receiving packets.
    pub fn enable_ratio_detection(&mut self) {
        self.autotune.get_or_insert_with(Default::default);
    }

    /// Number of incomplete groups retained for later arrivals.
    pub fn pending_groups(&self) -> usize {
        self.groups.len()
    }

    /// Deliver an original data datagram immediately and return newly recovered datagrams.
    pub fn input<'a>(
        &mut self,
        wire: &'a [u8],
        original: impl FnOnce(&'a [u8]),
    ) -> io::Result<Vec<Recovered>> {
        let packet = Packet::decode(wire).ok_or_else(invalid_group)?;
        if let Shard::Data(datagram) = packet.shard {
            original(datagram);
        }

        let slot = (packet.sequence % self.codec.shards) as usize;
        let data_shards = self.codec.code.data_shard_count();
        let data = matches!(packet.shard, Shard::Data(_));
        let aligned = (slot < data_shards) == data;
        let in_range = packet.sequence < self.codec.sequence_limit;
        if let Some(tune) = &mut self.autotune {
            tune.sample(packet.sequence, data);
            tune.seeking |= in_range && !aligned;
            if in_range && tune.seeking {
                if let Some((data, parity)) = tune.ratio()
                    && data + parity < MAX_SHARDS
                    && (data != data_shards || data + parity != self.codec.shards as usize)
                {
                    let newest_group = self.newest / self.codec.shards;
                    self.codec = GroupCodec::new(data, parity)?;
                    self.newest = newest_group.wrapping_mul(self.codec.shards);
                    self.groups.clear();
                    tune.seeking = false;
                }
                // The pinned receiver resumes buffering with the next packet.
                return Ok(Vec::new());
            }
        }
        if !in_range || !aligned {
            return Ok(Vec::new());
        }
        let sequence = packet.sequence - slot as u32;
        let index = match self
            .groups
            .iter()
            .position(|group| group.sequence == sequence)
        {
            Some(index) => index,
            None => {
                self.groups.push(TrackedGroup {
                    sequence,
                    packets: vec![None; self.codec.shards as usize],
                    present: 0,
                });
                self.groups.len() - 1
            }
        };
        let group = &mut self.groups[index];
        if group.packets[slot].is_some() {
            return Ok(Vec::new());
        }
        group.packets[slot] = Some(wire.to_vec());
        group.present += 1;
        let complete = (group.present == data_shards).then(|| self.groups.swap_remove(index));

        if sequence_distance(sequence, self.newest) > 0 {
            self.newest = sequence;
        }
        let horizon = GROUP_LOOKBACK * self.codec.shards as i32;
        self.groups.retain(|group| {
            (0..=horizon).contains(&sequence_distance(self.newest, group.sequence))
        });

        if let Some(group) = complete {
            let packets: Vec<_> = group.packets.iter().filter_map(Option::as_deref).collect();
            return self.codec.recover(&packets);
        }
        Ok(Vec::new())
    }
}

fn sequence_distance(later: u32, earlier: u32) -> i32 {
    later.wrapping_sub(earlier) as i32
}
