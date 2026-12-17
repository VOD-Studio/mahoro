use std::cmp::Reverse;
use std::collections::BinaryHeap;

// A 256-shard group plus a sample on each side for its edges.
const SAMPLE_LIMIT: usize = 258;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Sample {
    position: i64,
    sequence: u32,
    data: bool,
}

#[derive(Default)]
pub(super) struct AutoTune {
    samples: BinaryHeap<Reverse<Sample>>,
    newest: Option<Sample>,
    pub(super) seeking: bool,
}

impl AutoTune {
    pub(super) fn sample(&mut self, sequence: u32, data: bool) {
        // Unwrap around the newest sample so the heap has a total order.
        let position = self.newest.map_or(0, |newest| {
            newest.position + i64::from(sequence.wrapping_sub(newest.sequence) as i32)
        });
        let sample = Sample {
            position,
            sequence,
            data,
        };
        if self.newest.is_none_or(|newest| position > newest.position) {
            self.newest = Some(sample);
        }
        self.samples.push(Reverse(sample));
        if self.samples.len() > SAMPLE_LIMIT {
            self.samples.pop();
        }
    }

    pub(super) fn ratio(&self) -> Option<(usize, usize)> {
        let mut sorted: Vec<_> = self.samples.iter().map(|sample| sample.0).collect();
        sorted.sort_unstable();
        let mut data = None;
        let mut parity = None;
        let mut left_edge = false;
        let mut run = 1;
        for pair in sorted.windows(2) {
            let previous = pair[0];
            let next = pair[1];
            if previous.sequence.wrapping_add(1) != next.sequence {
                return None;
            }
            if previous.data == next.data {
                run += 1;
                continue;
            }
            if left_edge {
                if previous.data {
                    data.get_or_insert(run);
                } else {
                    parity.get_or_insert(run);
                }
                if let (Some(data), Some(parity)) = (data, parity) {
                    return Some((data, parity));
                }
            }
            left_edge = true;
            run = 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reorders_recent_samples_and_waits_for_both_edges_and_a_contiguous_prefix() {
        let mut tune = AutoTune::default();
        for sequence in [0, 2, 3, 5, 4, 6, 7, 8] {
            tune.sample(sequence, sequence % 5 < 3);
        }
        assert_eq!(tune.ratio(), None);
        tune.sample(1, true);
        assert_eq!(tune.ratio(), Some((3, 2)));
    }

    #[test]
    fn retains_only_the_newest_samples_over_a_sequence_wrap() {
        let mut tune = AutoTune::default();
        tune.sample(u32::MAX - 1, false);
        for sequence in 0..SAMPLE_LIMIT as u32 {
            tune.sample(sequence, sequence % 5 < 3);
        }
        assert_eq!(tune.samples.len(), SAMPLE_LIMIT);
        assert_eq!(tune.samples.peek().unwrap().0.sequence, 0);
        assert_eq!(tune.ratio(), Some((3, 2)));
    }
}
