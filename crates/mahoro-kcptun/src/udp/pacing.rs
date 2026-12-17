use std::io;
use std::num::NonZeroU32;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout_at};

use super::{DriverState, PacketWriter, idle_error};
use crate::carrier::WirePackets;
use crate::packet::MAX_UDP_MTU;

const BATCH_PACKETS: usize = 64;
const BATCH_BACKLOG: usize = 2048 / BATCH_PACKETS;
const BURST_BYTES: usize = BATCH_PACKETS * MAX_UDP_MTU as usize;
const NANOS_PER_SECOND: u128 = 1_000_000_000;

pub(super) struct Batch {
    packets: Vec<Vec<u8>>,
    transmitted: Option<u64>,
}

pub(super) fn channel() -> (mpsc::Sender<Batch>, mpsc::Receiver<Batch>) {
    mpsc::channel(BATCH_BACKLOG)
}

pub(super) async fn enqueue(
    queue: &mpsc::Sender<Batch>,
    mut packets: WirePackets<'_>,
    deadline: Option<Instant>,
) -> io::Result<()> {
    while !packets.is_empty() {
        let next = packets
            .by_ref()
            .take(BATCH_PACKETS)
            .collect::<io::Result<Vec<_>>>()?;
        let batch = Batch {
            packets: next,
            transmitted: packets.is_empty().then_some(packets.transmitted),
        };
        let enqueue = queue.send(batch);
        match deadline {
            Some(deadline) => timeout_at(deadline, enqueue)
                .await
                .map_err(|_| idle_error())?,
            None => enqueue.await,
        }
        .map_err(|_| io::ErrorKind::BrokenPipe)?;
    }
    Ok(())
}

pub(super) async fn transmit(
    output: PacketWriter<'_>,
    mut batches: mpsc::Receiver<Batch>,
    rate: NonZeroU32,
    state: &DriverState,
) -> io::Result<()> {
    let mut bucket = Bucket::new(rate, Instant::now());
    while let Some(batch) = batches.recv().await {
        let now = Instant::now();
        let wire_bytes = batch.packets.iter().map(Vec::len).sum();
        // These are the complete UDP payloads, including FEC and packet protection.
        let deadline = bucket.reserve(now, wire_bytes);
        if deadline > now {
            sleep_until(deadline).await;
        }
        for packet in batch.packets {
            output.send(&packet).await?;
        }
        if let Some(transmitted) = batch.transmitted {
            state.report_sent(transmitted);
        }
    }
    Ok(())
}

struct Bucket {
    rate: u128,
    credit: u128,
    available_at: Instant,
}

impl Bucket {
    const BURST: u128 = BURST_BYTES as u128 * NANOS_PER_SECOND;

    fn new(rate: NonZeroU32, now: Instant) -> Self {
        Self {
            rate: u128::from(rate.get()),
            credit: Self::BURST,
            available_at: now,
        }
    }

    fn reserve(&mut self, now: Instant, bytes: usize) -> Instant {
        let now = now.max(self.available_at);
        let elapsed = now.duration_since(self.available_at).as_nanos();
        let credit = Self::BURST.min(self.credit + elapsed * self.rate);
        let debit = bytes as u128 * NANOS_PER_SECOND;
        let wait = debit.saturating_sub(credit).div_ceil(self.rate);
        self.credit = credit + wait * self.rate - debit;
        self.available_at = now + Duration::from_nanos(wait as u64);
        self.available_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::PacketSession;
    use crate::packet::PlaintextEnvelope;

    #[tokio::test]
    async fn parity_crosses_bounded_batches_before_reporting_flush_completion() {
        let session = || {
            let mut session =
                PacketSession::new(7, 70, 32, 32, PlaintextEnvelope::Null, Some((1, 256))).unwrap();
            assert_eq!(session.write(&[0x42; 38 * 4]), 38 * 4);
            session
        };
        let expected = session().flush(11).unwrap();
        assert_eq!(expected.len(), 4 + 3 * 256);
        let mut producer = session();
        let (sender, mut batches) = mpsc::channel(1);
        let consume = async {
            for (count, chunk) in expected.chunks(BATCH_PACKETS).enumerate() {
                let batch: Batch = batches.recv().await.unwrap();
                let last = (count + 1) * BATCH_PACKETS >= expected.len();
                assert_eq!(batch.packets, chunk);
                assert_eq!(batch.transmitted, last.then_some(38 * 4));
            }
        };
        let (result, ()) =
            tokio::join!(enqueue(&sender, producer.flush_packets(11), None), consume,);
        result.unwrap();
        assert!(batches.is_empty());
    }

    #[test]
    fn starts_with_a_full_burst_and_refills_at_the_configured_byte_rate() {
        let now = Instant::now();
        let mut bucket = Bucket::new(NonZeroU32::new(30_000).unwrap(), now);
        assert_eq!(BURST_BYTES, 96_000);
        assert_eq!(bucket.reserve(now, BURST_BYTES), now);
        let first = now + Duration::from_millis(50);
        assert_eq!(bucket.reserve(now, 1500), first);
        let next = now + Duration::from_millis(100);
        assert_eq!(bucket.reserve(first, 1500), next);

        let idle = now + Duration::from_secs(20);
        assert_eq!(bucket.reserve(idle, BURST_BYTES), idle);
        assert_eq!(bucket.reserve(idle, 1500), idle + Duration::from_millis(50));
    }

    #[test]
    fn retains_fractional_credit_after_rounding_to_a_nanosecond() {
        let now = Instant::now();
        let mut bucket = Bucket::new(NonZeroU32::new(3).unwrap(), now);
        assert_eq!(bucket.reserve(now, BURST_BYTES), now);
        let first = bucket.reserve(now, 1);
        assert_eq!(first, now + Duration::from_nanos(333_333_334));
        let second = bucket.reserve(first, 1);
        assert_eq!(second, now + Duration::from_nanos(666_666_667));
        assert_eq!(bucket.reserve(second, 1), now + Duration::from_secs(1));
    }
}
