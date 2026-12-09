use crate::{Duration, Instant};

use super::Pacing;

const MIN_PACING_DELAY: Duration = Duration::from_millis(1);
const NANOS_PER_SECOND: u128 = 1_000_000_000;

/// Mihomo's QUIC token bucket.
#[derive(Debug, Clone)]
pub(super) struct MetaPacer {
    mtu: u16,
    burst_interval: Duration,
    jls_scale_limit: bool,
    last_sent: Option<(Instant, u64)>,
}

impl MetaPacer {
    pub(super) fn new(mtu: u16) -> Self {
        Self::with_burst_interval(mtu, 4 * MIN_PACING_DELAY)
    }

    pub(super) fn with_burst_interval(mtu: u16, burst_interval: Duration) -> Self {
        Self {
            mtu,
            burst_interval,
            jls_scale_limit: false,
            last_sent: None,
        }
    }

    pub(super) fn for_jls(mtu: u16) -> Self {
        let mut pacer = Self::with_burst_interval(mtu, 2 * MIN_PACING_DELAY);
        pacer.jls_scale_limit = true;
        pacer
    }

    pub(super) fn update_mtu(&mut self, mtu: u16) {
        self.mtu = mtu;
    }

    fn budget(&self, now: Instant, rate: u64) -> u64 {
        let burst = self.scale(self.burst_interval, rate);
        let capacity = burst.max(10 * u128::from(self.mtu));
        let Some((sent_at, after_send)) = self.last_sent else {
            return capacity as u64;
        };
        let refill = self.scale(now.saturating_duration_since(sent_at), rate);
        capacity.min(u128::from(after_send) + refill) as u64
    }

    fn scale(&self, duration: Duration, rate: u64) -> u128 {
        let product = u128::from(rate).saturating_mul(duration.as_nanos());
        if self.jls_scale_limit && product > u128::from(u64::MAX) {
            return 10 * u128::from(self.mtu);
        }
        product / NANOS_PER_SECOND
    }

    pub(super) fn pacing(&self, now: Instant, needed: u64, rate: u64) -> Pacing {
        if self.budget(now, rate) >= needed {
            return Pacing::Ready;
        }
        let Some((sent_at, after_send)) = self.last_sent else {
            return Pacing::WaitUntil(now + MIN_PACING_DELAY);
        };
        let missing = needed.saturating_sub(after_send);
        let nanos = (u128::from(missing) * NANOS_PER_SECOND).div_ceil(u128::from(rate));
        let wait = MIN_PACING_DELAY.max(Duration::from_nanos(nanos as u64));
        Pacing::WaitUntil(sent_at + wait)
    }

    pub(super) fn pacing_at_mtu(&self, now: Instant, pending: u64, mtu: u16, rate: u64) -> Pacing {
        let pacing = self.pacing(now, pending + u64::from(mtu), rate);
        // The sender may require a full 1280-byte packet while its pacer still uses 1252 bytes.
        // Wake at the pacer's deadline first, then wait for the full packet if necessary.
        if self.mtu != mtu
            && matches!(pacing, Pacing::WaitUntil(_))
            && let Pacing::WaitUntil(deadline) =
                self.pacing(now, pending + u64::from(self.mtu), rate)
        {
            return Pacing::WaitUntil(deadline);
        }
        pacing
    }

    pub(super) fn sent(&mut self, now: Instant, bytes: u64, rate: u64) {
        self.last_sent = Some((now, self.budget(now, rate).saturating_sub(bytes)));
    }
}
