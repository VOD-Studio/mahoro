//! Exponential backoff used for tunnel dialing and resource refreshes.

use std::time::Duration;

#[derive(Debug)]
pub struct Backoff {
    min: Duration,
    max: Duration,
    jitter: bool,
}

impl Backoff {
    pub const fn new(min: Duration, max: Duration, jitter: bool) -> Self {
        Self { min, max, jitter }
    }

    pub fn for_attempt(&self, attempt: u32) -> Duration {
        const MAX_GO_DURATION: f64 = (i64::MAX - 512) as f64;

        if self.min >= self.max {
            return self.max;
        }
        let min = self.min.as_nanos() as f64;
        let mut nanos = min * 2f64.powf(f64::from(attempt));
        if self.jitter && attempt != 0 {
            nanos = min + rand::random::<f64>() * (nanos - min);
        }
        if nanos > MAX_GO_DURATION {
            return self.max;
        }
        Duration::from_nanos(nanos as u64).clamp(self.min, self.max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponential_delay_starts_at_the_minimum_and_caps_at_the_maximum() {
        let backoff = Backoff::new(Duration::from_millis(10), Duration::from_secs(1), false);
        for (attempt, millis) in [(0, 10), (1, 20), (2, 40), (6, 640), (7, 1000), (1024, 1000)] {
            assert_eq!(backoff.for_attempt(attempt), Duration::from_millis(millis));
        }
    }
}
