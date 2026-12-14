//! Keep the full range of traffic totals, clocks and generation counters on
//! targets such as MIPS32 that have compare-and-swap only up to 32 bits.

#[cfg(not(target_has_atomic = "64"))]
pub use portable_atomic::{AtomicI64, AtomicU64};
#[cfg(target_has_atomic = "64")]
pub use std::sync::atomic::{AtomicI64, AtomicU64};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use std::thread;

    #[test]
    fn concurrent_updates_preserve_both_words() {
        let counter = AtomicU64::new(u64::from(u32::MAX));
        let clock = AtomicI64::new(-1);
        const STEP: u64 = (1 << 32) + 1;
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..1024 {
                        counter.fetch_add(STEP, Ordering::Relaxed);
                        clock.fetch_sub(STEP as i64, Ordering::Relaxed);
                    }
                });
            }
        });
        let expected = u64::from(u32::MAX) + 4096 * STEP;
        assert_eq!(counter.swap(0, Ordering::AcqRel), expected);
        assert_eq!(counter.load(Ordering::Acquire), 0);
        assert_eq!(clock.load(Ordering::Acquire), -1 - (4096 * STEP) as i64);
    }
}
