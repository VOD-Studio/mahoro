//! Wall clock shared by the protocols that use NTP time.

use crate::atomic::AtomicI64;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

static OFFSET: AtomicI64 = AtomicI64::new(0);

pub fn set_offset(nanos: i64) {
    OFFSET.store(nanos, Ordering::Relaxed);
}

pub fn offset() -> i64 {
    OFFSET.load(Ordering::Relaxed)
}

pub fn now() -> SystemTime {
    let now = SystemTime::now();
    let offset = offset();
    let duration = Duration::from_nanos(offset.unsigned_abs());
    if offset < 0 {
        now.checked_sub(duration).unwrap_or(now)
    } else {
        now.checked_add(duration).unwrap_or(now)
    }
}
