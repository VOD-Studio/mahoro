use std::collections::{HashSet, VecDeque};
use std::io;
use std::time::{Duration, Instant};

pub(super) const PREFIX_LEN: usize = 16;
const RETENTION: Duration = Duration::from_secs(360);
const CAPACITY: usize = 65_536;

type Prefix = [u8; PREFIX_LEN];

#[derive(Default)]
pub(super) struct ReplayWindow {
    active: HashSet<Prefix>,
    expiry_order: VecDeque<(Instant, Prefix)>,
}

impl ReplayWindow {
    pub(super) fn reserve(&mut self, prefix: Prefix, now: Instant) -> io::Result<()> {
        self.reserve_with_capacity(prefix, now, CAPACITY)
    }

    fn reserve_with_capacity(
        &mut self,
        prefix: Prefix,
        now: Instant,
        capacity: usize,
    ) -> io::Result<()> {
        while let Some(&(at, oldest)) = self.expiry_order.front() {
            if now.duration_since(at) < RETENTION {
                break;
            }
            self.expiry_order.pop_front();
            self.active.remove(&oldest);
        }
        if self.active.contains(&prefix) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Mieru initial record has already been admitted",
            ));
        }
        if self.active.len() == capacity {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Mieru replay window is full",
            ));
        }
        self.active.insert(prefix);
        self.expiry_order.push_back((now, prefix));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_does_not_evict_live_admissions() {
        let now = Instant::now();
        let mut window = ReplayWindow::default();
        let first = [1; PREFIX_LEN];
        let second = [2; PREFIX_LEN];
        window.reserve_with_capacity(first, now, 1).unwrap();
        let almost_expired = now + RETENTION - Duration::from_millis(1);
        assert_eq!(
            window
                .reserve_with_capacity(second, almost_expired, 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            window
                .reserve_with_capacity(first, almost_expired, 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        window
            .reserve_with_capacity(second, now + RETENTION, 1)
            .unwrap();
    }
}
