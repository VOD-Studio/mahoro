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

/// The UDP peer may retransmit from the same endpoint. A second endpoint
/// cannot claim a previously admitted prefix, even across listener reloads.
#[derive(Default)]
pub(super) struct PacketReplay {
    current: std::collections::HashMap<Prefix, std::net::SocketAddr>,
    previous: std::collections::HashMap<Prefix, std::net::SocketAddr>,
    rotated: Option<Instant>,
}

impl PacketReplay {
    pub(super) fn reserve(
        &mut self,
        prefix: Prefix,
        peer: std::net::SocketAddr,
        now: Instant,
    ) -> bool {
        let age = now.saturating_duration_since(*self.rotated.get_or_insert(now));
        if age > RETENTION * 2 {
            self.current.clear();
            self.previous.clear();
            self.rotated = Some(now);
        } else if age > RETENTION || self.current.len() >= 4 * 1024 * 1024 {
            self.previous = std::mem::take(&mut self.current);
            self.rotated = Some(now);
        }
        if let Some(owner) = self
            .current
            .get(&prefix)
            .or_else(|| self.previous.get(&prefix))
            && *owner != peer
        {
            return false;
        }
        self.current.insert(prefix, peer);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_repeats_are_bound_to_the_originating_peer_until_expiration() {
        let now = Instant::now();
        let mut window = PacketReplay::default();
        let peer = "127.0.0.1:3001".parse().unwrap();
        let other = "127.0.0.1:3002".parse().unwrap();
        let prefix = [1; PREFIX_LEN];
        assert!(window.reserve(prefix, peer, now));
        assert!(window.reserve(prefix, peer, now));
        assert!(!window.reserve(prefix, other, now + RETENTION));
        assert!(!window.reserve(prefix, other, now + RETENTION + Duration::from_secs(1)));
        assert!(window.reserve(prefix, other, now + RETENTION * 2 + Duration::from_secs(2)));
    }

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
