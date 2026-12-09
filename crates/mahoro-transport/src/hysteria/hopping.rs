//! UDP port hopping for a single Hysteria QUIC peer.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mahoro_net::datagram_queue::{ConnectedDatagram, DatagramQueue};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

const RECEIVE_CAPACITY: usize = 1024;
const PACKET_CAPACITY: usize = u16::MAX as usize;

type ReceiveQueue = mpsc::Sender<io::Result<Vec<u8>>>;
type Socket = Arc<dyn ConnectedDatagram>;

#[derive(Debug, Clone)]
pub struct Ports {
    ranges: Vec<PortRange>,
    count: usize,
}

#[derive(Debug, Clone)]
struct PortRange {
    start: u16,
    end: u16,
    end_index: usize,
}

impl FromStr for Ports {
    type Err = io::Error;

    fn from_str(text: &str) -> io::Result<Self> {
        let mut ranges = Vec::new();
        for item in text.split(',') {
            let parse = |value: &str| {
                if value.bytes().all(|byte| byte.is_ascii_digit()) {
                    value.parse::<u16>().ok()
                } else {
                    None
                }
            };
            let (start, end) = if let Some((left, right)) = item.split_once('-') {
                let error = || io::Error::new(io::ErrorKind::InvalidInput, "invalid port range");
                let left = parse(left).ok_or_else(error)?;
                let right = parse(right).ok_or_else(error)?;
                (left.min(right), left.max(right))
            } else {
                let port = parse(item)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
                (port, port)
            };
            ranges.push((start, end));
        }
        Self::from_ranges(ranges)
    }
}

impl Ports {
    pub fn from_ranges(ranges: impl IntoIterator<Item = (u16, u16)>) -> io::Result<Self> {
        let mut count = 0_usize;
        let ranges = ranges
            .into_iter()
            .map(|(a, b)| {
                let (start, end) = (a.min(b), a.max(b));
                count = count
                    .checked_add(usize::from(end) - usize::from(start) + 1)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "too many ports"))?;
                Ok(PortRange {
                    start,
                    end,
                    end_index: count,
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        if ranges.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "no ports"));
        }
        Ok(Self { ranges, count })
    }

    pub fn contains(&self, port: u16) -> bool {
        self.ranges
            .iter()
            .any(|range| (range.start..=range.end).contains(&port))
    }

    /// Uses a stable peer port for QUIC when the user supplied only a port list.
    pub fn logical_port(&self, configured: u16) -> u16 {
        if configured != 0 {
            configured
        } else {
            // A literal zero can occur in the list, but Quinn needs a nonzero logical port.
            self.port_at(0).max(1)
        }
    }

    fn port_at(&self, index: usize) -> u16 {
        let range = self
            .ranges
            .partition_point(|range| range.end_index <= index);
        let start = range
            .checked_sub(1)
            .map_or(0, |previous| self.ranges[previous].end_index);
        self.ranges[range].start + (index - start) as u16
    }

    pub fn choose(&self, mut peer: SocketAddr) -> SocketAddr {
        peer.set_port(self.port_at(rand::random_range(0..self.count)));
        peer
    }
}

/// Keeps the previous receive path alive across each successful socket rotation.
pub async fn open<Fut>(
    peer: SocketAddr,
    ports: Ports,
    interval: Duration,
    bind: impl Fn(SocketAddr) -> Fut + Send + Sync + 'static,
) -> io::Result<DatagramQueue>
where
    Fut: Future<Output = io::Result<Box<dyn ConnectedDatagram>>> + Send,
{
    let initial: Socket = bind(ports.choose(peer)).await?.into();
    let first_tick = Instant::now()
        .checked_add(interval)
        .filter(|_| !interval.is_zero())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid Hysteria hop interval")
        })?;
    let mut ticker = interval_at(first_tick, interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    Ok(DatagramQueue::with_driver(
        peer,
        RECEIVE_CAPACITY,
        move |mut packets, incoming| async move {
            let current = Mutex::new(initial.clone());
            let writer = async {
                while let Some(packet) = packets.recv().await {
                    let socket = current.lock().expect("Hysteria hopping path").clone();
                    socket.send(&packet).await?;
                }
                Ok::<_, io::Error>(())
            };
            let hopper = async {
                let mut reader = PathReader::spawn(initial, incoming.clone());
                let mut previous = None;
                loop {
                    ticker.tick().await;
                    if let Ok(next) = bind(ports.choose(peer)).await {
                        let next: Socket = next.into();
                        let next_reader = PathReader::spawn(next.clone(), incoming.clone());
                        *current.lock().expect("Hysteria hopping path") = next;
                        drop(previous.replace(std::mem::replace(&mut reader, next_reader)));
                    }
                }
            };
            tokio::select! {
                result = writer => {
                    if let Err(error) = result {
                        let _ = incoming.try_send(Err(error));
                    }
                },
                () = hopper => {},
            }
        },
    ))
}

struct PathReader(JoinHandle<()>);

impl PathReader {
    fn spawn(socket: Socket, queue: ReceiveQueue) -> Self {
        Self(tokio::spawn(async move {
            let mut packet = vec![0; PACKET_CAPACITY];
            while let Ok(len) = socket.recv(&mut packet).await {
                if let Some(wire) = packet.get(..len)
                    && !wire.is_empty()
                    && let Ok(slot) = queue.try_reserve()
                {
                    slot.send(Ok(wire.to_vec()));
                }
            }
        }))
    }
}

impl Drop for PathReader {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests;
