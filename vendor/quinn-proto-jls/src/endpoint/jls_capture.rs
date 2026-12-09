use std::net::{IpAddr, SocketAddr};

use rustc_hash::FxHashMap;

use super::{ConnectionHandle, FourTuple, JlsPacketForwarder};
use crate::{EcnCodepoint, Transmit};

// Capture limits from the reference JLS listener.
const MAX_PER_CONNECTION: usize = 10 << 20;
const MAX_PER_IP: usize = 2 * MAX_PER_CONNECTION;
const MAX_PER_ENDPOINT: usize = 100 << 20;

#[derive(Default)]
pub(super) struct JlsCaptures {
    pending: FxHashMap<ConnectionHandle, Capture>,
    bytes_per_ip: FxHashMap<IpAddr, usize>,
    bytes: usize,
}

impl JlsCaptures {
    pub(super) fn begin(&mut self, handle: ConnectionHandle, addresses: FourTuple) {
        self.pending.insert(handle, Capture::new(addresses));
    }

    pub(super) fn append(
        &mut self,
        handle: ConnectionHandle,
        addresses: FourTuple,
        ecn: Option<EcnCodepoint>,
        first: &[u8],
        rest: &[u8],
    ) {
        let Some(capture) = self.pending.get_mut(&handle) else {
            return;
        };
        if capture.addresses != addresses {
            return;
        }
        let bytes = first.len() + rest.len();
        let ip = addresses.remote.ip().to_canonical();
        if capture.data.len() + bytes > MAX_PER_CONNECTION
            || self.bytes + bytes > MAX_PER_ENDPOINT
            || self.bytes_per_ip.get(&ip).copied().unwrap_or_default() + bytes > MAX_PER_IP
        {
            // Replaying a partial capture can leave the upstream with an incomplete handshake.
            self.take(handle);
            return;
        }
        self.bytes += bytes;
        *self.bytes_per_ip.entry(ip).or_default() += bytes;
        capture.append(addresses.remote, ecn, first, rest);
    }

    pub(super) fn take(&mut self, handle: ConnectionHandle) -> Option<Capture> {
        let capture = self.pending.remove(&handle)?;
        let ip = capture.addresses.remote.ip().to_canonical();
        self.bytes -= capture.data.len();
        if let Some(bytes) = self.bytes_per_ip.get_mut(&ip) {
            *bytes -= capture.data.len();
            if *bytes == 0 {
                self.bytes_per_ip.remove(&ip);
            }
        }
        Some(capture)
    }
}

pub(super) struct Capture {
    addresses: FourTuple,
    pub(super) data: Vec<u8>,
    pub(super) datagrams: Vec<Transmit>,
}

impl Capture {
    pub(super) fn new(addresses: FourTuple) -> Self {
        Self {
            addresses,
            data: Vec::new(),
            datagrams: Vec::new(),
        }
    }

    pub(super) fn append(
        &mut self,
        remote: SocketAddr,
        ecn: Option<EcnCodepoint>,
        first: &[u8],
        rest: &[u8],
    ) {
        self.datagrams.push(Transmit {
            destination: remote,
            ecn,
            size: first.len() + rest.len(),
            segment_size: None,
            src_ip: None,
        });
        self.data.extend_from_slice(first);
        self.data.extend_from_slice(rest);
    }

    pub(super) fn forward(self, forwarder: &dyn JlsPacketForwarder) {
        forwarder.start(
            self.addresses.remote,
            self.addresses.local_ip,
            &self.data,
            &self.datagrams,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_discards_a_partial_capture_and_refunds_the_address_budget() {
        let mut captures = JlsCaptures::default();
        let addresses = FourTuple {
            remote: "127.0.0.1:7777".parse().unwrap(),
            local_ip: None,
        };
        let other_port = FourTuple {
            remote: "[::ffff:127.0.0.1]:8888".parse().unwrap(),
            ..addresses
        };
        let (first, second, third) = (
            ConnectionHandle(0),
            ConnectionHandle(1),
            ConnectionHandle(2),
        );
        let full = vec![0; MAX_PER_CONNECTION];
        captures.begin(first, addresses);
        captures.append(first, addresses, None, &full, &[]);
        captures.begin(second, other_port);
        captures.append(second, other_port, None, &full, &[]);
        captures.begin(third, addresses);
        captures.append(third, addresses, None, &[1], &[]);
        assert!(captures.take(third).is_none());
        assert_eq!(captures.bytes, MAX_PER_IP);

        captures.append(first, addresses, None, &[1], &[]);
        assert!(captures.take(first).is_none());
        captures.begin(third, addresses);
        captures.append(third, addresses, None, &[2], &[3]);
        let capture = captures.take(third).unwrap();
        assert_eq!(capture.data, [2, 3]);
        assert_eq!(capture.datagrams[0].size, 2);
        captures.take(second);
        assert_eq!(captures.bytes, 0);
        assert!(captures.bytes_per_ip.is_empty());
    }
}
