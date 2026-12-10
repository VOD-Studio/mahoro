use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

const MAGIC: [u8; 8] = *b"HYRLMv1\0";
const SALT_LEN: usize = 8;
const HEADER_LEN: usize = 25;
const MAX_PADDING: usize = 1024;
const MIN_WIRE: usize = SALT_LEN + HEADER_LEN;
pub(super) const MAX_WIRE: usize = MIN_WIRE + MAX_PADDING;
const PROBE_INTERVAL: Duration = Duration::from_millis(100);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PunchMetadata {
    pub nonce: [u8; 16],
    pub key: [u8; 32],
}

impl PunchMetadata {
    pub fn random() -> Self {
        Self {
            nonce: rand::random(),
            key: rand::random(),
        }
    }

    fn mask(self, salt: &[u8]) -> [u8; 32] {
        Sha256::new_with_prefix(self.key)
            .chain_update(salt)
            .finalize()
            .into()
    }

    pub fn encode(self, kind: PunchType, wire: &mut [u8; MAX_WIRE]) -> &[u8] {
        let padding = usize::from(rand::random::<u16>()) % (MAX_PADDING + 1);
        let (salt, body) = wire[..MIN_WIRE + padding].split_at_mut(SALT_LEN);
        rand::fill(salt);
        body[..MAGIC.len()].copy_from_slice(&MAGIC);
        body[MAGIC.len()] = kind as u8;
        body[MAGIC.len() + 1..HEADER_LEN].copy_from_slice(&self.nonce);
        rand::fill(&mut body[HEADER_LEN..]);
        for (byte, key) in body.iter_mut().zip(self.mask(salt).into_iter().cycle()) {
            *byte ^= key;
        }
        &wire[..MIN_WIRE + padding]
    }

    pub fn decode(self, wire: &[u8]) -> Option<PunchType> {
        if !(MIN_WIRE..=MAX_WIRE).contains(&wire.len()) {
            return None;
        }
        let (salt, body) = wire.split_at(SALT_LEN);
        let mut header = [0; HEADER_LEN];
        for ((out, &byte), key) in header.iter_mut().zip(body).zip(self.mask(salt)) {
            *out = byte ^ key;
        }
        if header[..MAGIC.len()] != MAGIC || header[MAGIC.len() + 1..] != self.nonce {
            return None;
        }
        match header[MAGIC.len()] {
            1 => Some(PunchType::Hello),
            2 => Some(PunchType::Ack),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PunchType {
    Hello = 1,
    Ack = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PunchResult {
    pub peer: SocketAddr,
    pub kind: PunchType,
}

/// Establishes a packet path using the socket whose mapped address was reported to the peer.
pub async fn punch(
    socket: &UdpSocket,
    peers: &[SocketAddr],
    metadata: PunchMetadata,
) -> io::Result<PunchResult> {
    let candidates = candidates(peers);
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no compatible peer addresses",
        ));
    }
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut next_send = Instant::now();
    let mut wire = [0; MAX_WIRE];
    // Keep one extra byte so an overlong datagram cannot appear to be a valid maximum-sized probe.
    let mut packet = [0; MAX_WIRE + 1];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "punch timeout"));
        }
        if now >= next_send {
            for &peer in &candidates {
                let _ = socket
                    .send_to(metadata.encode(PunchType::Hello, &mut wire), peer)
                    .await;
            }
            next_send = now + PROBE_INTERVAL;
        }
        let Ok(result) = timeout_at(deadline.min(next_send), socket.recv_from(&mut packet)).await
        else {
            continue;
        };
        let (len, peer) =
            result.map_err(|error| io::Error::new(error.kind(), format!("punch read: {error}")))?;
        let Some(kind) = metadata.decode(&packet[..len]) else {
            continue;
        };
        if kind == PunchType::Hello {
            let _ = socket
                .send_to(metadata.encode(PunchType::Ack, &mut wire), peer)
                .await;
        }
        return Ok(PunchResult { peer, kind });
    }
}

pub(super) fn candidates(peers: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    let mut ports_by_ip: HashMap<Ipv4Addr, Vec<u16>> = HashMap::new();
    for &peer in peers {
        if peer.port() != 0 && seen.insert(peer) {
            if let SocketAddr::V4(peer) = peer {
                ports_by_ip.entry(*peer.ip()).or_default().push(peer.port());
            }
            candidates.push(peer);
        }
    }
    for (ip, mut ports) in ports_by_ip {
        ports.sort_unstable();
        if ports.len() < 2 || !ports.windows(2).all(|pair| pair[1] - pair[0] <= 4) {
            continue;
        }
        let end = ports.last().expect("nonempty port group").saturating_add(4);
        candidates.extend(
            (ports[0]..=end)
                .map(|port| SocketAddr::from((ip, port)))
                .filter(|peer| seen.insert(*peer))
                .take(32),
        );
    }
    candidates
}
