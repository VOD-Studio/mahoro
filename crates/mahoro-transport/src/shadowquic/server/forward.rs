use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::task::Poll;
use std::time::{Duration, Instant};

use quinn_jls::udp::Transmit;
use quinn_proto_jls::{ConnectionId, JlsPacketForwarder, Transmit as ProtoTransmit};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

pub const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_FALLBACK_FLOWS: usize = 256;
const MAX_FALLBACK_FLOWS_PER_IP: usize = 16;
const MAX_PROBES: usize = 64;
const MAX_PROBES_PER_IP: usize = 16;
const MAX_TRACKED_IPS: usize = 1024;
const PROBE_QUEUE: usize = 32;
const PROBE_BYTES: usize = 64 << 10;
const FALLBACK_QUEUE: usize = 128;
const MIN_BURST: f64 = 1452.0;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Path {
    remote: SocketAddr,
    local: Option<IpAddr>,
}

impl Path {
    fn ip(self) -> IpAddr {
        self.remote.ip().to_canonical()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum ProbeKind {
    Version { version: u32, source: ConnectionId },
    Migration,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Probe {
    path: Path,
    kind: ProbeKind,
}

struct ForwardPaths {
    active: HashMap<Path, ForwardPath>,
    probing: HashMap<Probe, TentativePath>,
    clients: HashMap<IpAddr, ClientLimits>,
    probe_rate: RateLimit,
    forward_rate: RateLimit,
    sequence: u64,
}

impl ForwardPaths {
    fn new() -> Self {
        Self {
            active: HashMap::new(),
            probing: HashMap::new(),
            clients: HashMap::new(),
            probe_rate: RateLimit::new(MAX_PROBES as f64, MAX_PROBES as f64),
            forward_rate: RateLimit::new(MAX_PROBES as f64, MAX_PROBES as f64),
            sequence: 0,
        }
    }

    fn prune(&mut self) {
        self.active.retain(|_, flow| !flow.sender.is_closed());
        self.probing.retain(|_, path| !path.flow.sender.is_closed());
    }

    fn client(&mut self, ip: IpAddr) -> Option<&mut ClientLimits> {
        if !self.clients.contains_key(&ip) && self.clients.len() == MAX_TRACKED_IPS {
            let oldest_idle = self
                .clients
                .iter()
                .filter(|(ip, _)| {
                    !self.active.keys().any(|path| path.ip() == **ip)
                        && !self.probing.keys().any(|probe| probe.path.ip() == **ip)
                })
                .min_by_key(|(_, client)| client.last_seen)
                .map(|(ip, _)| *ip)?;
            self.clients.remove(&oldest_idle);
        }
        let client = self.clients.entry(ip).or_insert_with(ClientLimits::new);
        client.last_seen = Instant::now();
        Some(client)
    }

    fn admit_active(&mut self, path: Path) -> bool {
        if self.active.len() >= MAX_FALLBACK_FLOWS
            || self.active.contains_key(&path)
            || self
                .active
                .keys()
                .filter(|other| other.ip() == path.ip())
                .count()
                >= MAX_FALLBACK_FLOWS_PER_IP
            || !self.forward_rate.has_budget(1)
            || !self
                .client(path.ip())
                .is_some_and(|client| client.forward_rate.allow(1))
        {
            return false;
        }
        self.forward_rate.allow(1)
    }

    fn admit_probe(&mut self, probe: Probe) -> bool {
        let ip = probe.path.ip();
        let migration = probe.kind == ProbeKind::Migration;
        if !self.probe_rate.has_budget(1) {
            return false;
        }
        let Some(client) = self.client(ip) else {
            return false;
        };
        if migration && !client.path_rate.allow(1) {
            return false;
        }
        self.probe_rate.allow(1)
    }

    fn replace_probe(&mut self, probe: Probe) {
        let candidates_for_ip = |other: &Probe| {
            other.kind == ProbeKind::Migration && other.path.ip() == probe.path.ip()
        };
        let at_ip_limit = probe.kind == ProbeKind::Migration
            && self
                .probing
                .keys()
                .filter(|key| candidates_for_ip(key))
                .count()
                >= MAX_PROBES_PER_IP;
        if at_ip_limit || self.probing.len() >= MAX_PROBES {
            let oldest = self
                .probing
                .iter()
                .filter(|(key, _)| !at_ip_limit || candidates_for_ip(key))
                .min_by_key(|(_, state)| state.flow.sequence)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.probing.remove(&oldest);
            }
        }
    }

    fn next_sequence(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }
}

struct ClientLimits {
    path_rate: RateLimit,
    forward_rate: RateLimit,
    last_seen: Instant,
}

impl ClientLimits {
    fn new() -> Self {
        Self {
            path_rate: RateLimit::new(MAX_PROBES_PER_IP as f64, MAX_PROBES_PER_IP as f64),
            forward_rate: RateLimit::new(
                MAX_FALLBACK_FLOWS_PER_IP as f64,
                MAX_FALLBACK_FLOWS_PER_IP as f64,
            ),
            last_seen: Instant::now(),
        }
    }
}

struct TentativePath {
    flow: ForwardPath,
    validation: Validation,
}

#[derive(PartialEq, Eq)]
enum Validation {
    Unanswered,
    ReplyRelayed,
    ClientFollowup,
}

pub struct FallbackFlow {
    packets: mpsc::Receiver<QueuedPacket>,
    reply: FallbackReply,
    reading: Option<Arc<AtomicBool>>,
}

impl FallbackFlow {
    pub async fn recv(&mut self) -> Option<(Vec<u8>, FallbackReply)> {
        let packet = self.packets.recv().await?;
        if self.packets.is_closed() {
            return None;
        }
        if let Some(reading) = &self.reading {
            reading.store(true, Ordering::Relaxed);
        }
        let mut reply = self.reply.clone();
        reply.follows_reply = packet.follows_reply;
        Some((packet.data, reply))
    }
}

#[derive(Clone)]
pub struct FallbackReply {
    path: Path,
    sender: mpsc::Sender<ReplyDatagram>,
    limiter: Arc<Mutex<RateLimit>>,
    probe: Option<ProbeReply>,
    follows_reply: bool,
}

impl FallbackReply {
    /// Record a client datagram that reached the upstream after a relayed reply.
    pub fn uploaded(&self) {
        if self.follows_reply
            && let Some(probe) = &self.probe
            && let Some(paths) = probe.paths.upgrade()
            && let Some(state) = paths
                .lock()
                .expect("JLS upstream paths")
                .probing
                .get_mut(&probe.key)
            && state.flow.sequence == probe.sequence
        {
            state.validation = Validation::ClientFollowup;
        }
    }

    pub async fn send(&self, payload: Vec<u8>) -> io::Result<()> {
        let version_negotiation = payload.first().is_some_and(|first| first & 0x80 != 0)
            && payload.get(1..5) == Some(&[0; 4]);
        if !version_negotiation
            && let Some(probe) = &self.probe
            && matches!(probe.key.kind, ProbeKind::Version { .. })
        {
            probe.promote_version()?;
        }
        if self
            .limiter
            .lock()
            .expect("JLS reply limiter")
            .allow(payload.len())
        {
            self.sender
                .send(ReplyDatagram {
                    path: self.path,
                    payload,
                    probe: self.probe.clone(),
                })
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct ProbeReply {
    key: Probe,
    sequence: u64,
    paths: Weak<Mutex<ForwardPaths>>,
}

impl ProbeReply {
    fn current(&self, paths: &ForwardPaths) -> bool {
        paths.probing.get(&self.key).is_some_and(|state| {
            state.flow.sequence == self.sequence && !state.flow.sender.is_closed()
        }) || paths
            .active
            .get(&self.key.path)
            .is_some_and(|flow| flow.sequence == self.sequence && !flow.sender.is_closed())
    }

    fn promote(&self, paths: &mut ForwardPaths) -> io::Result<()> {
        if paths
            .probing
            .get(&self.key)
            .is_none_or(|state| state.flow.sequence != self.sequence)
        {
            return Ok(());
        }
        let mut state = paths
            .probing
            .remove(&self.key)
            .expect("matched tentative path");
        paths.prune();
        if !paths.admit_active(self.key.path) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        state.flow.buffer_budget = None;
        paths.active.insert(self.key.path, state.flow);
        Ok(())
    }

    fn promote_version(&self) -> io::Result<()> {
        let paths = self
            .paths
            .upgrade()
            .ok_or(io::ErrorKind::ConnectionAborted)?;
        self.promote(&mut paths.lock().expect("JLS upstream paths"))
    }

    fn sent_migration_reply(&self, paths: &mut ForwardPaths) {
        let Some(state) = paths.probing.get_mut(&self.key) else {
            return;
        };
        if state.flow.sequence != self.sequence {
            return;
        }
        if state.validation == Validation::ClientFollowup {
            let _ = self.promote(paths);
        } else {
            state.validation = Validation::ReplyRelayed;
        }
    }
}

pub(super) struct ReplyDatagram {
    path: Path,
    payload: Vec<u8>,
    probe: Option<ProbeReply>,
}

impl ReplyDatagram {
    pub(super) fn poll_send(
        &self,
        send: impl FnOnce(&Transmit<'_>) -> Poll<io::Result<()>>,
    ) -> Poll<()> {
        let transmit = Transmit {
            destination: self.path.remote,
            src_ip: self.path.local,
            ecn: None,
            contents: &self.payload,
            segment_size: None,
        };
        let Some(probe) = &self.probe else {
            return send(&transmit).map(|_| ());
        };
        let Some(paths) = probe.paths.upgrade() else {
            return Poll::Ready(());
        };
        // Record the relay before the listener can process the client's reply to it.
        let mut paths = paths.lock().expect("JLS upstream paths");
        if !probe.current(&paths) {
            return Poll::Ready(());
        }
        let result = send(&transmit);
        if matches!(result, Poll::Ready(Ok(()))) && probe.key.kind == ProbeKind::Migration {
            probe.sent_migration_reply(&mut paths);
        }
        result.map(|_| ())
    }
}

pub(super) struct Forwarder {
    paths: Arc<Mutex<ForwardPaths>>,
    incoming: mpsc::Sender<FallbackFlow>,
    replies: mpsc::Sender<ReplyDatagram>,
    rate_limit: u64,
}

struct QueuedPacket {
    data: Vec<u8>,
    _budget: Option<OwnedSemaphorePermit>,
    follows_reply: bool,
}

struct ForwardPath {
    sequence: u64,
    sender: mpsc::Sender<QueuedPacket>,
    limiter: RateLimit,
    buffer_budget: Option<Arc<Semaphore>>,
    reading: Option<Arc<AtomicBool>>,
}

impl ForwardPath {
    fn enqueue(
        &mut self,
        first: &[u8],
        rest: &[u8],
        rate_limit: bool,
        follows_reply: bool,
    ) -> bool {
        let size = first.len() + rest.len();
        if rate_limit && !self.limiter.allow(size) {
            return false;
        }
        let Ok(permit) = self.sender.try_reserve() else {
            return false;
        };
        let budget = if let Some(budget) = &self.buffer_budget {
            let Ok(reservation) = budget.clone().try_acquire_many_owned(size as u32) else {
                return false;
            };
            Some(reservation)
        } else {
            None
        };
        let mut data = Vec::with_capacity(size);
        data.extend_from_slice(first);
        data.extend_from_slice(rest);
        permit.send(QueuedPacket {
            data,
            _budget: budget,
            follows_reply,
        });
        true
    }
}

impl Forwarder {
    pub(super) fn new(
        rate_limit: u64,
    ) -> (
        Self,
        mpsc::Receiver<FallbackFlow>,
        mpsc::Receiver<ReplyDatagram>,
    ) {
        let (incoming, flows) = mpsc::channel(MAX_FALLBACK_FLOWS);
        let (replies, outgoing) = mpsc::channel(FALLBACK_QUEUE);
        (
            Self {
                paths: Arc::new(Mutex::new(ForwardPaths::new())),
                incoming,
                replies,
                rate_limit,
            },
            flows,
            outgoing,
        )
    }

    fn open(&self, path: Path, sequence: u64, probe: Option<Probe>) -> (ForwardPath, FallbackFlow) {
        let (sender, packets) = mpsc::channel(FALLBACK_QUEUE);
        let reading = probe.map(|_| Arc::new(AtomicBool::new(false)));
        let flow = ForwardPath {
            sequence,
            sender,
            limiter: RateLimit::bandwidth(self.rate_limit),
            buffer_budget: probe.map(|_| Arc::new(Semaphore::new(PROBE_BYTES))),
            reading: reading.clone(),
        };
        let fallback = FallbackFlow {
            packets,
            reading,
            reply: FallbackReply {
                path,
                sender: self.replies.clone(),
                limiter: Arc::new(Mutex::new(RateLimit::bandwidth(self.rate_limit))),
                probe: probe.map(|key| ProbeReply {
                    key,
                    sequence,
                    paths: Arc::downgrade(&self.paths),
                }),
                follows_reply: false,
            },
        };
        (flow, fallback)
    }

    fn open_probe(&self, probe: Probe, data: &[u8]) {
        let mut paths = self.paths.lock().expect("JLS upstream paths");
        paths.prune();
        if let Some(flow) = paths.active.get_mut(&probe.path) {
            flow.enqueue(data, &[], true, false);
            return;
        }
        if let Some(state) = paths.probing.get_mut(&probe) {
            Self::enqueue_probe(state, data);
            return;
        }
        if !paths.admit_probe(probe) {
            return;
        }
        let (mut flow, fallback) = self.open(probe.path, paths.next_sequence(), Some(probe));
        if !flow.enqueue(data, &[], false, false) || self.incoming.try_send(fallback).is_err() {
            return;
        }
        paths.replace_probe(probe);
        paths.probing.insert(
            probe,
            TentativePath {
                flow,
                validation: Validation::Unanswered,
            },
        );
    }

    fn enqueue_probe(state: &mut TentativePath, data: &[u8]) {
        let queued = FALLBACK_QUEUE - state.flow.sender.capacity();
        let rate_limit = state
            .flow
            .reading
            .as_ref()
            .is_some_and(|reading| reading.load(Ordering::Relaxed));
        if queued < PROBE_QUEUE {
            state.flow.enqueue(
                data,
                &[],
                rate_limit,
                state.validation == Validation::ReplyRelayed,
            );
        }
    }
}

impl JlsPacketForwarder for Forwarder {
    fn start(
        &self,
        remote: SocketAddr,
        local: Option<IpAddr>,
        data: &[u8],
        packets: &[ProtoTransmit],
    ) {
        let mut paths = self.paths.lock().expect("JLS upstream paths");
        paths.prune();
        let path = Path { remote, local };
        if !paths.admit_active(path) {
            return;
        }
        let (mut flow, fallback) = self.open(path, paths.next_sequence(), None);
        // Captured datagrams precede the ongoing rate limit.
        let mut remaining = data;
        for packet in packets {
            let (datagram, rest) = remaining.split_at(packet.size);
            if !flow.enqueue(datagram, &[], false, false) {
                break;
            }
            remaining = rest;
        }
        if self.incoming.try_send(fallback).is_ok() {
            paths.active.insert(path, flow);
        }
    }

    fn probe(
        &self,
        remote: SocketAddr,
        local: Option<IpAddr>,
        version: u32,
        source: ConnectionId,
        data: &[u8],
    ) {
        self.open_probe(
            Probe {
                path: Path { remote, local },
                kind: ProbeKind::Version { version, source },
            },
            data,
        );
    }

    fn probe_path(&self, remote: SocketAddr, local: Option<IpAddr>, data: &[u8]) {
        self.open_probe(
            Probe {
                path: Path { remote, local },
                kind: ProbeKind::Migration,
            },
            data,
        );
    }

    fn forward(
        &self,
        remote: SocketAddr,
        local: Option<IpAddr>,
        first: &[u8],
        rest: &[u8],
    ) -> bool {
        let mut paths = self.paths.lock().expect("JLS upstream paths");
        let path = Path { remote, local };
        if let Some(flow) = paths.active.get_mut(&path)
            && !flow.sender.is_closed()
        {
            flow.enqueue(first, rest, true, false);
            return true;
        }
        if first.first().is_some_and(|byte| byte & 0x80 == 0)
            && let Some(state) = paths.probing.get_mut(&Probe {
                path,
                kind: ProbeKind::Migration,
            })
            && !state.flow.sender.is_closed()
        {
            // A short header consumes the rest of its datagram in the QUIC decoder.
            debug_assert!(rest.is_empty());
            Self::enqueue_probe(state, first);
            return true;
        }
        false
    }
}

struct RateLimit {
    units_per_second: f64,
    burst: f64,
    available: f64,
    updated: Instant,
}

impl RateLimit {
    fn new(units_per_second: f64, burst: f64) -> Self {
        Self {
            units_per_second,
            burst,
            available: burst,
            updated: Instant::now(),
        }
    }

    fn bandwidth(bits_per_second: u64) -> Self {
        let bytes_per_second = bits_per_second as f64 / 8.0;
        Self::new(bytes_per_second, (bytes_per_second * 0.01).max(MIN_BURST))
    }

    fn has_budget(&mut self, size: usize) -> bool {
        if self.units_per_second == 0.0 {
            return true;
        }
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        self.updated = now;
        self.available = (self.available + elapsed * self.units_per_second).min(self.burst);
        self.available >= size as f64
    }

    fn allow(&mut self, size: usize) -> bool {
        if !self.has_budget(size) {
            return false;
        }
        if self.units_per_second != 0.0 {
            self.available -= size as f64;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn migration_requires_a_relayed_reply_and_a_successful_followup() {
        let (forwarder, mut flows, mut replies) = Forwarder::new(0);
        let old = SocketAddr::from(([127, 0, 0, 1], 1200));
        let remote = SocketAddr::from(([127, 0, 0, 1], 1201));
        let packet = [0x40; 32];
        forwarder.start(
            old,
            None,
            &packet,
            &[ProtoTransmit {
                destination: old,
                ecn: None,
                size: packet.len(),
                segment_size: None,
                src_ip: None,
            }],
        );
        let mut established = flows.try_recv().unwrap();
        assert_eq!(established.recv().await.unwrap().0, packet);

        forwarder.probe_path(remote, None, &packet);
        let mut candidate = flows.try_recv().unwrap();
        let path = Path {
            remote,
            local: None,
        };
        let probe = Probe {
            path,
            kind: ProbeKind::Migration,
        };
        let tentative = || forwarder.paths.lock().unwrap().probing.contains_key(&probe);
        let (_, first) = candidate.recv().await.unwrap();
        first.uploaded();
        first.send(packet.to_vec()).await.unwrap();
        let outgoing = replies.try_recv().unwrap();
        assert!(outgoing.poll_send(|_| Poll::Pending).is_pending());

        assert!(forwarder.forward(remote, None, &packet, &[]));
        let (_, before_reply) = candidate.recv().await.unwrap();
        assert!(outgoing.poll_send(|_| Poll::Ready(Ok(()))).is_ready());
        before_reply.uploaded();
        first.send(packet.to_vec()).await.unwrap();
        assert!(
            replies
                .try_recv()
                .unwrap()
                .poll_send(|_| Poll::Ready(Ok(())))
                .is_ready()
        );
        assert!(tentative());

        assert!(forwarder.forward(remote, None, &packet, &[]));
        let (_, followup) = candidate.recv().await.unwrap();
        first.send(packet.to_vec()).await.unwrap();
        assert!(
            replies
                .try_recv()
                .unwrap()
                .poll_send(|_| Poll::Ready(Ok(())))
                .is_ready()
        );
        assert!(tentative());

        followup.uploaded();
        first.send(packet.to_vec()).await.unwrap();
        assert!(
            replies
                .try_recv()
                .unwrap()
                .poll_send(|_| Poll::Ready(Err(io::ErrorKind::Other.into())))
                .is_ready()
        );
        assert!(tentative());
        first.send(packet.to_vec()).await.unwrap();
        assert!(
            replies
                .try_recv()
                .unwrap()
                .poll_send(|_| Poll::Ready(Ok(())))
                .is_ready()
        );
        assert!(!tentative());
        assert!(forwarder.paths.lock().unwrap().active.contains_key(&path));

        assert!(forwarder.forward(old, None, &packet, &[]));
        assert_eq!(established.recv().await.unwrap().0, packet);
    }
}
