// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A serialized ZeroTier leaf. The embedding application owns all sockets,
//! supplies monotonic receive times and drains actions outside the node lock.

use crate::{
    Identity, Result, address_bytes,
    fragment::{self, Path, Reassembler},
    is_reserved,
    packet::{self, INVALID, Keys, Packet, Protection, verb},
    state::{CLEANUP_INTERVAL, MAX_PATHS, Store, Version},
    wire::{Reader, append_socket},
    world::{MOON, PLANET, Root, World},
};
pub use mahoro_zerotier_bonding::PathKey;
use mahoro_zerotier_bonding::{
    Bond, PATH_ACTIVE, PATH_EXPIRATION, PathState, Policy, packet_flow_id, packet_network_id,
};
use mahoro_zerotier_transport::path_scope;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

mod credentials;
mod diagnostics;
mod discovery;
use diagnostics::{IncomingResult, Rejection};
mod frames;
mod handshake;
mod hints;
mod multicast;
mod network;
pub use network::Failure;
use network::Network;
use std::sync::Arc;
mod paths;
mod routes;
mod routing;

pub const UNKNOWN: &str = "unknown ZeroTier peer";
pub const COLLISION: &str = "ZeroTier identity collision";
const MAX_PEERS: usize = 4096;
const ANY: i64 = -1;
const SECOND: Duration = Duration::from_secs(1);
const WHOIS_RETRY: Duration = Duration::from_millis(500);
const PEER_EXPIRATION: Duration = Duration::from_secs(500);
const QUEUE_EXPIRATION: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct Options {
    pub identity: Option<Identity>,
    pub planet: Option<World>,
    pub orbits: Vec<(u64, u64)>,
    pub store: Store,
    pub low_bandwidth: bool,
    pub encrypted_hello: bool,
    pub physical_mtu: usize,
    pub bonding: Bond,
    /// Current interface endpoints, sampled only for a trusted peer when due.
    pub direct_paths: Option<Arc<dyn Fn() -> Vec<SocketAddr> + Send + Sync>>,
    pub remote_trace_target: u64,
    pub remote_trace_level: u64,
    /// Queue incoming diagnostic records as events for the embedding application.
    pub receive_remote_traces: bool,
}

pub enum Event {
    Frame(crate::iplink::Frame),
    Configured(Arc<crate::config::Config>),
    NetworkFailure(Failure),
    Send(PathKey, Vec<u8>),
    Online(bool),
    Collision,
    RemoteTrace {
        origin: u64,
        data: Vec<u8>,
    },
    PeerLearned {
        address: u64,
        root: bool,
    },
    PathLearned {
        address: u64,
        path: PathKey,
    },
    /// A zero path count denotes an upstream relay. A single direct path
    /// carries its physical endpoint, bonded delivery carries the path count.
    PeerRouteChanged {
        address: u64,
        endpoint: Option<SocketAddr>,
        path_count: usize,
    },
    LocalSurfaceChanged {
        reporter: u64,
        moon: bool,
        endpoint: SocketAddr,
        previous_endpoint: SocketAddr,
        path_count: usize,
    },
}

struct Peer {
    identity: Identity,
    keys: Keys,
    bond: Bond,
    version: Version,
    last_receive: Option<Instant>,
    last_traffic: Option<Instant>,
    last_hello: Option<Instant>,
    last_path_push: Option<Instant>,
    push_window: hints::PushWindow,
    routes: routes::Reports,
    probes: BTreeMap<PathKey, Instant>,
    echo: BTreeMap<PathKey, Instant>,
    whois: Option<Instant>,
}

struct Pending {
    verb: u8,
    peer: u64,
    sent: Instant,
    path: Option<PathKey>,
    priority: i32,
    network: u64,
    generation: u64,
    // Only broadcast user frames require a separate reply per output path.
    replies: Vec<PathKey>,
}

struct Outgoing {
    pending: Option<Pending>,
    packet: Packet,
    flow: i32,
    created: Instant,
}

struct Incoming {
    path: PathKey,
    packet: Packet,
    received: Instant,
    tried: Instant,
}

pub struct Node {
    trace: crate::trace::Trace,
    surfaces: discovery::Surfaces,
    network: Network,
    options: Options,
    local: Identity,
    planet: World,
    moons: BTreeMap<u64, World>,
    seeds: BTreeMap<u64, u64>,
    peers: BTreeMap<u64, Peer>,
    wire_users: HashMap<PathKey, BTreeSet<u64>>,
    pending: HashMap<u64, Pending>,
    requests: VecDeque<(u64, u64)>,
    generation: u64,
    whois: BTreeMap<u64, Instant>,
    incoming: VecDeque<Incoming>,
    outgoing: VecDeque<Outgoing>,
    actions: routes::Actions,
    fragments: Reassembler,
    checks: HashMap<u16, Instant>,
    last_maintenance: Option<Instant>,
    last_contact: Option<Instant>,
    last_online: Option<Instant>,
    now: Instant,
    wall: u64,
}

fn elapsed(now: Instant, when: Option<Instant>) -> Duration {
    when.map_or(Duration::MAX, |t| now.saturating_duration_since(t))
}

fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn reply_header(packet: &Packet) -> Vec<u8> {
    let mut payload = vec![packet.verb()];
    payload.extend_from_slice(&packet.id().to_be_bytes());
    payload
}

impl Node {
    pub fn new(mut options: Options) -> Result<Self> {
        if options.physical_mtu == 0 {
            options.physical_mtu = packet::DEFAULT_PHYSICAL_MTU;
        }
        if !(packet::MIN_PHYSICAL_MTU..=packet::MAX_PHYSICAL_MTU).contains(&options.physical_mtu) {
            return Err(format!(
                "ZeroTier physical MTU must be between {} and {}",
                packet::MIN_PHYSICAL_MTU,
                packet::MAX_PHYSICAL_MTU
            ));
        }
        let local = match options.identity.take() {
            Some(id) => {
                if !id.has_private() {
                    return Err("ZeroTier identity has no private key".into());
                }
                id.validate()?;
                id
            }
            None => options.store.identity()?,
        };
        let mut planet = match options.planet.take() {
            Some(world) if world.kind == PLANET => {
                world.validate_roots()?;
                world
            }
            Some(_) => return Err("invalid ZeroTier world".into()),
            None => World::default_planet()?,
        };
        if let Some(cached) = options.store.world(None)
            && cached.id == planet.id
            && cached.timestamp >= planet.timestamp
        {
            planet = cached;
        }
        let mut moons = BTreeMap::new();
        let mut seeds = BTreeMap::new();
        for (world, seed) in std::mem::take(&mut options.orbits) {
            if world == 0 || (seed != 0 && is_reserved(seed)) {
                return Err("invalid ZeroTier world".into());
            }
            if let Some(cached) = options.store.world(Some(world)) {
                moons.insert(world, cached);
            } else if seed != 0 {
                seeds.insert(world, seed);
            }
        }
        let mut node = Self {
            trace: crate::trace::Trace::new(
                local.address,
                options.remote_trace_target,
                options.remote_trace_level,
            )?,
            surfaces: discovery::Surfaces::default(),
            network: Network::default(),
            options,
            local,
            planet,
            moons,
            seeds,
            peers: BTreeMap::new(),
            wire_users: HashMap::new(),
            pending: HashMap::new(),
            requests: VecDeque::new(),
            generation: 0,
            whois: BTreeMap::new(),
            incoming: VecDeque::new(),
            outgoing: VecDeque::new(),
            actions: routes::Actions::default(),
            fragments: Reassembler::default(),
            checks: HashMap::new(),
            last_maintenance: None,
            last_contact: None,
            last_online: None,
            now: Instant::now(),
            wall: timestamp(),
        };
        node.refresh_roots()?;
        Ok(node)
    }

    pub fn address(&self) -> u64 {
        self.local.address
    }
    pub fn online(&self) -> bool {
        self.last_online.is_some()
    }
    pub fn identity(&self) -> Identity {
        self.local.public()
    }
    pub fn peer(&self, address: u64) -> Option<&Identity> {
        self.peers.get(&address).map(|peer| &peer.identity)
    }
    pub fn save(&mut self) {
        for peer in self
            .peers
            .values()
            .filter(|peer| !peer.bond.root)
            .take(MAX_PEERS)
        {
            let _ = self.options.store.save_peer(
                &peer.identity,
                peer.version,
                peer.bond.paths.keys().map(|path| path.endpoint),
            );
        }
    }
    pub fn rotate_identity(&mut self) -> Result<()> {
        self.options.store.rotate_identity()
    }

    fn roots(&self) -> impl Iterator<Item = &Root> {
        self.planet
            .roots
            .iter()
            .chain(self.moons.values().flat_map(|world| world.roots.iter()))
    }
    fn refresh_roots(&mut self) -> Result<()> {
        for peer in self.peers.values_mut() {
            peer.bond.root = false;
        }
        let roots: Vec<_> = self.roots().map(|root| root.identity.clone()).collect();
        for id in roots {
            self.learn(id, true, Version::default())?;
        }
        Ok(())
    }
    fn add_world(&mut self, world: World) -> Result<()> {
        world.validate_roots()?;
        let accepted = match world.kind {
            PLANET => self.planet.accepts(&world),
            MOON => match self.moons.get(&world.id) {
                Some(current) => current.accepts(&world),
                None => self.seeds.get(&world.id).is_some_and(|seed| {
                    world
                        .roots
                        .iter()
                        .any(|root| root.identity.address == *seed)
                }),
            },
            _ => false,
        };
        if !accepted {
            return Err("invalid ZeroTier world".into());
        }
        let _ = self.options.store.save_world(&world);
        if world.kind == PLANET {
            self.planet = world;
        } else {
            self.seeds.remove(&world.id);
            self.moons.insert(world.id, world);
        }
        self.refresh_roots()
    }
    fn remove_peer(&mut self, address: u64) {
        self.network.credentials.remove_peer(address);
        if let Some(peer) = self.peers.remove(&address)
            && !peer.bond.root
        {
            let _ = self.options.store.save_peer(
                &peer.identity,
                peer.version,
                peer.bond.paths.keys().map(|path| path.endpoint),
            );
        }
        self.pending.retain(|_, p| p.peer != address);
        self.whois.remove(&address);
    }
    fn learn(&mut self, identity: Identity, root: bool, version: Version) -> Result<()> {
        let address = identity.address;
        if address == self.address() {
            return Ok(());
        }
        if let Some(peer) = self.peers.get_mut(&address) {
            if peer.identity.public_key() != identity.public_key() {
                return Err(COLLISION.into());
            }
            peer.bond.root |= root;
            return Ok(());
        }
        let keys = Keys::new(self.local.agree(&identity)?);
        if !root && self.peers.len() >= MAX_PEERS {
            let learned = self.peers.iter().filter(|(_, p)| !p.bond.root);
            if learned.clone().count() >= MAX_PEERS
                && let Some((&oldest, _)) = learned.min_by_key(|(_, peer)| peer.last_receive)
            {
                self.remove_peer(oldest);
            }
        }
        self.peers.insert(
            address,
            Peer {
                identity: identity.public(),
                keys,
                version,
                bond: self.options.bonding.for_peer(None, None, root)?,
                last_receive: None,
                last_traffic: None,
                last_hello: None,
                last_path_push: None,
                push_window: hints::PushWindow::default(),
                routes: routes::Reports::default(),
                probes: BTreeMap::new(),
                echo: BTreeMap::new(),
                whois: None,
            },
        );
        self.actions.push_back(Event::PeerLearned { address, root });
        self.whois.remove(&address);
        Ok(())
    }

    fn lookup(&mut self, address: u64) -> bool {
        if address == self.address() || is_reserved(address) {
            return false;
        }
        if self.peers.contains_key(&address) {
            return true;
        }
        let Some(cached) = self.options.store.peer(address) else {
            return false;
        };
        if self.learn(cached.identity, false, cached.version).is_err() {
            return false;
        }
        for endpoint in cached.endpoints {
            if self.path_allowed(address, endpoint) {
                let _ = self.hello(
                    address,
                    PathKey {
                        local_socket: ANY,
                        endpoint,
                    },
                    1,
                    0,
                );
            }
        }
        true
    }

    // Wire activity is shared by peers using the same physical socket and endpoint.
    fn mark_wire(&mut self, path: PathKey, incoming: bool) {
        if let Some(users) = self.wire_users.get(&path) {
            for user in users {
                if let Some(state) = self
                    .peers
                    .get_mut(user)
                    .and_then(|p| p.bond.paths.get_mut(&path))
                {
                    if incoming {
                        state.last_wire_receive = Some(self.now);
                    } else {
                        state.last_wire_send = Some(self.now);
                    }
                }
            }
        }
    }

    /// Process exactly one physical datagram. All other inputs are deferred
    /// until authenticated and the relevant peer identity is known.
    pub fn process(&mut self, path: PathKey, data: Vec<u8>, now: Instant) -> Result<()> {
        self.now = now;
        self.wall = timestamp();
        self.mark_wire(path, true);
        let key = Path {
            socket: path.local_socket,
            remote: path.endpoint,
        };
        // Reassembly consumes its input. Only a trace-enabled node needs
        // to retain the wire header to describe a malformed fragment.
        let header = if self.options.remote_trace_target != 0
            && self.options.remote_trace_level >= crate::trace::DEBUG
            && data.len() <= packet::MAX_SIZE
        {
            data.first_chunk::<{ packet::MIN_SIZE }>().copied()
        } else {
            None
        };
        let wire = match self.fragments.accept(self.address(), key, data, now) {
            Ok(Some(wire)) => wire,
            Ok(None) => return Ok(()),
            Err(error) => {
                if let Some(header) = header {
                    self.trace_messages(self.trace.invalid_packet(path, &header, &error));
                }
                return Err(error);
            }
        };
        let path = PathKey {
            local_socket: wire.path.socket,
            endpoint: wire.path.remote,
        };
        let packet = Packet::parse(wire.data)?;
        self.receive(
            Incoming {
                path,
                packet,
                received: wire.received_at,
                tried: now,
            },
            true,
        )
    }

    fn receive(&mut self, mut incoming: Incoming, initial: bool) -> Result<()> {
        let path = incoming.path;
        let error = match self.dispatch_incoming(path, &mut incoming.packet) {
            Ok(()) => return Ok(()),
            Err(Rejection::Reported(error)) => return Err(error),
            Err(Rejection::Invalid(error)) => error,
        };
        if error == UNKNOWN {
            let packet = &incoming.packet;
            let source = packet.source();
            if self.incoming.len() < 32
                && !self
                    .incoming
                    .iter()
                    .any(|item| item.packet.source() == source && item.packet.id() == packet.id())
            {
                incoming.tried = self.now;
                self.incoming.push_back(incoming);
                self.query(source);
            }
        } else if initial {
            self.trace_messages(
                self.trace
                    .invalid_packet(path, incoming.packet.bytes(), &error),
            );
        }
        Err(error)
    }

    fn dispatch_incoming(&mut self, path: PathKey, packet: &mut Packet) -> IncomingResult {
        let source = packet.source();
        if packet.destination() != self.address() || source == self.address() {
            return Err(INVALID.into());
        }
        if packet.cipher() == 0 && !packet.extended() && packet.verb() == verb::HELLO {
            return self.handle_hello(path, packet, false);
        }
        // Mihomo does not configure unencrypted trusted physical paths.
        if packet.cipher() == 2 {
            return Err(self.reject_auth(path, packet, "path not trusted", INVALID.into()));
        }
        if !self.lookup(source) {
            return Err(UNKNOWN.into());
        }
        if let Err(error) = packet.open(&self.peers[&source].keys, &self.local) {
            if let Some(peer) = self.peers.get_mut(&source)
                && peer.bond.policy() != Policy::None
                && let Some(state) = peer.bond.paths.get_mut(&path)
            {
                state.packet_error = state.packet_error * 0.984375 + 0.015625;
            }
            return Err(self.reject_auth(path, packet, "invalid MAC", error));
        }
        packet.uncompress()?;
        let kind = packet.verb();
        match kind {
            verb::HELLO => self.handle_hello(path, packet, true)?,
            verb::OK => {
                if !self.handle_ok(path, packet)? {
                    return Ok(());
                }
            }
            verb::WHOIS => {
                let peer = self.peers.get_mut(&source).ok_or(UNKNOWN)?;
                if elapsed(self.now, peer.whois) < Duration::from_millis(100) {
                    return Ok(());
                }
                peer.whois = Some(self.now);
                self.answer_query(path, packet)?;
            }
            verb::ECHO => {
                let peer = self.peers.get_mut(&source).ok_or(UNKNOWN)?;
                if elapsed(self.now, peer.echo.get(&path).copied()) < SECOND / 6 {
                    return Ok(());
                }
                if peer.echo.len() >= MAX_PATHS
                    && !peer.echo.contains_key(&path)
                    && let Some((&oldest, _)) = peer.echo.iter().min_by_key(|(_, t)| **t)
                {
                    peer.echo.remove(&oldest);
                }
                peer.echo.insert(path, self.now);
                let mut payload = reply_header(packet);
                payload.extend_from_slice(packet.payload());
                self.reply(path, source, verb::OK, &payload)?;
            }
            verb::MULTICAST_LIKE => self.multicast_like(source, packet.payload())?,
            verb::MULTICAST_GATHER => self.handle_gather(path, packet)?,
            verb::FRAME | verb::EXT_FRAME | verb::MULTICAST_FRAME => {
                if !self.receive_frame(path, packet)? {
                    return Ok(());
                }
            }
            verb::NETWORK_CREDENTIALS => {
                if !self.handle_credentials(source, packet.payload())? {
                    return Ok(());
                }
            }
            verb::NETWORK_CONFIG => self.config_chunk(path, packet, packet.payload(), true)?,
            verb::NETWORK_CONFIG_REQUEST => {
                let mut payload = reply_header(packet);
                payload.push(5);
                payload.extend_from_slice(packet.payload().get(..8).ok_or(INVALID)?);
                self.reply(path, source, verb::ERROR, &payload)?;
            }
            verb::ERROR => self.handle_error(packet)?,
            verb::RENDEZVOUS => self.rendezvous(path, packet)?,
            verb::PUSH_DIRECT_PATHS => self.pushed_paths(path, packet)?,
            verb::REMOTE_TRACE => self.deliver_trace(packet),
            verb::ACK => return Ok(()),
            verb::QOS_MEASUREMENT => {
                self.peers.get_mut(&source).ok_or(UNKNOWN)?.bond.handle_qos(
                    path,
                    packet.payload(),
                    self.now,
                );
                return Ok(());
            }
            verb::PATH_NEGOTIATION => {
                self.peers
                    .get_mut(&source)
                    .ok_or(UNKNOWN)?
                    .bond
                    .handle_negotiation(
                        path,
                        packet.payload(),
                        self.now,
                        self.local.address,
                        source,
                    );
                return Ok(());
            }
            _ => {}
        }
        if let Some(peer) = self.peers.get_mut(&source) {
            peer.bond.record_incoming(
                path,
                packet.id(),
                kind,
                packet_flow_id(kind, packet.payload()),
                self.now,
            );
        }
        if kind != verb::OK && packet.hops() == 0 {
            self.observe(
                source,
                path,
                kind,
                packet.id(),
                packet_network_id(kind, packet.payload()),
            );
        }
        self.received(source, kind);
        Ok(())
    }

    fn received(&mut self, address: u64, kind: u8) {
        if let Some(peer) = self.peers.get_mut(&address) {
            peer.last_receive = Some(self.now);
            if matches!(
                kind,
                verb::FRAME
                    | verb::EXT_FRAME
                    | verb::NETWORK_CONFIG
                    | verb::NETWORK_CONFIG_REQUEST
                    | verb::MULTICAST_FRAME
            ) {
                peer.last_traffic = Some(self.now);
            }
            if peer.bond.root && self.last_online.replace(self.now).is_none() {
                self.actions.push_back(Event::Online(true));
            }
        }
    }
}

impl Node {
    pub fn send_echo(&mut self, address: u64, payload: &[u8]) -> Result<()> {
        if !self.lookup(address) {
            return Err(UNKNOWN.into());
        }
        let packet = Packet::new(address, self.address(), verb::ECHO, payload)?;
        let pending = self.request(&packet, None, 1, 0);
        self.send(packet, Some(pending))
    }
}
