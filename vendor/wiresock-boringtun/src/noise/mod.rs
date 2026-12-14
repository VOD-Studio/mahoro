// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod amnezia;
#[cfg(test)]
pub(crate) mod auto_imitation_fixtures;
#[cfg(test)]
mod auto_imitation_tests;
pub mod errors;
pub mod handshake;
// `pub(crate)` rather than private: `device::probe_reply` builds the replies
// from the same modules that generate the outbound cover traffic, which is the
// whole point -- a classifier and a responder that share a parser cannot drift
// apart. Still crate-private, so none of it is public API.
pub(crate) mod imitation;
pub mod rate_limiter;

// AmneziaWG 3.0 header protection: ChaCha20 keystream mask, nonce from the junk prefix.
pub mod header_protection;
// Receiving a datagram whose shape fits more than one packet kind. Crate-wide
// because the device's anonymous ingress drives it too.
#[cfg(test)]
mod disable_cookies_tests;
#[cfg(test)]
mod hp_imitation_policy_tests;
pub(crate) mod inbound;
#[cfg(test)]
mod live_reframe_tests;
#[cfg(test)]
mod random_trailers_tests;
#[cfg(test)]
mod receive_metadata_tests;
#[cfg(test)]
mod upstream_collision_tests;
// R3 write admission, owned drain, burst lifecycle and burst-output goldens.
#[cfg(test)]
mod burst_lifecycle_tests;
#[cfg(test)]
mod jc_golden_tests;
#[cfg(test)]
mod write_admission_tests;
// A peer's initiation neither selects its responder session nor overwrites
// the selected one (LC-REV-01).
#[cfg(test)]
mod session_preservation_tests;
// QUIC Initial imitation generator (always compiled; pulls in `aes`).
pub(crate) mod quic;
mod session;
// Widened ahead of the AmneziaWG 3.0 tunable-timer comparison in `device::api`;
// no consumer outside `noise` on this branch yet. Present tense would be a claim
// this tree does not support -- this PR is mergeable to master on its own.
pub(crate) mod timers;
// What one operation did, for the C `wireguard_*_ex` entry points.
pub(crate) mod op_report;
// What one operation may produce, from the same entry points.
pub(crate) mod budget;
// DPLPMTUD E control: crate-private codec and per-peer context; no public entry point yet.
pub(crate) mod pmtu_control;
#[cfg(test)]
mod pmtu_control_tests;

use amnezia::AmneziaConfig;
use budget::{ControlOutput, OutputBudget};
use handshake::ObfuscationRanges;
use op_report::{event, PacketKind};

use crate::noise::errors::WireGuardError;
use crate::noise::handshake::Handshake;
use crate::noise::inbound::Inbound;
use crate::noise::rate_limiter::{RateLimiter, Source};
pub use crate::noise::timers::normalize_persistent_keepalive_range;
use crate::noise::timers::{TimerName, Timers};
use crate::x25519;

use std::collections::VecDeque;
use std::convert::{TryFrom, TryInto};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::Duration;

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;
#[cfg(feature = "mock-instant")]
use mock_instant::thread_local::Instant;

/// The default value to use for rate limiting, when no other rate limiter is defined
const PEER_HANDSHAKE_RATE_LIMIT: u64 = 10;

/// What [`Tunn::try_set_obfuscation`] answers while a DPLPMTUD owning context
/// is attached (R3 section 9): profile replacement needs an explicit detach.
pub const PMTU_API_REQUIRED: &str = "DPLPMTUD owning API required";

const IPV4_MIN_HEADER_SIZE: usize = 20;
const IPV4_LEN_OFF: usize = 2;
const IPV4_SRC_IP_OFF: usize = 12;
const IPV4_DST_IP_OFF: usize = 16;
const IPV4_IP_SZ: usize = 4;

const IPV6_MIN_HEADER_SIZE: usize = 40;
const IPV6_LEN_OFF: usize = 4;
const IPV6_SRC_IP_OFF: usize = 8;
const IPV6_DST_IP_OFF: usize = 24;
const IPV6_IP_SZ: usize = 16;

const IP_LEN_SZ: usize = 2;

const MAX_QUEUE_DEPTH: usize = 256;
/// number of sessions in the ring, better keep a PoT
const N_SESSIONS: usize = 8;

#[derive(Debug)]
pub enum TunnResult<'a> {
    Done,
    Err(WireGuardError),
    WriteToNetwork(&'a mut [u8]),
    WriteToTunnelV4(&'a mut [u8], Ipv4Addr),
    WriteToTunnelV6(&'a mut [u8], Ipv6Addr),
}

/// What a received datagram was accepted as, from
/// [`Tunn::decapsulate_from_with_metadata`].
///
/// `Some(kind)` means the tunnel accepted the datagram as `kind`: it
/// authenticated as that message under the tunnel's keys and was not a
/// replay. It is the only reading of the datagram the tunnel acted on. It
/// does **not** by itself mean the peer was authenticated: a
/// [`Self::CookieReply`] is accepted without proving anything about the
/// peer, and only [`Self::moves_endpoint`] says that.
///
/// It also does not mean the commit that followed succeeded. The kind is
/// reported whatever the receive returned, for example `Some(Transport)` with
/// `Err(InvalidPacket)` for an authenticated frame whose decrypted packet is
/// malformed. A handshake message whose answer cannot fit `dst` is refused
/// before it is authenticated, so it returns no kind.
///
/// This is the fact the C `wireguard_read_ex` reports, recorded at the same
/// point by the same code: `Some` is `WIREGUARD_EV_INPUT_ACCEPTED`,
/// [`Self::moves_endpoint`] is `WIREGUARD_EV_PEER_AUTHENTICATED`, and
/// [`Self::Transport`] covers both `WIREGUARD_PACKET_TRANSPORT_DATA` and
/// `WIREGUARD_PACKET_TRANSPORT_KEEPALIVE` (a keepalive returns `Done`).
/// More kinds may be added, so the enum is `#[non_exhaustive]`.
///
/// The metadata receive never drains: an empty datagram returns
/// `(TunnResult::Done, None)`. After a `WriteToNetwork`, repeat the drain
/// through [`Tunn::decapsulate`] or [`Tunn::decapsulate_from`] with an empty
/// slice, as before; repeating the metadata call instead leaves queued
/// packets queued.
///
/// A caller that learns a peer endpoint from the kind must require
/// [`Self::moves_endpoint`] *and* a result that is not a [`TunnResult::Err`].
/// That is the in-tree device's rule. It is slightly stricter than Linux and
/// wireguard-go, which also roam on an authenticated transport frame whose
/// decrypted packet is malformed (here `Some(Transport)` with
/// `Err(InvalidPacket)`); the peer's next valid frame roams either way.
/// This API performs no path bookkeeping. When the in-tree device accepts a
/// peer-authenticating datagram from a new source endpoint (a new port
/// counts), it restarts the tunnel's UDP-size window before the commit,
/// restores the old window if the commit fails, and drops a pending Auto
/// imitation hint once the commit succeeds. This API does none of that. An
/// embedder that adopts an endpoint keeps the old path's window, which only
/// ever grows, until a reset; with RandomTrailers on, the handshake suffixes
/// and transport padding it sizes can stay wider than anything the new path
/// has carried. It can also keep an Auto hint keyed on the old source IP
/// across a same-IP/different-port roam. Accept that camouflage divergence,
/// or ask for a public path-transition API if exact device parity matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthenticatedPacketKind {
    /// A handshake initiation accepted by the Noise handshake.
    HandshakeInitiation,
    /// A handshake response accepted by the Noise handshake.
    HandshakeResponse,
    /// A transport frame whose AEAD tag and replay window accepted it.
    Transport,
    /// A cookie reply accepted for our last handshake message. Accepted, but
    /// not proof of the peer; see [`Self::moves_endpoint`].
    CookieReply,
}

impl AuthenticatedPacketKind {
    /// Whether accepting this kind authenticates the peer, and so whether the
    /// device roams when it is accepted **and commits**.
    ///
    /// Every accepted handshake message and transport frame authenticates the
    /// peer; a cookie reply does not. This is the C report's
    /// `WIREGUARD_EV_PEER_AUTHENTICATED`, and the device's roaming rule, from
    /// one definition. A cookie reply's key is derived from the peer's public
    /// key alone, and the reply is bound only to the index and mac1 of our
    /// last handshake message, which travelled in clear. Anyone who saw that
    /// message and knows the peer's public key can therefore forge a valid
    /// reply, with any cookie, from any address -- not just relay a real one.
    /// Under AmneziaWG obfuscation the forger also needs the shared
    /// parameters (the H3 header and S3 prefix, and the header-protection key
    /// when one is set), which any holder of a client configuration has.
    ///
    /// This predicate does not include the commit result. Endpoint adoption
    /// requires this method to return `true` and the receive result not to be
    /// an error; see [`AuthenticatedPacketKind`] for the path bookkeeping this
    /// API does not perform.
    pub fn moves_endpoint(self) -> bool {
        // Spelled out, with no wildcard, so a new kind cannot authenticate the
        // peer -- and roam, and set PEER_AUTHENTICATED -- by default: inside
        // this crate the match stays exhaustive and a new variant fails to
        // compile here until it is classified.
        match self {
            Self::HandshakeInitiation | Self::HandshakeResponse | Self::Transport => true,
            Self::CookieReply => false,
        }
    }
}

impl<'a> From<WireGuardError> for TunnResult<'a> {
    fn from(err: WireGuardError) -> TunnResult<'a> {
        TunnResult::Err(err)
    }
}

/// Tunnel represents a point-to-point WireGuard connection
pub struct Tunn {
    /// The handshake currently in progress
    handshake: handshake::Handshake,
    /// The N_SESSIONS most recent sessions, index is session id modulo N_SESSIONS
    sessions: [Option<session::Session>; N_SESSIONS],
    /// Index of most recently used session
    current: usize,
    /// Queue to store blocked packets
    packet_queue: VecDeque<Vec<u8>>,
    /// Keeps tabs on the expiring timers
    timers: timers::Timers,
    tx_bytes: usize,
    rx_bytes: usize,
    amnezia: AmneziaConfig,
    auto_imitation: imitation::auto::AutoImitation,
    pending_amnezia_junk: Option<PendingAmneziaJunk>,
    rate_limiter: Arc<RateLimiter>,
    /// The largest transport frame this tunnel has sent or authenticated, in
    /// the measure [`AmneziaConfig::transport_window_observation`] and
    /// [`AmneziaConfig::received_window_observation`] define, never below
    /// [`amnezia::DEFAULT_UDP_WINDOW`]. What AmneziaWG 3.1 RandomTrailers draws
    /// its additions against.
    ///
    /// Per tunnel, and so per peer: one peer's traffic cannot widen another's.
    /// Observed whether or not RandomTrailers is on -- as upstream does -- so
    /// enabling it on a live tunnel draws against what that tunnel has already
    /// carried. The device resets it when a peer's endpoint address changes;
    /// a tunnel driven directly knows no endpoint and keeps it for life.
    ///
    /// Atomic only so that reset can take `&self`: it is called from
    /// `device::Peer::set_endpoint`, a public `&self` method, and widening that
    /// to `&mut self` to reach a field would change a public signature for
    /// nothing. Every other access has `&mut Tunn`; the device holds the
    /// peer's lock around all of them anyway, so the ordering is `Relaxed`.
    udp_window: AtomicU32,
    /// Operation sequence, session serials and the facts of the operation in
    /// progress, for the C `_ex` entry points (`op_report`).
    meta: op_report::OpState,
}

struct PendingAmneziaJunk {
    /// Pre-generated standalone imitation datagrams (DNS/SIP/STUN sequence or
    /// browser QUIC Initials), each with the delay to wait before emitting it.
    /// Emitted one per call before any random/protocol junk and the handshake
    /// initiation; these use protocol-natural timing, not the Jd delay.
    imitation_datagrams: VecDeque<(Duration, Vec<u8>)>,
    remaining: u16,
    last_packet_at: Option<Instant>,
    /// This burst restarts a cycle after terminal expiry and nothing of it has
    /// been committed: the timers still hold the expiry instant. Set only when
    /// a burst is built on an Expired handshake, carried by a live-reframe
    /// rebuild, and spent by the first datagram that actually leaves, which
    /// resets the timers. While it is set the burst owns no accepted packet
    /// (a write is admitted only by a call that committed a datagram) and
    /// paces nothing (`last_packet_at` is `None`), so every call either
    /// commits a datagram or refuses one. `update_timers` lets only such a
    /// burst, on a still-Expired handshake, run ahead of the absolute
    /// lifetime bounds.
    reset_expired_timers: bool,
}

type MessageType = u32;
const HANDSHAKE_INIT: MessageType = 1;
const HANDSHAKE_RESP: MessageType = 2;
const COOKIE_REPLY: MessageType = 3;
const DATA: MessageType = 4;

const HANDSHAKE_INIT_SZ: usize = 148;
const HANDSHAKE_RESP_SZ: usize = 92;
const COOKIE_REPLY_SZ: usize = 64;
const DATA_OVERHEAD_SZ: usize = 32;

/// The wire sizes above, re-exported for the ingress tests in `device`.
///
/// `device::reply_policy` decides whether a cookie reply is larger than the
/// packet that provoked it. The decision itself takes both lengths as
/// arguments, so production needs none of these constants — but its tests do,
/// and asserting against remembered numbers instead would leave a change to
/// either packet size to be discovered in the field.
///
/// Gated rather than three `pub(crate)` constants, for the reason
/// [`amnezia::conforming_initiation`] gives for living in `noise` at all:
/// widening a protocol constant crate-wide and permanently, to serve a test,
/// is a larger change than the test is worth. The `device` half of the gate
/// matters too — without it these are dead code in every build of the crate
/// that leaves the feature off.
#[cfg(all(test, feature = "device"))]
pub(crate) mod packet_sizes {
    pub(crate) const HANDSHAKE_INIT_SZ: usize = super::HANDSHAKE_INIT_SZ;
    pub(crate) const HANDSHAKE_RESP_SZ: usize = super::HANDSHAKE_RESP_SZ;
    pub(crate) const COOKIE_REPLY_SZ: usize = super::COOKIE_REPLY_SZ;
}

#[derive(Debug)]
pub struct HandshakeInit<'a> {
    sender_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_static: &'a [u8],
    encrypted_timestamp: &'a [u8],
}

#[derive(Debug)]
pub struct HandshakeResponse<'a> {
    sender_idx: u32,
    pub receiver_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_nothing: &'a [u8],
}

#[derive(Debug)]
pub struct PacketCookieReply<'a> {
    pub receiver_idx: u32,
    nonce: &'a [u8],
    encrypted_cookie: &'a [u8],
}

#[derive(Debug)]
pub struct PacketData<'a> {
    pub receiver_idx: u32,
    counter: u64,
    encrypted_encapsulated_packet: &'a [u8],
}

/// Describes a packet from network
#[derive(Debug)]
pub enum Packet<'a> {
    HandshakeInit(HandshakeInit<'a>),
    HandshakeResponse(HandshakeResponse<'a>),
    PacketCookieReply(PacketCookieReply<'a>),
    PacketData(PacketData<'a>),
}

/// A received packet that has authenticated as the kind it claimed to be, and
/// has not yet been acted on.
///
/// The token between [`Tunn::authenticate`] and [`Tunn::commit`]. It owns what
/// authentication learned, so the Noise and AEAD work is done once whether or
/// not the packet is accepted, and it borrows nothing from the datagram -- so a
/// receiver can hold it past the loop that tried the datagram's other readings.
pub(crate) enum Authenticated {
    HandshakeInit(handshake::AuthenticatedInit),
    /// Boxed: it carries the new `Session`, which is most of a kilobyte, and
    /// a response is rare enough that the allocation costs nothing.
    HandshakeResponse(Box<handshake::AuthenticatedResponse>),
    CookieReply([u8; 16]),
    /// The plaintext is in the `dst` handed to `authenticate`, at `..len`.
    /// `counter` is the authenticated transport counter it was opened under:
    /// provenance for E control dispatch, which the legacy commit ignores.
    Data {
        receiver_idx: u32,
        len: usize,
        counter: u64,
    },
}

impl Authenticated {
    fn kind(&self) -> AuthenticatedPacketKind {
        match self {
            Self::HandshakeInit(_) => AuthenticatedPacketKind::HandshakeInitiation,
            Self::HandshakeResponse(_) => AuthenticatedPacketKind::HandshakeResponse,
            Self::CookieReply(_) => AuthenticatedPacketKind::CookieReply,
            Self::Data { .. } => AuthenticatedPacketKind::Transport,
        }
    }

    /// Whether accepting this packet makes its source the peer's endpoint.
    ///
    /// Every authenticated handshake message and transport frame does; a
    /// cookie reply does not, as in Linux and wireguard-go. Its key is derived
    /// from our peer's *public* key and it is bound only to the index and mac1
    /// of our last handshake message -- so anyone who saw that message and
    /// knows that key can forge a valid reply from any address (see
    /// [`AuthenticatedPacketKind::moves_endpoint`] for the AmneziaWG case).
    /// Roaming on it would hand them the endpoint and the connected socket.
    #[cfg(feature = "device")]
    pub(crate) fn moves_endpoint(&self) -> bool {
        self.kind().moves_endpoint()
    }
}

/// `window` grown to cover a frame of `size` bytes, as measured by the two
/// `*_window_observation` accessors on [`AmneziaConfig`]. A free function over
/// the field rather than a method, so the transport path can call it while it
/// still holds a borrow of the session.
fn grown_window(window: u32, size: usize) -> u32 {
    window.max(u32::try_from(size).unwrap_or(u32::MAX))
}

impl Tunn {
    #[inline(always)]
    pub fn parse_incoming_packet(
        obf: ObfuscationRanges,
        src: &[u8],
    ) -> Result<Packet<'_>, WireGuardError> {
        if src.len() < 4 {
            return Err(WireGuardError::InvalidPacket);
        }

        // Checks the type, as well as the reserved zero fields
        let packet_type = u32::from_le_bytes(src[0..4].try_into().unwrap());

        Ok(match (packet_type, src.len()) {
            (v, HANDSHAKE_INIT_SZ) if obf.matches_h1(v) => Packet::HandshakeInit(HandshakeInit {
                sender_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                unencrypted_ephemeral: <&[u8; 32] as TryFrom<&[u8]>>::try_from(&src[8..40])
                    .expect("length already checked above"),
                encrypted_static: &src[40..88],
                encrypted_timestamp: &src[88..116],
            }),
            (v, HANDSHAKE_RESP_SZ) if obf.matches_h2(v) => {
                Packet::HandshakeResponse(HandshakeResponse {
                    sender_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                    receiver_idx: u32::from_le_bytes(src[8..12].try_into().unwrap()),
                    unencrypted_ephemeral: <&[u8; 32] as TryFrom<&[u8]>>::try_from(&src[12..44])
                        .expect("length already checked above"),
                    encrypted_nothing: &src[44..60],
                })
            }
            (v, COOKIE_REPLY_SZ) if obf.matches_h3(v) => {
                Packet::PacketCookieReply(PacketCookieReply {
                    receiver_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                    nonce: &src[8..32],
                    encrypted_cookie: &src[32..64],
                })
            }
            (v, DATA_OVERHEAD_SZ..=usize::MAX) if obf.matches_h4(v) => {
                Packet::PacketData(PacketData {
                    receiver_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                    counter: u64::from_le_bytes(src[8..16].try_into().unwrap()),
                    encrypted_encapsulated_packet: &src[16..],
                })
            }
            _ => return Err(WireGuardError::InvalidPacket),
        })
    }

    pub fn is_expired(&self) -> bool {
        self.handshake.is_expired()
    }

    pub fn dst_address(packet: &[u8]) -> Option<IpAddr> {
        if packet.is_empty() {
            return None;
        }

        match packet[0] >> 4 {
            4 if packet.len() >= IPV4_MIN_HEADER_SIZE => {
                let addr_bytes: [u8; IPV4_IP_SZ] = packet
                    [IPV4_DST_IP_OFF..IPV4_DST_IP_OFF + IPV4_IP_SZ]
                    .try_into()
                    .unwrap();
                Some(IpAddr::from(addr_bytes))
            }
            6 if packet.len() >= IPV6_MIN_HEADER_SIZE => {
                let addr_bytes: [u8; IPV6_IP_SZ] = packet
                    [IPV6_DST_IP_OFF..IPV6_DST_IP_OFF + IPV6_IP_SZ]
                    .try_into()
                    .unwrap();
                Some(IpAddr::from(addr_bytes))
            }
            _ => None,
        }
    }

    /// Create a new tunnel using own private key and the peer public key
    // The eight trailing `u32`s are the H1-H4 tag ranges, spelled out rather
    // than passed as the `ObfuscationRanges` they build. In-tree this is only
    // reached from tests -- `device` and the C bindings both go to
    // `new_with_amnezia` -- but it is a `pub` constructor of a library crate,
    // so narrowing it breaks consumers outside this repository. That belongs in
    // an API change, not a lint fix.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        static_private: x25519::StaticSecret,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index: u32,
        rate_limiter: Option<Arc<RateLimiter>>,
        h1_init_start: u32,
        h1_init_end: u32,
        h2_resp_start: u32,
        h2_resp_end: u32,
        h3_cookie_start: u32,
        h3_cookie_end: u32,
        h4_data_start: u32,
        h4_data_end: u32,
    ) -> Result<Self, String> {
        Self::new_with_amnezia(
            static_private,
            peer_static_public,
            preshared_key,
            persistent_keepalive,
            index,
            rate_limiter,
            h1_init_start,
            h1_init_end,
            h2_resp_start,
            h2_resp_end,
            h3_cookie_start,
            h3_cookie_end,
            h4_data_start,
            h4_data_end,
            AmneziaConfig::default(),
        )
    }

    /// Create a new tunnel with Amnezia S1-S4 junk prefix handling.
    // As `new` above, plus the `AmneziaConfig`. This is the one the C bindings
    // actually reach (`ffi::new_tunnel_with_amnezia_config`), and a C caller
    // cannot hand over an `ObfuscationRanges`, so the eight scalars have to
    // survive at least as far as this frame.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_amnezia(
        static_private: x25519::StaticSecret,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index: u32,
        rate_limiter: Option<Arc<RateLimiter>>,
        h1_init_start: u32,
        h1_init_end: u32,
        h2_resp_start: u32,
        h2_resp_end: u32,
        h3_cookie_start: u32,
        h3_cookie_end: u32,
        h4_data_start: u32,
        h4_data_end: u32,
        amnezia: AmneziaConfig,
    ) -> Result<Self, String> {
        let obf = ObfuscationRanges::new(
            h1_init_start,
            h1_init_end,
            h2_resp_start,
            h2_resp_end,
            h3_cookie_start,
            h3_cookie_end,
            h4_data_start,
            h4_data_end,
        )?;

        Self::new_with_obfuscation(
            static_private,
            peer_static_public,
            preshared_key,
            persistent_keepalive,
            index,
            rate_limiter,
            obf,
            amnezia,
        )
    }

    /// As [`Self::new_with_amnezia`], but taking obfuscation ranges that have
    /// already been validated.
    ///
    /// Callers holding an [`ObfuscationRanges`] should prefer this: the raw
    /// eight-integer form has to re-run `ObfuscationRanges::new`, which can
    /// only fail on input the caller has by definition already rejected, so the
    /// error it returns is unreachable and tempts callers into `expect`.
    ///
    /// # Errors
    ///
    /// Three. Seeding the per-tunnel RNG from OS entropy, which is real but rare.
    /// And, when `amnezia` carries a header-protection key, any of S1..S4 below
    /// `NONCE_SIZE`: header protection takes each datagram's nonce from its own
    /// junk prefix, so a prefix shorter than that cannot supply one and the
    /// packet kind it precedes can never be sent. Every position is fatal, by a
    /// different route -- S1 short means no initiation, so an initiator never
    /// forms a session at all; S2 means no response, so a responder never
    /// completes one; S3 costs cookie replies under load; S4 means the
    /// handshake completes and then no data crosses. The error names the
    /// offending size. Configurations without a key are unaffected.
    ///
    /// With a key, also SIP protocol imitation with any of S1..S4 at 31 bytes
    /// or more: the SIP imitation writes a request line into such a prefix, so
    /// its first 12 bytes -- the header-protection nonce -- take only a few
    /// fixed values and the masking is effectively absent. The error names the
    /// size and the remedies. Every other imitation is accepted here.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_obfuscation(
        static_private: x25519::StaticSecret,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index: u32,
        rate_limiter: Option<Arc<RateLimiter>>,
        obf: ObfuscationRanges,
        amnezia: AmneziaConfig,
    ) -> Result<Self, String> {
        // A junk prefix shorter than the header-protection nonce cannot supply
        // one, so `prepend_outbound` refuses that packet kind for the life of
        // the tunnel. The refusal is per-kind, not global -- only the kind
        // whose own S is short -- but every position is fatal by some route,
        // and on a *fresh* tunnel S1 is fatal immediately: no initiation means
        // no session, so nothing else is ever reached. See the constructor's
        // rustdoc for the per-position table.
        //
        // Refused here, where the constructor already returns
        // `Result<_, String>` and can name the offending S size, rather than at
        // send time as a `DestinationBufferTooSmall` pointing the caller at a
        // buffer that was never the problem.
        //
        // Parity, not added strictness: amneziawg-go refuses the same four in
        // `mergeWithDevice` against its own `HeaderCipherNonceSize = 12`.
        //
        // Only this rule, not the whole of `validate` -- for compatibility, not
        // policy. `validate` is universal now (the cookie-reflection policy
        // moved out to `device::api`, its one responder), but these
        // constructors predate it and have accepted timer and size shapes
        // `validate` refuses; widening the check here would break existing
        // Rust callers for configurations that, like the kernel module, merely
        // run badly. The struct-based C constructor, which has no such legacy,
        // does run the whole of `validate`.
        amnezia.check_header_protection_nonce()?;

        let static_public = x25519::PublicKey::from(&static_private);

        Ok(Tunn {
            handshake: Handshake::new(
                static_private,
                static_public,
                peer_static_public,
                // `index << 8`, not `index`: the low byte is the cyclic session
                // counter `Handshake::inc_index` advances, so the device's peer
                // index has to sit in the top 24 bits. `Device` demuxes every
                // inbound response, cookie and data packet with
                // `peers_by_idx.get(&(receiver_idx >> 8))`, and that only finds
                // the peer if the index on the wire was seeded shifted.
                index << 8,
                preshared_key,
                obf,
            )?,
            sessions: Default::default(),
            current: Default::default(),
            tx_bytes: Default::default(),
            rx_bytes: Default::default(),
            amnezia,
            auto_imitation: Default::default(),
            pending_amnezia_junk: None,
            udp_window: AtomicU32::new(amnezia::DEFAULT_UDP_WINDOW),

            packet_queue: VecDeque::new(),
            timers: Timers::new(persistent_keepalive, rate_limiter.is_none()),

            rate_limiter: rate_limiter.unwrap_or_else(|| {
                Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
            }),
            meta: Default::default(),
        })
    }

    /// Update the private key and clear existing sessions.
    ///
    /// A pre-handshake burst in flight is kept: it holds nothing derived from
    /// a key, and the initiation it defers is formatted later, under the new
    /// one. Dropping it would strand the payload waiting behind it -- see
    /// [`Self::set_obfuscation`].
    pub fn set_static_private(
        &mut self,
        static_private: x25519::StaticSecret,
        static_public: x25519::PublicKey,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) {
        if self.legacy_refused() {
            return;
        }
        self.timers.should_reset_rr = rate_limiter.is_none();
        self.rate_limiter = rate_limiter.unwrap_or_else(|| {
            Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
        });
        self.handshake
            .set_static_private(static_private, static_public);
        self.auto_imitation = Default::default();
        for s in &mut self.sessions {
            *s = None;
        }
        self.meta.all_sessions_removed();
    }

    /// Replace this tunnel's AmneziaWG obfuscation settings.
    ///
    /// H1-H4 and S1-S4 are interface-wide in AmneziaWG, so when the device's
    /// settings change every peer must follow: a peer left on the old values
    /// tags and pads its packets differently from the interface that has to
    /// parse them, and the tunnel dies silently and permanently.
    ///
    /// Live sessions are kept. Obfuscation is a framing concern, not a
    /// cryptographic one — the keys and the Noise state are untouched, so
    /// forcing a re-handshake would drop traffic for no benefit.
    ///
    /// A pre-handshake burst in flight is never dropped. It is the only record
    /// that an initiation is still due: before that initiation is sent there is
    /// no handshake in progress to retransmit and no session to rekey, so
    /// dropping the burst would leave the payload that started it waiting in
    /// the queue until another one arrived. Instead,
    /// [`AmneziaConfig::pending_burst_change`] decides:
    ///
    /// * **Keep** -- the change touches only what is read as each datagram
    ///   goes out: the S and H framing (H1 is written when the initiation is
    ///   formatted, under its mac1), header protection, RandomTrailers, the
    ///   junk sizes and pacing, content padding, timers, DisableCookies, or
    ///   nothing at all. The burst goes on, and the rest of it and the
    ///   initiation behind it are produced under the new configuration.
    /// * **Restart** -- the change touches what the burst captured when it
    ///   was built: the Jc count, the imitation sequence, or whether there is a
    ///   burst at all. The burst is rebuilt from the new configuration by the
    ///   same builder a new handshake uses. It keeps the previous burst's
    ///   last emission time, so ordinary Jc junk still waits Jd after what
    ///   already went out; an imitation sequence keeps its own protocol
    ///   schedule, including a first datagram due at once. A configuration
    ///   with no burst leaves an empty one, which the next timer tick turns
    ///   into the initiation.
    ///
    /// Once the initiation is out there is no burst to keep: the Noise
    /// handshake is left as it is, and its retransmission formats a fresh
    /// initiation under the configuration current by then.
    ///
    /// The tunable timers are re-drawn for the same reason the H/S values are
    /// pushed at all: they are cached per-arming, so without this an
    /// established session keeps running the *previous* configuration's
    /// deadlines while `update_session_timers` already expires it on the new
    /// `reject_after_time`.
    ///
    /// Only when they actually changed, though. This method is called for any
    /// AmneziaWG edit -- an `s1`, a magic header, a padding range -- and every
    /// one of those would otherwise move an established session's rekey
    /// deadline and replace the in-flight cycle's retransmission budget, which
    /// is precisely the per-session and per-cycle latching the caches exist to
    /// provide.
    ///
    /// The header-protection rules the constructors enforce apply here too:
    /// a configuration they would refuse -- an S size below the 12-byte
    /// header-protection nonce, or SIP imitation whose request line would
    /// leave header protection's masking effectively absent -- is not
    /// installed. This method cannot report that, so it logs the refusal at
    /// ERROR and the tunnel keeps its previous configuration whole: nothing
    /// of the refused one is applied. Use [`Self::try_set_obfuscation`] to
    /// be told.
    pub fn set_obfuscation(&mut self, obf: ObfuscationRanges, amnezia: AmneziaConfig) {
        if self.legacy_refused() {
            return;
        }
        if let Err(e) = self.try_set_obfuscation(obf, amnezia) {
            tracing::error!(
                message = "refusing AmneziaWG parameters; the tunnel keeps its previous ones",
                error = %e
            );
        }
    }

    /// As [`Self::set_obfuscation`], but reporting a refusal instead of
    /// logging it.
    ///
    /// # Errors
    ///
    /// The header-protection refusals of [`Self::new_with_obfuscation`], named
    /// the same way. On an error nothing is changed.
    pub fn try_set_obfuscation(
        &mut self,
        obf: ObfuscationRanges,
        amnezia: AmneziaConfig,
    ) -> Result<(), String> {
        if self.legacy_refused() {
            return Err(PMTU_API_REQUIRED.to_string());
        }
        // The same check, and the only one, the constructors run: without it
        // this would be the one door into a configuration they refuse.
        amnezia.check_header_protection_nonce()?;
        self.apply_obfuscation(obf, amnezia);
        Ok(())
    }

    /// Install `obf` and `amnezia` unchecked -- see [`Self::set_obfuscation`]
    /// for what is kept and what is rebuilt. Only through
    /// [`Self::try_set_obfuscation`], and directly in tests that need a
    /// configuration no door lets in, to pin the send-time backstops.
    fn apply_obfuscation(&mut self, obf: ObfuscationRanges, amnezia: AmneziaConfig) {
        use amnezia::AmneziaImitationProtocol as P;
        if self.amnezia.imitation.protocol != P::Auto || amnezia.imitation.protocol != P::Auto {
            self.auto_imitation = Default::default();
        } else if self.amnezia != amnezia || self.handshake.obf != obf {
            self.auto_imitation.clear_pending();
            if let Some(protocol) = self.auto_imitation.learned {
                let resolved = amnezia.resolve_imitation(protocol);
                if resolved.imitation.protocol != protocol {
                    self.auto_imitation.learned = None;
                    tracing::warn!("clearing learned imitation: incompatible with new header-protection settings");
                } else if self
                    .amnezia
                    .resolve_imitation(protocol)
                    .header_protection_nonce()
                    != resolved.header_protection_nonce()
                {
                    resolved.warn_header_protection_nonce();
                }
            }
        }
        let timers_changed = self.amnezia.timers != amnezia.timers;
        let burst = self.amnezia.pending_burst_change(&amnezia);
        self.handshake.set_obfuscation(obf);
        self.amnezia = amnezia;
        if burst == amnezia::PendingBurstChange::Restart {
            self.restart_pending_burst();
        }
        if timers_changed {
            self.redraw_tunable_timers();
        }
    }

    /// Rebuild a pre-handshake burst in flight from the current configuration,
    /// keeping its last emission time (see [`Self::new_pre_handshake_burst`]
    /// for what that does and does not pace); nothing to do when none is in
    /// flight. Never
    /// leaves the tunnel without a burst it had: see [`Self::set_obfuscation`].
    fn restart_pending_burst(&mut self) {
        if let Some(old) = self.pending_amnezia_junk.take() {
            self.pending_amnezia_junk =
                Some(self.new_pre_handshake_burst(old.last_packet_at, old.reset_expired_timers));
        }
    }

    /// Forget the observed UDP window: back to
    /// [`amnezia::DEFAULT_UDP_WINDOW`].
    ///
    /// For the device, when a peer's endpoint *address* changes: the window
    /// describes a path, and a new address is a new path. Not on a mere
    /// re-registration of the same address -- amneziawg-go compares endpoint
    /// objects rather than addresses, so it also resets whenever a fresh object
    /// describes the same peer; that is not reproduced.
    #[cfg(feature = "device")]
    pub(crate) fn reset_udp_window(&self) {
        self.udp_window
            .store(amnezia::DEFAULT_UDP_WINDOW, AtomicOrdering::Relaxed);
    }

    /// Start the window afresh for a path a packet has just been
    /// authenticated on, returning the window it replaces so the caller can
    /// put it back with [`Self::restore_udp_window`] if that packet is not,
    /// in the end, accepted.
    #[cfg(any(feature = "device", feature = "ffi-bindings"))]
    pub(crate) fn begin_new_path(&self) -> u32 {
        self.udp_window
            .swap(amnezia::DEFAULT_UDP_WINDOW, AtomicOrdering::Relaxed)
    }

    /// Put back a window [`Self::begin_new_path`] replaced.
    #[cfg(any(feature = "device", feature = "ffi-bindings"))]
    pub(crate) fn restore_udp_window(&self, window: u32) {
        self.udp_window.store(window, AtomicOrdering::Relaxed);
    }

    /// Drop unverified auto-imitation evidence; a learned mode is kept. For
    /// the device, when the peer's endpoint moves: the tunnel binds evidence
    /// only to a source IP, so it would otherwise follow the peer to another
    /// UDP port of the same host and shape a rekey there.
    #[cfg(any(feature = "device", feature = "ffi-bindings"))]
    pub(crate) fn discard_imitation_hint(&mut self) {
        self.auto_imitation.clear_pending();
    }

    /// Reseed the handshake jitter, so two runs of the same tunnel retransmit
    /// at the same times. For the device tests, which cannot see the field.
    #[cfg(all(test, feature = "device"))]
    pub(crate) fn seed_jitter(&mut self, seed: u64) {
        self.timers.jitter_rng = rand_core::SeedableRng::seed_from_u64(seed);
    }

    /// Whether a pre-handshake burst is queued, the initiation behind it not
    /// yet sent. For the device tests, which cannot see the field.
    #[cfg(all(test, feature = "device"))]
    pub(crate) fn has_pending_burst(&self) -> bool {
        self.pending_amnezia_junk.is_some()
    }

    /// Whether unverified auto-imitation evidence is held for this peer. For
    /// the tests, which cannot all see the field.
    #[cfg(test)]
    pub(crate) fn has_imitation_hint(&self) -> bool {
        self.auto_imitation.has_pending()
    }

    /// This tunnel's AmneziaWG configuration. For the device and FFI tests,
    /// which cannot see the field -- the FFI ones to check what a constructor
    /// actually built, not just what its parameter adapter returned.
    #[cfg(all(test, any(feature = "device", feature = "ffi-bindings")))]
    pub(crate) fn amnezia_config(&self) -> &AmneziaConfig {
        &self.amnezia
    }

    #[cfg(test)]
    pub(crate) fn udp_window(&self) -> u32 {
        self.udp_window.load(AtomicOrdering::Relaxed)
    }

    /// Stand in for traffic that would have grown the window this far.
    #[cfg(test)]
    pub(crate) fn set_udp_window(&self, window: u32) {
        self.udp_window.store(window, AtomicOrdering::Relaxed);
    }

    /// Whether a DPLPMTUD owning context is attached (R3 section 9): while
    /// one is, every legacy mutator refuses before it mutates.
    pub(crate) fn pmtu_attached(&self) -> bool {
        self.meta.attachment() != 0
    }

    /// The legacy-call guard: `true` -- and one more bounded
    /// `legacy_api_refused` -- when an owner is attached, before the caller
    /// touches any input, nonce, replay window, operation sequence, queue,
    /// timer or key. An unattached tunnel pays one comparison.
    pub(crate) fn legacy_refused(&mut self) -> bool {
        if self.pmtu_attached() {
            self.meta.note_legacy_refused();
            return true;
        }
        false
    }

    /// Attach the owner holding `cap`, exclusively: `false`, changing
    /// nothing, when another owner is attached.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn pmtu_attach(&mut self, cap: &crate::pmtu::owner::Attachment) -> bool {
        if self.pmtu_attached() {
            return false;
        }
        self.meta.set_attachment(cap.token());
        self.meta.take_legacy_refused();
        true
    }

    /// Detach the owner holding `cap`, restoring legacy operation; another
    /// owner's capability changes nothing.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn pmtu_detach(&mut self, cap: &crate::pmtu::owner::Attachment) -> bool {
        if !self.pmtu_owned_by(cap) {
            return false;
        }
        self.meta.set_attachment(0);
        self.meta.take_legacy_refused();
        true
    }

    /// Whether `cap` is the capability of the owner attached to this tunnel.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn pmtu_owned_by(&self, cap: &crate::pmtu::owner::Attachment) -> bool {
        self.meta.attachment() == cap.token()
    }

    /// Legacy calls refused since the last take, for the owner's status.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn pmtu_take_legacy_refused(&mut self) -> u32 {
        self.meta.take_legacy_refused()
    }

    /// The attached owner's padding-MTU update (`wireguard_pmtu_update_v1`):
    /// the same clamp the legacy setter stores, through the owner's
    /// capability only.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn pmtu_owned_padding_mtu(
        &mut self,
        cap: &crate::pmtu::owner::Attachment,
        mtu: u16,
    ) -> bool {
        if !self.pmtu_owned_by(cap) {
            return false;
        }
        self.amnezia.content_padding_mtu = mtu;
        true
    }

    /// The attached owner's keepalive-range update, already normalized by
    /// [`normalize_persistent_keepalive_range`] as the legacy setter does.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn pmtu_owned_keepalive_range(
        &mut self,
        cap: &crate::pmtu::owner::Attachment,
        range: (u16, u16),
    ) -> bool {
        if !self.pmtu_owned_by(cap) {
            return false;
        }
        self.timers.set_persistent_keepalive_range(range);
        true
    }

    /// Update only the MTU the content padding is clamped against.
    ///
    /// The MTU is runtime link state, not obfuscation configuration, so this
    /// deliberately does not go through [`Self::set_obfuscation`]: that path
    /// is for the operator's changes. It moves at every wg-quick bring-up,
    /// where the MTU is set *after* `wg setconf`, exactly when the first
    /// handshake's burst is most likely in flight -- which a padding MTU
    /// change would keep anyway (it is read only for transport), but a link
    /// property has no business going through the configuration path.
    pub fn set_content_padding_mtu(&mut self, mtu: u16) {
        if self.legacy_refused() {
            return;
        }
        self.amnezia.content_padding_mtu = mtu;
    }

    /// The MTU `content_padding` currently clamps against.
    ///
    /// Test-only, and `pub(crate)` for the FFI setter's tests rather than for
    /// production: nothing shipped needs to read this back -- the device holds
    /// its own copy in `DeviceConfig` and compares against that. The tests do
    /// need it, because the two failure modes that matter are invisible on the
    /// wire. A refused value must not have been stored, and an oversize one
    /// must saturate rather than truncate -- and a clamp of 0 pads a
    /// 1280-byte packet exactly like a clamp of 65535 does, so no amount of
    /// datagram measurement can tell `65536 as u16` from a correct saturation.
    ///
    /// `ffi-bindings` is in the gate as well as `test`, because those tests are
    /// the only caller: a default-feature `cargo test` compiles no `ffi` module,
    /// and a bare `#[cfg(test)]` left this carrying a `dead_code` warning on
    /// every such build.
    #[cfg(all(test, feature = "ffi-bindings"))]
    pub(crate) fn content_padding_mtu(&self) -> u16 {
        self.amnezia.content_padding_mtu
    }

    /// Update the persistent-keepalive interval.
    ///
    /// Purely a timer change, so live sessions are kept: the peer's keys are
    /// unaffected and re-handshaking would be gratuitous. A fixed interval
    /// replaces any range set by [`Self::set_persistent_keepalive_range`].
    pub fn set_persistent_keepalive(&mut self, keepalive: Option<u16>) {
        if self.legacy_refused() {
            return;
        }
        self.timers.set_persistent_keepalive(keepalive);
    }

    /// Update the persistent keepalive to a randomized interval: each time
    /// authenticated traffic rearms it, the next one is due a uniform draw
    /// from `low..=high` seconds later, as amneziawg-go re-picks its range.
    /// The bounds are normalized by [`normalize_persistent_keepalive_range`]:
    /// `(0, 0)` disables it, a bare `n` is `(n, n)`.
    ///
    /// Returns `false` and changes nothing for an inverted range. Like
    /// [`Self::set_persistent_keepalive`], it keeps live sessions and queued
    /// packets, owes a keepalive when it turns the timer on, and an identical
    /// update changes nothing.
    pub fn set_persistent_keepalive_range(&mut self, low: u32, high: u32) -> bool {
        if self.legacy_refused() {
            return false;
        }
        match normalize_persistent_keepalive_range(low, high) {
            Some(range) => {
                self.timers.set_persistent_keepalive_range(range);
                true
            }
            None => false,
        }
    }

    /// The peer's optional pre-shared key.
    pub fn preshared_key(&self) -> Option<[u8; 32]> {
        self.handshake.preshared_key()
    }

    /// Replace the peer's optional pre-shared key.
    ///
    /// Unlike the keepalive, this **discards every established session**. The
    /// pre-shared key is mixed into the handshake, so sessions derived under the
    /// old value are cryptographically stale; keeping them would leave the peer
    /// authenticated by a key the operator has just revoked. This mirrors what
    /// [`Self::set_static_private`] does for the static key.
    ///
    /// No-op when the key is unchanged, so a configuration reload that re-sends
    /// the same value does not tear down live tunnels.
    ///
    /// A pre-handshake burst in flight is kept, as [`Self::set_static_private`]
    /// keeps it: the initiation it defers is formatted later, and the new key
    /// is mixed in when its response is consumed.
    pub fn set_preshared_key(&mut self, preshared_key: Option<[u8; 32]>) {
        if self.legacy_refused() {
            return;
        }
        // Compare the *effective* key, not the `Option`. The handshake mixes
        // `preshared_key.unwrap_or([0u8; 32])`, so `None` and `Some([0; 32])`
        // are the same key cryptographically -- and wg's tooling clears a PSK
        // by sending 32 zero bytes rather than omitting the field, so a plain
        // `Option` comparison would treat a routine reload as a key change and
        // tear down every session for a peer that never had a PSK.
        let effective = |key: Option<[u8; 32]>| key.unwrap_or([0u8; 32]);
        let unchanged = effective(self.handshake.preshared_key()) == effective(preshared_key);

        // Always store the caller's value, even when it is cryptographically
        // equivalent. `Peer` keeps its own copy for `get=1`, and skipping the
        // write here would let the two disagree -- the handshake holding
        // `Some([0; 32])` while the peer reports `None`, or the reverse.
        self.handshake.set_preshared_key(preshared_key);

        // Only the teardown is conditional: sessions derived from an equivalent
        // key are still valid, so discarding them would drop live traffic for
        // no gain.
        if unchanged {
            return;
        }
        for s in &mut self.sessions {
            *s = None;
        }
        self.meta.all_sessions_removed();
    }

    /// Encapsulate a single packet from the tunnel interface.
    /// Returns TunnResult.
    ///
    /// A `dst` too small for the packet this would produce yields
    /// `TunnResult::Err(WireGuardError::DestinationBufferTooSmall)`. Without
    /// Amnezia padding, dst should be at least src.len() + 32, and no less than
    /// 148 bytes. With Amnezia enabled, callers must also allow for the
    /// configured S-prefix on the emitted packet type; when no session is
    /// established, the first output can instead be a standalone pre-handshake
    /// junk packet up to 1280 bytes.
    ///
    /// The established-session path used to *panic* on a short dst while the
    /// no-session path beside it returned this error. Since both are reached
    /// through `extern "C"` FFI callees, where a panic aborts instead of
    /// unwinding, that inconsistency cost the caller their process.
    ///
    /// # Ownership of `src`
    ///
    /// The result says whether the tunnel accepted `src`:
    ///
    /// * `Err(_)` -- **not accepted**; the caller still owns the packet. After
    ///   `DestinationBufferTooSmall` retry the same `src` with a larger `dst`.
    ///   After `PacketQueueFull` (no session, and the queue of packets waiting
    ///   for a handshake is full) the existing queue is unchanged; let the
    ///   handshake make progress (drain with [`Self::decapsulate`], tick with
    ///   [`Self::update_timers`]) before retrying, or drop the packet.
    /// * `WriteToNetwork(_)` or `Done` -- **accepted exactly once**: sent
    ///   directly on the established session, or queued once to be sent when a
    ///   session exists (the output is then a handshake datagram, or `Done`).
    ///   Never resubmit it.
    ///
    /// Without a session a refused write accepts nothing, but protocol output
    /// the call prepared before the refusal (a pre-handshake burst and its
    /// imitation datagrams) may stay pending for the next call: this is not a
    /// whole-state rollback. Acceptance is not a delivery guarantee either:
    /// queued packets are still dropped by the existing handshake-expiry,
    /// reset and teardown rules.
    pub fn encapsulate<'a>(&mut self, src: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        if self.legacy_refused() {
            return TunnResult::Err(WireGuardError::PmtuApiRequired);
        }
        self.encapsulate_with_budget(src, dst, OutputBudget::UNBOUNDED)
    }

    /// [`Self::encapsulate`] under `budget`, for `wireguard_write_ex`. With a
    /// session the frame is transport and `budget.transport` applies; without
    /// one the output is the handshake's and `budget.control` applies to it --
    /// never a transport bound on the plaintext waiting for that session. An
    /// `OutputBudgetExceeded` admits nothing, like any other error.
    pub(crate) fn encapsulate_with_budget<'a>(
        &mut self,
        src: &[u8],
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        if self.has_current_session() {
            return self.encapsulate_on_session(src, dst, budget);
        }
        self.admit_without_session(src, dst, budget)
    }

    /// Whether a session is selected for sending and can still send: the
    /// occupant of `current`'s slot. Only selection puts one there -- an
    /// accepted response's session is selected as it is stored, and a
    /// responder session is never stored there (`commit_handshake_init`) but
    /// selected by transport on it.
    ///
    /// One whose nonces are spent (`Session::sending_exhausted`,
    /// Reject-After-Messages) counts as none: a write then takes the
    /// no-session path -- queued, and a handshake started -- rather than
    /// failing on a session that may not send again. The session stays in its
    /// slot and keeps receiving until it expires.
    fn has_current_session(&self) -> bool {
        self.sessions[self.current % N_SESSIONS]
            .as_ref()
            .is_some_and(|session| !session.sending_exhausted())
    }

    /// Format `src` on the current session -- a new submission from
    /// `encapsulate`, or a queue head `send_queued_packet` already owns. No
    /// admission happens here. `NoCurrentSession` if there is none.
    fn encapsulate_on_session<'a>(
        &mut self,
        src: &[u8],
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        let current = self.current;
        let transport_junk = self.amnezia.transport_junk_size();
        if let Some(ref session) = self.sessions[current % N_SESSIONS] {
            // The whole wire size, not just the base frame. `format_packet_data`
            // checks only `src.len() + DATA_OVERHEAD_SZ` and then advances the
            // sending counter, while the S4 prefix is added afterwards by
            // `write_to_network` -- so a dst falling between those two sizes
            // used to burn a nonce on every rejected call. The transport budget
            // is checked here too, first, and its ceiling is the room the
            // padding below may use.
            //
            // This has to stay inside the established-session path. The
            // no-session path (`admit_without_session`) emits a handshake
            // initiation, or a standalone pre-handshake junk datagram, and
            // neither size has anything to do with `src.len()` or S4. Gating
            // those on a transport-shaped bound would refuse every write that
            // has to bring the tunnel up.
            let ceiling = match budget::admit(
                budget::transport_frame(src.len(), transport_junk),
                dst.len(),
                budget.transport,
            ) {
                Ok(ceiling) => ceiling,
                Err(e) => return TunnResult::Err(e),
            };

            // The frame is observed before its padding is drawn, as upstream's
            // `RoutineEncryption` does, so the window already covers it.
            let window = self.udp_window.get_mut();
            *window = grown_window(
                *window,
                self.amnezia.transport_window_observation(src.len()),
            );

            // The padding budget lives in one place -- `content_padding_for_frame`
            // owns the committed/space arithmetic for this site and the
            // keepalive site both, so the two bounds cannot drift apart.
            let pad = self.amnezia.content_padding_for_frame(
                src.len(),
                ceiling,
                transport_junk,
                self.udp_window.load(AtomicOrdering::Relaxed),
                &mut self.handshake.rng,
            );

            // Send the packet using an established session
            let packet_size = match session.format_packet_data(
                self.handshake.obf,
                &mut self.handshake.rng,
                src,
                pad,
                dst,
            ) {
                Ok(packet) => packet.len(),
                Err(e) => return TunnResult::Err(e),
            };
            self.timer_tick(TimerName::TimeLastPacketSent);
            // Exclude Keepalive packets from timer update.
            if !src.is_empty() {
                self.timer_tick(TimerName::TimeLastDataPacketSent);
            }
            self.tx_bytes += src.len();
            let result = self.write_to_network(dst, packet_size);
            let kind = if src.is_empty() {
                PacketKind::TransportKeepalive
            } else {
                PacketKind::TransportData
            };
            self.meta.note_output(kind, &result);
            return result;
        }
        TunnResult::Err(WireGuardError::NoCurrentSession)
    }

    /// A new application packet with no session: refuse it outright when the
    /// queue is full; otherwise drive the handshake output first and admit
    /// `src` -- once -- only when that output is not an error.
    fn admit_without_session<'a>(
        &mut self,
        src: &[u8],
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        if !self.queue_has_room() {
            return TunnResult::Err(WireGuardError::PacketQueueFull);
        }
        let result = self.format_handshake_initiation_with_budget(dst, false, budget);
        if matches!(result, TunnResult::Err(_)) {
            return result;
        }
        // Cannot fail: room was checked above and nothing since touches the queue.
        if let Err(e) = self.queue_packet(src) {
            return TunnResult::Err(e);
        }
        result
    }

    /// Receives a UDP datagram from the network and parses it.
    /// Returns TunnResult.
    ///
    /// If the result is of type TunnResult::WriteToNetwork, should repeat the call with empty datagram,
    /// until TunnResult::Done is returned. If batch processing packets, it is OK to defer until last
    /// packet is processed.
    ///
    /// A call with an empty `datagram` drains packets the tunnel already owns
    /// (accepted by [`Self::encapsulate`]); it never re-admits them. With a
    /// session, a queued packet that does not fit `dst` stays at the head of
    /// the queue and the call returns `Err(DestinationBufferTooSmall)`: repeat
    /// the drain with a larger `dst`, never resubmit the packet. Without a
    /// session the drain only drives the handshake, so `Done` there does not
    /// mean the queue is empty.
    ///
    /// A handshake initiation or response whose answer cannot fit `dst` is
    /// refused as `DestinationBufferTooSmall` before it is authenticated, in
    /// every imitation mode: nothing is consumed, and the same datagram
    /// retried with a larger `dst` is answered.
    ///
    /// `src_addr` is the datagram's source address, which the under-load
    /// cookie is bound to. A caller that knows the source UDP port as well
    /// should use [`Self::decapsulate_from`], so the cookie covers the whole
    /// endpoint. With `None` no cookie can be demanded: under load, a
    /// handshake message is refused as `UnderLoad`, unless AmneziaWG
    /// `DisableCookies` is set, which skips the load check.
    pub fn decapsulate<'a>(
        &mut self,
        src_addr: Option<IpAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if self.legacy_refused() {
            return TunnResult::Err(WireGuardError::PmtuApiRequired);
        }
        self.decapsulate_source(
            src_addr.map(Source::from),
            datagram,
            dst,
            OutputBudget::UNBOUNDED,
        )
    }

    /// [`Self::decapsulate`] given the datagram's whole UDP source endpoint.
    /// The under-load cookie is then bound to the address and port together,
    /// as the whitepaper specifies (section 5.4.7), so a cookie issued to one
    /// endpoint -- say, another client behind the same NAT -- does not
    /// validate a handshake from another.
    pub fn decapsulate_from<'a>(
        &mut self,
        src: Option<SocketAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if self.legacy_refused() {
            return TunnResult::Err(WireGuardError::PmtuApiRequired);
        }
        self.decapsulate_source(
            src.map(Source::from),
            datagram,
            dst,
            OutputBudget::UNBOUNDED,
        )
    }

    /// Receives a datagram and returns both the action and what the datagram
    /// was accepted as, if anything.
    ///
    /// `Some(kind)` means the tunnel accepted the datagram as `kind`; it is
    /// reported whatever the commit that followed returned. It does not by
    /// itself mean the peer was authenticated: see [`AuthenticatedPacketKind`]
    /// for what `Some` does and does not establish, how it maps onto the C
    /// `wireguard_read_ex` report, and what a caller that moves a peer
    /// endpoint must check. Refused datagrams, cookie demands and imitation
    /// evidence return `None`.
    ///
    /// An empty `datagram` is refused as `(TunnResult::Done, None)` and is
    /// never drained here. This method is the network-receive entry point; a
    /// forged zero-length datagram on a peer's 4-tuple must not release queued
    /// packets or advance a handshake burst (the hazard the device guards on
    /// its connected socket). Use [`Self::decapsulate`] or
    /// [`Self::decapsulate_from`] with an empty slice for the drain. This
    /// differs from the C `wireguard_read_ex`, which keeps the legacy contract
    /// and drains on `src_size` 0.
    ///
    /// A handshake initiation or response whose answer cannot fit `dst` is
    /// refused as `DestinationBufferTooSmall` with no kind, before it is
    /// authenticated: nothing is consumed, and the same datagram retried with
    /// a larger `dst` is answered.
    ///
    /// This takes the full [`SocketAddr`] because the under-load cookie binds
    /// the address and port together. With `src` `None` no cookie can be
    /// demanded: under load, a handshake message is refused as
    /// `Err(UnderLoad)` with no kind, as for [`Self::decapsulate`] -- unless
    /// AmneziaWG `DisableCookies` is set, which skips the load check, so the
    /// handshake is accepted as if the tunnel were not under load. Callers
    /// that only have an [`IpAddr`] keep using [`Self::decapsulate`] and do
    /// not receive metadata. The legacy methods retain their signatures and
    /// actions.
    pub fn decapsulate_from_with_metadata<'a>(
        &mut self,
        src: Option<SocketAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> (TunnResult<'a>, Option<AuthenticatedPacketKind>) {
        if self.legacy_refused() {
            return (TunnResult::Err(WireGuardError::PmtuApiRequired), None);
        }
        if datagram.is_empty() {
            return (TunnResult::Done, None);
        }
        self.meta.begin_receive();
        let result = self.decapsulate_source(
            src.map(Source::from),
            datagram,
            dst,
            OutputBudget::UNBOUNDED,
        );
        (result, self.meta.take_receive_input())
    }

    /// [`Self::decapsulate`] under `budget`, for `wireguard_read_ex`: the
    /// response is control output, the keepalive a response produces and a
    /// drained queue head are transport. A decrypted plaintext is not output
    /// and is never budgeted.
    ///
    /// No source address, as `wireguard_read_ex` has none -- so the limiter
    /// answers `UnderLoad` rather than demanding a cookie, and the one producer
    /// this does not budget, the cookie reply, is never reached with a budget.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn decapsulate_with_budget<'a>(
        &mut self,
        datagram: &[u8],
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        self.decapsulate_source(None, datagram, dst, budget)
    }

    fn decapsulate_source<'a>(
        &mut self,
        source: Option<Source>,
        datagram: &[u8],
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        self.decapsulate_source_with(source, datagram, dst, budget, None)
    }

    /// [`Self::decapsulate_source`], with an E control context's hook taking
    /// over the commit of an accepted reading (`Tunn::pmtu_read`). Without one
    /// this is the legacy receive, unchanged.
    fn decapsulate_source_with<'a>(
        &mut self,
        source: Option<Source>,
        datagram: &[u8],
        dst: &'a mut [u8],
        budget: OutputBudget,
        control: Option<&mut pmtu_control::ReadHook<'_>>,
    ) -> TunnResult<'a> {
        // Auto imitation evidence stays keyed on the address, as it was.
        let src_addr = source.map(Source::address);
        if datagram.is_empty() {
            // Indicates a repeated call
            return self.send_queued_packet(dst, budget);
        }

        // The received datagram's length as it arrived on the wire, junk prefix
        // included. The cookie-reply guard further down compares wire length
        // against wire length -- the same two numbers
        // `device::reply_policy::cookie_verdict` uses (`packet_len` from
        // `recv_from` against `cookie_reply_len`) -- so the two guards cannot
        // disagree about what "larger than the packet that provoked it" means.
        let wire_len = datagram.len();

        // Every packet kind the datagram's shape fits, each at its own S offset.
        // A datagram that fits none is rejected here rather than re-parsed at
        // offset 0: with a junk prefix configured this is the S-prefix doing its
        // job as an input filter.
        //
        // More than one kind can fit, so the reading accepted is the first that
        // authenticates, and a reading that fails changes nothing on the way
        // (`inbound::receive`, and `authenticate` below). Header protection is
        // undone per reading in a copy rather than in `datagram`: the public
        // signature takes `&[u8]`, and widening it would push a `&mut`
        // requirement through `device`, the C API and the JNI bindings -- and
        // make `wireguard_read` scribble on a buffer its header describes as the
        // received packet. The copy costs an allocation per datagram, and only
        // when a key is set; the unprotected path borrows.
        let obf = self.handshake.obf;
        let candidates = self.amnezia.inbound_candidates(obf, datagram);
        if candidates.iter().next().is_none()
            && self.amnezia.imitation.protocol == amnezia::AmneziaImitationProtocol::Auto
            && self.auto_imitation.observe(src_addr, datagram)
        {
            return TunnResult::Done;
        }
        let outcome = {
            let this = &*self;
            inbound::receive(
                &this.amnezia,
                obf,
                &this.rate_limiter,
                source,
                &candidates,
                datagram,
                |packet| this.authenticate_with_budget(packet, dst, budget),
            )
        };

        match outcome {
            Inbound::Accepted(packet) => {
                let hint = self.auto_imitation.hint(src_addr);
                match control {
                    Some(hook) => self.commit_pmtu(hook, packet, datagram, hint, dst, budget),
                    None => {
                        self.commit_with_imitation_and_budget(packet, datagram, hint, dst, budget)
                    }
                }
            }
            Inbound::NotOurs => TunnResult::Err(WireGuardError::InvalidPacket),
            Inbound::Refused(refusal) => {
                // A prelude whose bytes happen to fit a packet shape was
                // offered to Auto detection above only if it fit none. Its
                // readings have now failed for reasons that established
                // nothing, so it is still evidence -- recorded only, under
                // `observe`'s rules, and the refusal is reported unchanged.
                if self.amnezia.imitation.protocol == amnezia::AmneziaImitationProtocol::Auto
                    && refusal.allows_imitation_hint
                {
                    let _ = self.auto_imitation.observe(src_addr, datagram);
                }
                TunnResult::Err(refusal.error)
            }
            Inbound::Cookie(demand) => {
                let mut cookie = [0u8; COOKIE_REPLY_SZ];
                let cookie = match self.rate_limiter.format_cookie_demand(
                    obf,
                    &mut self.handshake.rng,
                    &demand,
                    &mut cookie,
                ) {
                    Ok(cookie) => cookie,
                    Err(e) => return TunnResult::Err(e),
                };
                // The one place a `Tunn` emits a packet to an address it has
                // not authenticated: the limiter demands a cookie on a valid
                // mac1, and mac1 is keyed on our *public* key, so any
                // holder of a client config can provoke this from a forged
                // source. If the reply as it would leave the wire -- cookie
                // plus its S3 junk prefix -- is larger than the datagram that
                // provoked it, sending would make this port a reflection
                // amplifier, so it is not sent. Suppressed here, at the emit
                // site, rather than trusted to configuration checks: this
                // guard holds for every `Tunn` however it was built, including
                // through the C constructors, which deliberately accept an
                // amplifying S3 because a *client* is handed that value by its
                // server and never reaches this arm (`wireguard_read` passes
                // no source address, so `gate_handshake` bails on `UnderLoad`
                // before demanding one). The device's ingress path applies the
                // same parity rule through `reply_policy::cookie_verdict`,
                // which reads the same `amnezia::reply_amplifies` this does --
                // one expression, so the two cannot drift on which side of
                // parity is allowed. That path covers the device's *unconnected*
                // socket only; a peer promoted to a connected socket reaches
                // this arm instead, which is why the warning below is here.
                //
                // `Done` and not an error: the datagram was valid, the peer
                // simply gets no cookie -- the same outcome the device's
                // suppression produces, and the same thing the peer sees from
                // a server whose reply was lost in the flood that put the
                // limiter under load in the first place.
                let packet_size = cookie.len();
                if self
                    .amnezia
                    .cookie_reply_would_amplify(packet_size, wire_len)
                {
                    // Said, not dropped in silence, for the reason
                    // `device::reply_policy` gives at its own suppression site:
                    // the cost of this is every handshake failing for as long as
                    // the flood lasts, the fix is to lower S3, and the operator
                    // can only make it if they are told. This arm is the one the
                    // device's warning does *not* cover -- a peer on a connected
                    // socket (`use_connected_socket` is the default) reaches
                    // `decapsulate` and never the ingress path that warns, and a
                    // Rust embedder driving `decapsulate(Some(addr), ..)` has no
                    // ingress path at all.
                    //
                    // Latched process-wide rather than logged per packet: this
                    // arm fires under flood, which is precisely when a line per
                    // datagram would be its own denial of service. `static` and
                    // not a field on `Tunn`, matching `prepend_outbound`'s
                    // warning -- a tunnel in this state suppresses every reply,
                    // so the second line would only be noise.
                    static WARNED: std::sync::Once = std::sync::Once::new();
                    WARNED.call_once(|| {
                        tracing::warn!(
                            message = "suppressing a cookie reply: S3 makes it larger than the \
                                       packet that provoked it, which is a reflection amplifier. \
                                       Handshakes will fail while this tunnel is under load; \
                                       lower S3.",
                            reply_len = self.amnezia.cookie_reply_len(packet_size),
                            request_len = wire_len,
                        )
                    });
                    return TunnResult::Done;
                }
                // Every other short-buffer exit in this function reports
                // `DestinationBufferTooSmall`; without this one the slice below
                // panics instead, and `decapsulate` is `extern "C"`-reachable,
                // where a panic cannot unwind and the FFI hook turns it into a
                // raised SIGSEGV. Measured before this line existed: a
                // `decapsulate(Some(addr), init, &mut [0u8; 32])` against a
                // zero-budget limiter panicked with "range end index 64 out of
                // range for slice of length 32". Checked here rather than left
                // to `write_to_network`, which only sees the buffer after the
                // copy has already run.
                if dst.len() < packet_size {
                    return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
                }
                dst[..packet_size].copy_from_slice(cookie);
                // The RandomTrailers suffix, if any, is drawn only from the room
                // parity leaves (`TrailerRoom::cookie_reply`), so it cannot
                // turn an attenuating reply into an amplifying one. The check
                // on what actually came out stays anyway: it is the guard, and
                // the bound above is only how the draw avoids tripping it.
                let protocol = self
                    .auto_imitation
                    .learned
                    .or_else(|| self.auto_imitation.hint(src_addr))
                    .or_else(|| imitation::detect::detect(datagram).map(|p| p.protocol()))
                    .unwrap_or(amnezia::AmneziaImitationProtocol::None);
                let result = match self.write_to_network_with_imitation(
                    dst,
                    packet_size,
                    amnezia::TrailerRoom::cookie_reply(wire_len),
                    protocol,
                ) {
                    TunnResult::WriteToNetwork(reply)
                        if amnezia::reply_amplifies(wire_len, reply.len()) =>
                    {
                        TunnResult::Done
                    }
                    other => other,
                };
                self.meta.note_output(PacketKind::CookieReply, &result);
                result
            }
        }
    }

    /// Authenticate and act on one already-parsed packet, with no other
    /// reading of its datagram to fall back on. For the device tests that
    /// drive a responder from a parsed initiation; receive itself goes through
    /// [`inbound::receive`], which may try several readings.
    #[cfg(all(test, feature = "device"))]
    pub(crate) fn handle_verified_packet<'a>(
        &mut self,
        packet: Packet,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        match self.authenticate(packet, dst) {
            Ok(packet) => self.commit(packet, dst),
            Err(e) => TunnResult::Err(e),
        }
    }

    /// Authenticate `packet` as the kind it parsed as, without acting on it.
    ///
    /// The half of receive that may run for a reading of a datagram that turns
    /// out to be wrong (`inbound::receive`), so a refusal must leave nothing
    /// behind: `&self` makes that structural. No handshake state, timestamp,
    /// cookie, session or timer can have moved. The one write is transport's
    /// replay window, and only as the last step of an AEAD open that has
    /// already succeeded -- which is acceptance, after which no other reading
    /// is tried. `dst` then holds the plaintext; on a refusal it is scratch.
    ///
    /// The receiver index of a response, cookie reply or transport packet is
    /// used to find the state to check it against, and a mismatch is refused
    /// before any cryptography -- but it is a routing hint, never the proof.
    ///
    /// Unbudgeted, for the device's anonymous ingress and the tests; receive
    /// uses [`Self::authenticate_with_budget`].
    #[cfg(any(test, feature = "device"))]
    pub(crate) fn authenticate(
        &self,
        packet: Packet,
        dst: &mut [u8],
    ) -> Result<Authenticated, WireGuardError> {
        self.authenticate_with_budget(packet, dst, OutputBudget::UNBOUNDED)
    }

    /// `authenticate`, with the capacity checks of the datagram an
    /// accepted handshake message must be answered with made against `budget`
    /// as well as `dst`. Both are refusals of this reading only: the next one
    /// is still tried (`inbound::receive`).
    pub(crate) fn authenticate_with_budget(
        &self,
        packet: Packet,
        dst: &mut [u8],
        budget: OutputBudget,
    ) -> Result<Authenticated, WireGuardError> {
        match packet {
            Packet::HandshakeInit(p) => {
                tracing::debug!(
                    message = "Received handshake_initiation",
                    remote_idx = p.sender_idx
                );

                // The response, `HANDSHAKE_RESP_SZ` plus its S2 prefix, is a
                // fixed requirement knowable here, so it is checked here,
                // before authentication -- for the reason the response branch
                // below checks its keepalive first. Accepting an initiation
                // commits its timestamp and replaces the handshake state; a
                // refusal raised after that would leave the retry with room
                // failing as a replay. The rate limiter's mac1 and load checks
                // have already passed (`inbound::receive`); a trailer is
                // optional and shrinks to what is left.
                self.admit_answer(
                    AuthenticatedPacketKind::HandshakeInitiation,
                    dst.len(),
                    budget,
                )?;
                self.handshake
                    .authenticate_initiation(&p)
                    .map(Authenticated::HandshakeInit)
            }
            Packet::HandshakeResponse(p) => {
                tracing::debug!(
                    message = "Received handshake_response",
                    local_idx = p.receiver_idx,
                    remote_idx = p.sender_idx
                );

                // Checked before the response is accepted, not after. The
                // keepalive `commit` sends is a data packet with an empty
                // payload, so it needs exactly DATA_OVERHEAD_SZ plus whatever S4
                // prefix `write_to_network` will add -- a fixed requirement,
                // knowable here. Accepting the response retires the initiation
                // it answers (`Handshake::commit_response`), so an error raised
                // after it would discard a valid response and leave the retry
                // -- with a correct buffer -- failing as UnexpectedPacket.
                // Unlike the data path, whose equivalent error is retryable,
                // that would cost the keepalive for good. The same holds for
                // the transport budget, checked first.
                self.admit_answer(
                    AuthenticatedPacketKind::HandshakeResponse,
                    dst.len(),
                    budget,
                )?;

                self.handshake
                    .authenticate_response(&p)
                    .map(|response| Authenticated::HandshakeResponse(Box::new(response)))
            }
            Packet::PacketCookieReply(p) => {
                tracing::debug!(
                    message = "Received cookie_reply",
                    local_idx = p.receiver_idx
                );
                self.handshake
                    .authenticate_cookie_reply(&p)
                    .map(Authenticated::CookieReply)
            }
            Packet::PacketData(p) => {
                let r_idx = p.receiver_idx;

                // Get the (probably) right session
                let session = self.sessions[r_idx as usize % N_SESSIONS].as_ref();
                let session = session.ok_or_else(|| {
                    tracing::trace!(message = "No current session available", remote_idx = r_idx);
                    WireGuardError::NoCurrentSession
                })?;
                let counter = p.counter;
                let len = session.receive_packet_data(p, dst)?.len();
                Ok(Authenticated::Data {
                    receiver_idx: r_idx,
                    len,
                    counter,
                })
            }
        }
    }

    /// Admit the datagram an accepted handshake message of `kind` must be
    /// answered with -- the response to an initiation (`HANDSHAKE_RESP_SZ`
    /// plus its S2 prefix, control budget), the keepalive completing a
    /// response (an empty transport frame plus S4, transport budget) --
    /// against `budget` and `dst_len`. Other kinds are answered with nothing.
    fn admit_answer(
        &self,
        kind: AuthenticatedPacketKind,
        dst_len: usize,
        budget: OutputBudget,
    ) -> Result<(), WireGuardError> {
        match kind {
            AuthenticatedPacketKind::HandshakeInitiation => budget::admit(
                Some(HANDSHAKE_RESP_SZ + self.amnezia.handshake_response_junk_size()),
                dst_len,
                budget.control_for(ControlOutput::Other),
            )
            .map(drop),
            AuthenticatedPacketKind::HandshakeResponse => budget::admit(
                budget::transport_frame(0, self.amnezia.transport_junk_size()),
                dst_len,
                budget.transport,
            )
            .map(drop),
            AuthenticatedPacketKind::Transport | AuthenticatedPacketKind::CookieReply => Ok(()),
        }
    }

    /// Act on a packet [`Self::authenticate`] accepted.
    ///
    /// Everything from here on is the packet's own business. A failure --
    /// a transport plaintext that is not a well-formed IP packet, a `dst` too
    /// small for the handshake response -- is reported, but the datagram has
    /// been accepted as what it authenticated as, and is not read any other way.
    ///
    /// Unbudgeted, for the device tests that commit a packet directly; the
    /// device's anonymous ingress commits through
    /// [`Self::commit_with_imitation`], and receive uses
    /// [`Self::commit_with_budget`].
    #[cfg(all(test, feature = "device"))]
    pub(crate) fn commit<'a>(
        &mut self,
        packet: Authenticated,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        self.commit_with_budget(packet, dst, OutputBudget::UNBOUNDED)
    }

    /// `commit` under the `budget` [`Self::authenticate_with_budget`]
    /// already admitted the answer against: it bounds only the optional
    /// trailer or padding of that answer.
    pub(crate) fn commit_with_budget<'a>(
        &mut self,
        packet: Authenticated,
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        // Accepted, irreversibly, as what it authenticated as -- whatever the
        // commit below then reports. This is the one place acceptance is
        // recorded, for the C report and `decapsulate_from_with_metadata`
        // alike; a cookie reply authenticates no peer (`note_input`).
        // Transport is told apart by the receiver's own keepalive rule
        // (`validate_decapsulated_packet`), malformed inner packets included
        // as data.
        let kind = match &packet {
            Authenticated::HandshakeInit(_) => PacketKind::HandshakeInitiation,
            Authenticated::HandshakeResponse(_) => PacketKind::HandshakeResponse,
            Authenticated::CookieReply(_) => PacketKind::CookieReply,
            Authenticated::Data { len, .. } => match dst.get(..*len).and_then(<[u8]>::first) {
                None | Some(&0) => PacketKind::TransportKeepalive,
                Some(_) => PacketKind::TransportData,
            },
        };
        self.meta.note_input(kind, packet.kind());

        match packet {
            Authenticated::HandshakeInit(init) => self.commit_handshake_init(init, dst, budget),
            Authenticated::HandshakeResponse(response) => {
                self.commit_handshake_response(*response, dst, budget)
            }
            Authenticated::CookieReply(cookie) => self.commit_cookie_reply(cookie),
            Authenticated::Data {
                receiver_idx, len, ..
            } => self.commit_data(receiver_idx, len, dst),
        }
        .unwrap_or_else(TunnResult::from)
    }

    /// Effective outbound imitation. An unresolved auto responder reports `None`.
    /// The requested configuration remains `Auto`; this choice belongs to this peer.
    pub fn imitation_protocol(&self) -> amnezia::AmneziaImitationProtocol {
        use amnezia::AmneziaImitationProtocol as P;
        if self.amnezia.imitation.protocol == P::Auto {
            self.auto_imitation.learned.unwrap_or(P::None)
        } else {
            self.amnezia.imitation.protocol
        }
    }

    /// Pin camouflage only while committing an authenticated initiation. The
    /// hint and outer datagram are untrusted metadata, never authentication.
    ///
    /// Unbudgeted, for the device's anonymous ingress; receive uses
    /// [`Self::commit_with_imitation_and_budget`].
    #[cfg(feature = "device")]
    pub(crate) fn commit_with_imitation<'a>(
        &mut self,
        packet: Authenticated,
        datagram: &[u8],
        hint: Option<amnezia::AmneziaImitationProtocol>,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        self.commit_with_imitation_and_budget(packet, datagram, hint, dst, OutputBudget::UNBOUNDED)
    }

    /// `commit_with_imitation` under the `budget` the answer was admitted
    /// against ([`Self::commit_with_budget`]).
    pub(crate) fn commit_with_imitation_and_budget<'a>(
        &mut self,
        packet: Authenticated,
        datagram: &[u8],
        hint: Option<amnezia::AmneziaImitationProtocol>,
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        use amnezia::AmneziaImitationProtocol as P;
        let previous = self.auto_imitation.learned;
        // Auto must not consume an initiation or pin its hint when the caller
        // cannot hold the imitated response. Preserve fixed-mode commit semantics.
        // Every reading that reaches here has already passed the same room
        // check, and the control budget's, before authentication
        // (`authenticate_with_budget`, AWG-R1-003); this stays as the guard for
        // the commit itself.
        if self.amnezia.imitation.protocol == P::Auto
            && matches!(&packet, Authenticated::HandshakeInit(_))
            && dst.len() < HANDSHAKE_RESP_SZ + self.amnezia.response_packet_junk_size as usize
        {
            return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
        }
        if self.amnezia.imitation.protocol == P::Auto
            && previous.is_none()
            && matches!(&packet, Authenticated::HandshakeInit(_))
        {
            if let Some(protocol) =
                hint.or_else(|| imitation::detect::detect(datagram).map(|p| p.protocol()))
            {
                let resolved = self.amnezia.resolve_imitation(protocol);
                if resolved.imitation.protocol == protocol
                    && protocol != P::None
                    && protocol != P::Auto
                {
                    self.auto_imitation.learned = Some(protocol);
                } else if !self.auto_imitation.warned {
                    tracing::warn!(protocol = protocol.as_str(), "auto imitation refused by header-protection policy; retaining random prefixes");
                    self.auto_imitation.warned = true;
                }
            }
        }
        let result = self.commit_with_budget(packet, dst, budget);
        if matches!(&result, TunnResult::Err(_)) {
            self.auto_imitation.learned = previous;
        } else if previous != self.auto_imitation.learned {
            self.auto_imitation.clear_pending();
            tracing::debug!(
                protocol = self.imitation_protocol().as_str(),
                "learned peer imitation protocol"
            );
            self.amnezia
                .resolve_imitation(self.imitation_protocol())
                .warn_header_protection_nonce();
        }
        result
    }

    fn commit_handshake_init<'a>(
        &mut self,
        init: handshake::AuthenticatedInit,
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let ceiling = budget::ceiling(dst.len(), budget.control_for(ControlOutput::Other));
        // Never in the selected session's slot. Stored there, this session --
        // unconfirmed until transport arrives on it (`commit_data`) -- would
        // overwrite the session in use and, as the occupant of `current`'s
        // slot, be sent on before the peer has it, with no session selected
        // as much as with one.
        let selected_slot = self.current % N_SESSIONS;
        let (packet, session) = self.handshake.commit_initiation(init, dst, selected_slot)?;
        let packet_size = packet.len();

        // Store new session in ring buffer
        let index = session.local_index();
        debug_assert_ne!(index % N_SESSIONS, selected_slot);
        self.sessions[index % N_SESSIONS] = Some(session);
        self.meta.session_stored(index % N_SESSIONS);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeLastPacketSent);
        self.timer_tick_session_established(false, index); // New session established, we are not the initiator

        tracing::debug!(message = "Sending handshake_response", local_idx = index);

        let result = self.write_handshake_to_network(dst, packet_size, ceiling);
        self.meta
            .note_output(PacketKind::HandshakeResponse, &result);
        Ok(result)
    }

    fn commit_handshake_response<'a>(
        &mut self,
        response: handshake::AuthenticatedResponse,
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let transport_junk = self.amnezia.transport_junk_size();
        let session = self.handshake.commit_response(response);

        // A keepalive is padded too -- upstream draws against an empty plaintext.
        // The zero-fill in `format_packet_data` is what keeps it a keepalive: the
        // peer classifies any zero-first-byte plaintext as one. Same budget
        // helper as the data path, so the two frames' bounds cannot drift.
        let window = self.udp_window.get_mut();
        *window = grown_window(*window, self.amnezia.transport_window_observation(0));
        let pad = self.amnezia.content_padding_for_frame(
            0,
            budget::ceiling(dst.len(), budget.transport),
            transport_junk,
            self.udp_window.load(AtomicOrdering::Relaxed),
            &mut self.handshake.rng,
        );

        let keepalive_packet = session.format_packet_data(
            self.handshake.obf,
            &mut self.handshake.rng,
            &[],
            pad,
            dst,
        )?;
        let keepalive_packet_size = keepalive_packet.len();
        // Store new session in ring buffer
        let l_idx = session.local_index();
        let index = l_idx % N_SESSIONS;
        self.sessions[index] = Some(session);
        self.meta.session_stored(index);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick_session_established(true, index); // New session established, we are the initiator
        self.set_current_session(l_idx);
        // The keepalive below is an authenticated send like any other
        // (wireguard-go sends it through `SendKeepalive`): it answers data the
        // old session received meanwhile, and restarts the persistent
        // keepalive interval.
        self.timer_tick(TimerName::TimeLastPacketSent);

        tracing::debug!("Sending keepalive");

        // Send a keepalive as a response
        let result = self.write_to_network(dst, keepalive_packet_size);
        self.meta
            .note_output(PacketKind::TransportKeepalive, &result);
        Ok(result)
    }

    fn commit_cookie_reply<'a>(
        &mut self,
        cookie: [u8; 16],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        self.handshake.commit_cookie(cookie);
        // Not `TimeLastPacketReceived`: that tick is evidence the peer is
        // alive, and a cookie reply is not -- see
        // `Authenticated::moves_endpoint`. Ticking it here let relayed replies
        // keep the KEEPALIVE + REKEY_TIMEOUT new-handshake trigger from ever
        // firing on a dead path. Linux and wireguard-go do not tick it.
        self.timer_tick(TimerName::TimeCookieReceived);

        tracing::debug!("Did set cookie");

        Ok(TunnResult::Done)
    }

    /// Update the index of the currently used session, if needed
    fn set_current_session(&mut self, new_idx: usize) {
        let cur_idx = self.current;
        if cur_idx == new_idx {
            // There is nothing to do, already using this session, this is the common case
            return;
        }
        if self.sessions[cur_idx % N_SESSIONS].is_none()
            || self.timers.session_timers[new_idx % N_SESSIONS]
                >= self.timers.session_timers[cur_idx % N_SESSIONS]
        {
            self.current = new_idx;
            tracing::debug!(message = "New session", session = new_idx);
        }
    }

    /// Act on a transport packet whose plaintext `authenticate` left in
    /// `dst[..len]`.
    fn commit_data<'a>(
        &mut self,
        receiver_idx: u32,
        len: usize,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        self.set_current_session(receiver_idx as usize);

        self.timer_tick(TimerName::TimeLastPacketReceived);

        // Only here, past the AEAD and the replay window: nothing a false
        // reading or a forgery can reach grows the window. Before the inner IP
        // is examined, so an authenticated keepalive or malformed plaintext
        // counts -- the frame crossed the path either way, and that is where
        // amneziawg-go's `RoutineSequentialReceiver` observes it too.
        let window = self.udp_window.get_mut();
        *window = grown_window(*window, self.amnezia.received_window_observation(len));

        Ok(self.validate_decapsulated_packet(&mut dst[..len]))
    }

    /// Formats a new handshake initiation message and store it in dst. If force_resend is true will send
    /// a new handshake, even if a handshake is already in progress (for example when a handshake times out)
    pub fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
    ) -> TunnResult<'a> {
        if self.legacy_refused() {
            return TunnResult::Err(WireGuardError::PmtuApiRequired);
        }
        self.format_handshake_initiation_with_budget(dst, force_resend, OutputBudget::UNBOUNDED)
    }

    /// [`Self::format_handshake_initiation`] with every datagram it may
    /// produce -- burst item, junk, initiation -- bounded by the control
    /// budget [`OutputBudget::control_for`] gives its kind
    /// (`wireguard_force_handshake_ex`, and the no-session write, drain and
    /// tick paths).
    pub(crate) fn format_handshake_initiation_with_budget<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        if self.pending_amnezia_junk.is_some() {
            return self.advance_amnezia_junk(dst, budget);
        }

        if self.handshake.is_in_progress() && !force_resend {
            return TunnResult::Done;
        }

        // Reset only once this cycle's first output is committed -- never on a
        // capacity refusal (see `format_handshake_initiation_now` and
        // `reset_expired_timers_on_first_emit`).
        let reset_expired_timers = self.handshake.is_expired();

        if self.amnezia.emits_pre_handshake() {
            self.pending_amnezia_junk =
                Some(self.new_pre_handshake_burst(None, reset_expired_timers));
            self.meta.note(event::BURST_PREPARED);
            return self.advance_amnezia_junk(dst, budget);
        }

        self.format_handshake_initiation_now_with_budget(
            dst,
            force_resend,
            reset_expired_timers,
            budget,
        )
    }

    /// The pre-handshake burst the current configuration calls for, ahead of
    /// an initiation: the one place a [`PendingAmneziaJunk`] is built.
    ///
    /// Like wgbooster (execute_imitation_obfuscation then send_random_packets
    /// then the handshake), the imitation sequence and the Jc
    /// random/protocol-shaped junk are both emitted: the sequence first, then
    /// `packet_count` junk packets, then the initiation. What is captured here
    /// is only what cannot be read later -- the imitation datagrams, generated
    /// whole, and the Jc count; everything else about the burst and the
    /// initiation behind it is read from the configuration as each datagram
    /// goes out.
    ///
    /// When the configuration calls for no burst at all -- no Jc, no
    /// imitation, or pre-handshake suppressed -- this is an empty burst: no
    /// datagrams, nothing remaining. [`Self::advance_amnezia_junk`] treats that
    /// as "the initiation is due", which is what a pending burst whose
    /// configuration no longer has one must still say.
    ///
    /// `last_packet_at` is the pacing clock the burst starts from: `None` for
    /// a burst no datagram has preceded, or the time the previous burst last
    /// emitted when this one replaces it. That keeps ordinary Jc junk -- and
    /// the initiation of an empty burst -- a full Jd after what already went
    /// out. It does not delay an imitation sequence: each imitation datagram
    /// carries its own protocol delay, measured from the same clock, and the
    /// first is deliberately zero.
    fn new_pre_handshake_burst(
        &mut self,
        last_packet_at: Option<Instant>,
        reset_expired_timers: bool,
    ) -> PendingAmneziaJunk {
        if !self.amnezia.emits_pre_handshake() {
            return PendingAmneziaJunk {
                imitation_datagrams: VecDeque::new(),
                remaining: 0,
                last_packet_at,
                reset_expired_timers,
            };
        }
        PendingAmneziaJunk {
            imitation_datagrams: self
                .amnezia
                .pre_handshake_imitation_datagrams(&mut self.handshake.rng),
            remaining: self.amnezia.pre_handshake_junk.packet_count,
            last_packet_at,
            reset_expired_timers,
        }
    }

    /// [`Self::format_handshake_initiation_now_with_budget`] with no budget.
    #[cfg(test)]
    fn format_handshake_initiation_now<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
        reset_expired_timers: bool,
    ) -> TunnResult<'a> {
        self.format_handshake_initiation_now_with_budget(
            dst,
            force_resend,
            reset_expired_timers,
            OutputBudget::UNBOUNDED,
        )
    }

    /// Shared body of every initiation send -- direct, burst completion and
    /// timer-driven: the mandatory-capacity preflight, then the Expired-cycle
    /// timer reset if `reset_expired_timers`, then the handshake.
    fn format_handshake_initiation_now_with_budget<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
        reset_expired_timers: bool,
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        if self.handshake.is_in_progress() && !force_resend {
            return TunnResult::Done;
        }

        // Mandatory frame: the base initiation and its S1 prefix, against the
        // control budget and then `dst`. Checked before the handshake consumes
        // an index, an ephemeral key or its state, and before any deadline
        // draw, attempt count or timer tick below.
        let ceiling = match budget::admit(
            Some(self.initiation_wire_floor()),
            dst.len(),
            budget.control_for(ControlOutput::Other),
        ) {
            Ok(ceiling) => ceiling,
            Err(e) => return TunnResult::Err(e),
        };

        if reset_expired_timers && self.handshake.is_expired() {
            self.timers.clear();
        }

        let starting_new_handshake = !self.handshake.is_in_progress();

        match self.handshake.format_handshake_initiation(dst) {
            Ok(packet) => {
                let packet_size = packet.len();
                tracing::debug!("Sending handshake_initiation");

                // One retransmission deadline per send, like upstream's
                // `timersHandshakeInitiated`; one attempt limit per cycle, like
                // its per-cycle `maxHandshakeAttempts` snapshot. Unset ranges
                // return the classic constants without touching the RNG.
                self.timers.retransmit_current = self
                    .amnezia
                    .timers
                    .retransmit_timeout(&mut self.handshake.rng)
                    + self.timers.jitter();
                if starting_new_handshake {
                    // The cycle's first initiation is not a retransmission, so
                    // the counter starts empty; the budget is drawn once here
                    // and spent by the retries.
                    self.timers.handshake_attempts = 0;
                    self.timers.max_retransmissions_current = self
                        .amnezia
                        .timers
                        .max_retransmissions(&mut self.handshake.rng);
                    self.timer_tick(TimerName::TimeLastHandshakeStarted);
                } else {
                    self.timers.handshake_attempts =
                        self.timers.handshake_attempts.saturating_add(1);
                }
                self.timer_tick(TimerName::TimeLastPacketSent);
                let result = self.write_handshake_to_network(dst, packet_size, ceiling);
                // Produced and returned -- not sent: the caller has yet to.
                if matches!(result, TunnResult::WriteToNetwork(_)) {
                    self.meta.note(event::INITIATION_PRODUCED);
                }
                self.meta
                    .note_output(PacketKind::HandshakeInitiation, &result);
                result
            }
            Err(e) => TunnResult::Err(e),
        }
    }

    /// `HANDSHAKE_INIT_SZ + S1`: what an initiation needs whatever the trailer
    /// (RandomTrailers shrinks to the room left, down to nothing).
    fn initiation_wire_floor(&self) -> usize {
        HANDSHAKE_INIT_SZ + self.amnezia.handshake_init_junk_size()
    }

    /// Whether the pending burst restarts an Expired cycle that has not begun:
    /// its deferred timer reset is still owed and the handshake is still
    /// Expired, so there is no session, no handshake state and no accepted
    /// packet for the absolute bounds to end -- only the burst's own prepared
    /// protocol output, which may stay pending across capacity refusals.
    pub(super) fn burst_owes_expired_reset(&self) -> bool {
        self.handshake.is_expired()
            && self
                .pending_amnezia_junk
                .as_ref()
                .is_some_and(|p| p.reset_expired_timers)
    }

    /// Spend a pending burst's deferred Expired-cycle timer reset, at the
    /// first datagram actually committed.
    fn reset_expired_timers_on_first_emit(&mut self) {
        if let Some(pending) = &mut self.pending_amnezia_junk {
            if std::mem::take(&mut pending.reset_expired_timers) && self.handshake.is_expired() {
                self.timers.clear();
            }
        }
    }

    /// Emit the pending burst's next datagram, if it is due: an imitation
    /// datagram, a Jc junk datagram, or the deferred initiation. Each is a
    /// control datagram; a refusal -- budget or `dst` -- keeps it pending, as
    /// it was, for a later call.
    fn advance_amnezia_junk<'a>(
        &mut self,
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        let Some(pending) = self.pending_amnezia_junk.as_ref() else {
            return TunnResult::Done;
        };

        // The next imitation datagram carries its own protocol-natural delay;
        // random/protocol junk uses the configured Jd delay.
        let next_datagram_delay = pending.imitation_datagrams.front().map(|(d, _)| *d);
        let delay = next_datagram_delay.unwrap_or_else(|| self.amnezia.pre_handshake_junk.delay());
        let delay_elapsed = pending
            .last_packet_at
            .map(|last| last.elapsed() >= delay)
            .unwrap_or(true);
        let has_queued_datagram = next_datagram_delay.is_some();
        let remaining = pending.remaining;
        // `pending` (immutable borrow) ends here; the rest reborrows as needed.

        if !delay_elapsed {
            return TunnResult::Done;
        }

        // Emit any pre-generated standalone imitation datagrams (DNS/SIP/STUN or
        // browser QUIC Initials) first, one per call.
        if has_queued_datagram {
            let pending = self
                .pending_amnezia_junk
                .as_mut()
                .expect("pending checked above");
            // Check capacity before dequeuing so a too-small buffer can be
            // retried without losing the datagram. An imitation datagram is
            // generated whole and is never cut to fit a budget either: over
            // one, it waits, in its place, for a call whose budget holds it.
            let size = pending
                .imitation_datagrams
                .front()
                .expect("queue checked non-empty above")
                .1
                .len();
            if let Err(e) = budget::admit(
                Some(size),
                dst.len(),
                budget.control_for(ControlOutput::Other),
            ) {
                return TunnResult::Err(e);
            }
            let (_, datagram) = pending.imitation_datagrams.pop_front().unwrap();
            // wgbooster uses a delay-AFTER model: the imitation sequence has no
            // trailing sleep, and send_random_packets() emits its first packet
            // immediately. So once the imitation queue is drained, clear
            // last_packet_at to make the first Jc junk packet (or the handshake,
            // when Jc=0) due immediately rather than waiting one extra Jd. While
            // datagrams remain, time the next one's delay from now.
            pending.last_packet_at = if pending.imitation_datagrams.is_empty() {
                None
            } else {
                Some(Instant::now())
            };
            self.reset_expired_timers_on_first_emit();
            dst[..size].copy_from_slice(&datagram);
            let result = TunnResult::WriteToNetwork(&mut dst[..size]);
            self.meta.note_output(PacketKind::Imitation, &result);
            return result;
        }

        if remaining == 0 {
            // The initiation was deliberately deferred behind the junk packets, so
            // it must be emitted now: force the (re)format. The handshake may
            // already be `InitSent` -- a retransmission burst follows an initiation
            // in flight, and an initiation whose framing failed after it was
            // formatted (the header-protection backstop) leaves it there too -- and
            // a non-forced retry would hit the `is_in_progress()` guard, return
            // `Done`, and silently drop the initiation. A `dst` short of the
            // mandatory frame is refused before anything is formatted. Clear the
            // pending state only once the initiation packet is actually written to
            // the network, so a retry with a larger buffer resends only the
            // initiation, never the junk.
            let reset = self
                .pending_amnezia_junk
                .as_ref()
                .is_some_and(|p| p.reset_expired_timers);
            let result = self.format_handshake_initiation_now_with_budget(dst, true, reset, budget);
            if matches!(result, TunnResult::WriteToNetwork(_)) {
                self.pending_amnezia_junk = None;
            }
            return result;
        }

        // The size range this datagram is drawn from under the control
        // budget -- ordinary junk clamped at both ends, protocol junk refused
        // when the budget is below its protocol's minimum, unless the call
        // bounds ordinary junk only -- then the preflight against the largest
        // size that range can produce, before the draw: deterministic
        // admission, no RNG spent on a refusal, and no retry-dependent size.
        // `dst` never narrows the range.
        let range = match self.amnezia.pre_handshake_junk_range_within(budget) {
            Ok(range) => range,
            Err(e) => return TunnResult::Err(e),
        };
        if dst.len() < self.amnezia.pre_handshake_junk_max_size_in(range) {
            return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
        }
        self.reset_expired_timers_on_first_emit();

        let packet =
            match self
                .amnezia
                .fill_pre_handshake_junk_in(dst, range, &mut self.handshake.rng)
            {
                Ok(packet) => packet,
                Err(e) => return TunnResult::Err(e),
            };

        if let Some(pending) = &mut self.pending_amnezia_junk {
            pending.remaining -= 1;
            pending.last_packet_at = Some(Instant::now());
        }

        let result = TunnResult::WriteToNetwork(packet);
        self.meta.note_output(PacketKind::Junk, &result);
        result
    }

    /// Check if an IP packet is v4 or v6, truncate to the length indicated by the length field
    /// Returns the truncated packet and the source IP as TunnResult
    fn validate_decapsulated_packet<'a>(&mut self, packet: &'a mut [u8]) -> TunnResult<'a> {
        // A keepalive is empty -- or, from a peer using AmneziaWG's
        // `content_padding_addition`, a run of zero bytes, since the padding is
        // appended to an empty payload. amneziawg-go accepts both with a single
        // test on the first byte (`len(packet) == 0 || packet[0] == 0` in
        // device/receive.go), so we do too; rejecting the padded form strands
        // every peer that pads.
        //
        // What rejecting it actually cost is narrower than "the tunnel dies":
        // `handle_data` ticks `TimeLastPacketReceived` *before* calling this, so
        // liveness was never at risk. But `TunnResult::Err` makes the device
        // layer `continue` past `Peer::set_endpoint`, so a roaming peer whose
        // only traffic is keepalives never moves its endpoint, and the
        // connected-socket path logs one line per keepalive.
        //
        // `first()` rather than `packet[0]`: nothing but arm ordering kept the
        // old index in bounds, and this runs under `extern "C"` FFI where an
        // index panic aborts the caller's process instead of unwinding.
        //
        // No valid IP packet starts with a zero byte -- the version nibble would
        // have to be 0 -- so this cannot swallow real traffic. It can still
        // swallow a plaintext that merely starts with one and carries something
        // else after it, which the catch-all below used to report, so note it
        // rather than drop it silently.
        //
        // The note does not call that plaintext malformed, because nothing here
        // establishes it is: this arm cannot tell padding from garbage, and a
        // peer padding with something other than zeros would land in it. It says
        // what was observed and nothing more. Accepting it either way is what
        // matches amneziawg-go, whose rule at device/receive.go is the same
        // first-byte test and which logs every keepalive it takes.
        if matches!(packet.first(), None | Some(&0)) {
            if packet.iter().any(|&b| b != 0) {
                tracing::debug!(
                    message = "Discarding a zero-prefixed plaintext with a non-zero tail",
                    len = packet.len()
                );
            }
            return TunnResult::Done;
        }

        let (computed_len, src_ip_address) =
            if packet[0] >> 4 == 4 && packet.len() >= IPV4_MIN_HEADER_SIZE {
                let len_bytes: [u8; IP_LEN_SZ] = packet[IPV4_LEN_OFF..IPV4_LEN_OFF + IP_LEN_SZ]
                    .try_into()
                    .unwrap();
                let addr_bytes: [u8; IPV4_IP_SZ] = packet
                    [IPV4_SRC_IP_OFF..IPV4_SRC_IP_OFF + IPV4_IP_SZ]
                    .try_into()
                    .unwrap();
                let computed_len = u16::from_be_bytes(len_bytes) as usize;
                // The IPv4 total-length field covers the header too, so a value below
                // the minimum header size describes a packet that cannot exist. The
                // upper-bound check below does not catch it, and the truncation at the
                // end would then hand the tun device a runt -- an empty write, for a
                // total length of 0 -- while crediting `rx_bytes` with the field
                // rather than the bytes received. wireguard-go rejects the same case
                // (`int(length) < ipv4.HeaderLen`). The v6 branch needs no equivalent:
                // it adds IPV6_MIN_HEADER_SIZE to the payload length.
                //
                // The bound is the header the packet itself declares, not the
                // 20-byte minimum: IHL counts 32-bit words, and a total length
                // between 20 and `IHL * 4` hands the caller a buffer shorter
                // than the header it describes. A TUN's stack drops that (and
                // an IHL below 5) as a header error, but an FFI caller that
                // takes `ihl * 4` as the payload offset -- to clamp an MSS, or
                // rewrite an address -- would read past what it was given. The
                // source address at 12..16 lies inside the 20 bytes checked
                // above whatever IHL says, so it is read before this.
                let header_len = usize::from(packet[0] & 0x0f) * 4;
                if header_len < IPV4_MIN_HEADER_SIZE || computed_len < header_len {
                    return TunnResult::Err(WireGuardError::InvalidPacket);
                }
                (computed_len, IpAddr::from(addr_bytes))
            } else if packet[0] >> 4 == 6 && packet.len() >= IPV6_MIN_HEADER_SIZE {
                let len_bytes: [u8; IP_LEN_SZ] = packet[IPV6_LEN_OFF..IPV6_LEN_OFF + IP_LEN_SZ]
                    .try_into()
                    .unwrap();
                let addr_bytes: [u8; IPV6_IP_SZ] = packet
                    [IPV6_SRC_IP_OFF..IPV6_SRC_IP_OFF + IPV6_IP_SZ]
                    .try_into()
                    .unwrap();
                (
                    u16::from_be_bytes(len_bytes) as usize + IPV6_MIN_HEADER_SIZE,
                    IpAddr::from(addr_bytes),
                )
            } else {
                return TunnResult::Err(WireGuardError::InvalidPacket);
            };

        if computed_len > packet.len() {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        }

        self.timer_tick(TimerName::TimeLastDataPacketReceived);
        self.rx_bytes += computed_len;

        match src_ip_address {
            IpAddr::V4(addr) => TunnResult::WriteToTunnelV4(&mut packet[..computed_len], addr),
            IpAddr::V6(addr) => TunnResult::WriteToTunnelV6(&mut packet[..computed_len], addr),
        }
    }

    /// Drain one packet the queue already owns. Never re-admits it.
    ///
    /// No session: drive the handshake the queue is waiting for and leave the
    /// queue untouched. A session: format the head on it; on a refusal the
    /// same head goes back to the front and a capacity error is reported
    /// rather than hidden as `Done`.
    ///
    /// With a session and a finite transport budget, a head whose mandatory
    /// frame is larger than that budget is deleted (owner decision 2A): it is
    /// never encrypted, so it takes no nonce and counts no sent bytes, the
    /// call reports `QUEUE_HEAD_DROPPED`, and the next head is tried. Only the
    /// mandatory frame decides: a head short only of `dst`, or of room for
    /// its padding, stays. One call makes at most as many head operations as
    /// the queue held when it began, and emits at most one packet; when every
    /// head was deleted it returns `Done`.
    fn send_queued_packet<'a>(
        &mut self,
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        if self.packet_queue.is_empty() {
            return TunnResult::Done;
        }
        if !self.has_current_session() {
            return self.format_handshake_initiation_with_budget(dst, false, budget);
        }
        let transport_junk = self.amnezia.transport_junk_size();
        for _ in 0..self.packet_queue.len() {
            let Some(head) = self.packet_queue.front() else {
                break;
            };
            if budget::exceeds(
                budget::transport_frame(head.len(), transport_junk),
                budget.transport,
            ) {
                self.dequeue_packet();
                self.meta.note(event::QUEUE_HEAD_DROPPED);
                continue;
            }
            let Some(packet) = self.dequeue_packet() else {
                break;
            };
            return match self.encapsulate_on_session(&packet, dst, budget) {
                TunnResult::Err(e) => {
                    self.requeue_packet(packet);
                    match e {
                        WireGuardError::DestinationBufferTooSmall
                        | WireGuardError::OutputBudgetExceeded => TunnResult::Err(e),
                        // Unreachable today (the session was checked above,
                        // the budget just now, and formatting reports nothing
                        // else); kept as it was.
                        _ => TunnResult::Done,
                    }
                }
                r => r,
            };
        }
        TunnResult::Done
    }

    fn queue_has_room(&self) -> bool {
        self.packet_queue.len() < MAX_QUEUE_DEPTH
    }

    /// Admit a new application packet at the back: one copy, or nothing and
    /// `PacketQueueFull` when there is no room.
    fn queue_packet(&mut self, packet: &[u8]) -> Result<(), WireGuardError> {
        if !self.queue_has_room() {
            return Err(WireGuardError::PacketQueueFull);
        }
        self.packet_queue.push_back(packet.to_vec());
        self.meta.note(event::QUEUE_ADMITTED);
        Ok(())
    }

    /// Put back the head `dequeue_packet` removed earlier in the same `&mut
    /// self` operation. Nothing is admitted in between, so there is room.
    fn requeue_packet(&mut self, packet: Vec<u8>) {
        debug_assert!(self.packet_queue.len() < MAX_QUEUE_DEPTH);
        self.packet_queue.push_front(packet);
    }

    fn dequeue_packet(&mut self) -> Option<Vec<u8>> {
        self.packet_queue.pop_front()
    }

    /// Frame `dst[..packet_size]` for the wire. A handshake message draws its
    /// RandomTrailers suffix against this tunnel's UDP window; transport has
    /// none (its addition was drawn as padding, inside the AEAD).
    fn write_to_network<'a>(&mut self, dst: &'a mut [u8], packet_size: usize) -> TunnResult<'a> {
        let room = amnezia::TrailerRoom::window(*self.udp_window.get_mut());
        self.write_to_network_with(dst, packet_size, room)
    }

    /// [`Self::write_to_network`] for an initiation or a response, whose
    /// RandomTrailers suffix must also keep the whole datagram within
    /// `ceiling` -- the [`budget::ceiling`] of the control budget the
    /// mandatory frame was admitted under.
    fn write_handshake_to_network<'a>(
        &mut self,
        dst: &'a mut [u8],
        packet_size: usize,
        ceiling: usize,
    ) -> TunnResult<'a> {
        let room = amnezia::TrailerRoom::window(*self.udp_window.get_mut()).within(ceiling);
        self.write_to_network_with(dst, packet_size, room)
    }

    fn write_to_network_with<'a>(
        &mut self,
        dst: &'a mut [u8],
        packet_size: usize,
        room: amnezia::TrailerRoom,
    ) -> TunnResult<'a> {
        self.write_to_network_with_imitation(dst, packet_size, room, self.imitation_protocol())
    }

    fn write_to_network_with_imitation<'a>(
        &mut self,
        dst: &'a mut [u8],
        packet_size: usize,
        room: amnezia::TrailerRoom,
        protocol: amnezia::AmneziaImitationProtocol,
    ) -> TunnResult<'a> {
        match self
            .amnezia
            .resolve_imitation(protocol)
            .prepend_outbound_with_trailer(
                self.handshake.obf,
                dst,
                packet_size,
                Some(room),
                &mut self.handshake.rng,
            ) {
            Ok(packet) => TunnResult::WriteToNetwork(packet),
            Err(e) => TunnResult::Err(e),
        }
    }

    fn estimate_loss(&self) -> f32 {
        let session_idx = self.current;

        let mut weight = 9.0;
        let mut cur_avg = 0.0;
        let mut total_weight = 0.0;

        for i in 0..N_SESSIONS {
            if let Some(ref session) = self.sessions[(session_idx.wrapping_sub(i)) % N_SESSIONS] {
                let (expected, received) = session.current_packet_cnt();

                let loss = if expected == 0 {
                    0.0
                } else {
                    1.0 - received as f32 / expected as f32
                };

                cur_avg += loss * weight;
                total_weight += weight;
                weight /= 3.0;
            }
        }

        if total_weight == 0.0 {
            0.0
        } else {
            cur_avg / total_weight
        }
    }

    /// Return stats from the tunnel:
    /// * Time since last handshake in seconds
    /// * Data bytes sent
    /// * Data bytes received
    pub fn stats(&self) -> (Option<Duration>, usize, usize, f32, Option<u32>) {
        let time = self.time_since_last_handshake();
        let tx_bytes = self.tx_bytes;
        let rx_bytes = self.rx_bytes;
        let loss = self.estimate_loss();
        let rtt = self.handshake.last_rtt;

        (time, tx_bytes, rx_bytes, loss, rtt)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "mock-instant")]
    use crate::noise::timers::{KEEPALIVE_TIMEOUT, REKEY_AFTER_TIME, REKEY_TIMEOUT};

    use super::*;
    use rand_core::{OsRng, RngCore};
    use std::convert::TryInto;

    fn create_two_tuns() -> (Tunn, Tunn) {
        create_two_tuns_with_keepalive(None)
    }

    fn create_two_tuns_with_keepalive(persistent_keepalive: Option<u16>) -> (Tunn, Tunn) {
        let my_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let my_idx = OsRng.next_u32();

        let their_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let their_idx = OsRng.next_u32();

        let my_tun = Tunn::new(
            my_secret_key,
            their_public_key,
            None,
            persistent_keepalive,
            my_idx,
            None,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )
        .unwrap();

        let their_tun = Tunn::new(
            their_secret_key,
            my_public_key,
            None,
            None,
            their_idx,
            None,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )
        .unwrap();

        (my_tun, their_tun)
    }

    fn create_two_tuns_with_amnezia(amnezia: AmneziaConfig) -> (Tunn, Tunn) {
        let my_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let my_idx = OsRng.next_u32();

        let their_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let their_idx = OsRng.next_u32();

        let my_tun = Tunn::new_with_amnezia(
            my_secret_key,
            their_public_key,
            None,
            None,
            my_idx,
            None,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            amnezia.clone(),
        )
        .unwrap();

        let their_tun = Tunn::new_with_amnezia(
            their_secret_key,
            my_public_key,
            None,
            None,
            their_idx,
            None,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            amnezia,
        )
        .unwrap();

        (my_tun, their_tun)
    }

    fn create_handshake_init(tun: &mut Tunn) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_init = tun.format_handshake_initiation(&mut dst, false);
        assert!(matches!(handshake_init, TunnResult::WriteToNetwork(_)));
        let handshake_init = if let TunnResult::WriteToNetwork(sent) = handshake_init {
            sent
        } else {
            unreachable!();
        };

        handshake_init.into()
    }

    fn create_handshake_response(tun: &mut Tunn, handshake_init: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_resp = tun.decapsulate(None, handshake_init, &mut dst);
        assert!(matches!(handshake_resp, TunnResult::WriteToNetwork(_)));

        let handshake_resp = if let TunnResult::WriteToNetwork(sent) = handshake_resp {
            sent
        } else {
            unreachable!();
        };

        handshake_resp.into()
    }

    fn parse_handshake_resp(tun: &mut Tunn, handshake_resp: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, handshake_resp, &mut dst);
        assert!(matches!(keepalive, TunnResult::WriteToNetwork(_)));

        let keepalive = if let TunnResult::WriteToNetwork(sent) = keepalive {
            sent
        } else {
            unreachable!();
        };

        keepalive.into()
    }

    fn parse_keepalive(tun: &mut Tunn, keepalive: &[u8]) {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, keepalive, &mut dst);
        assert!(matches!(keepalive, TunnResult::Done));
    }

    fn unwrap_network_packet(result: TunnResult) -> Vec<u8> {
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        if let TunnResult::WriteToNetwork(sent) = result {
            sent.to_vec()
        } else {
            unreachable!();
        }
    }

    fn create_two_tuns_and_handshake() -> (Tunn, Tunn) {
        create_two_tuns_and_handshake_with_keepalive(None)
    }

    fn create_two_tuns_and_handshake_with_keepalive(
        persistent_keepalive: Option<u16>,
    ) -> (Tunn, Tunn) {
        let (mut my_tun, mut their_tun) = create_two_tuns_with_keepalive(persistent_keepalive);
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);

        (my_tun, their_tun)
    }

    fn create_two_tuns_and_handshake_with_amnezia(amnezia: AmneziaConfig) -> (Tunn, Tunn) {
        let (mut my_tun, mut their_tun) = create_two_tuns_with_amnezia(amnezia);
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);

        (my_tun, their_tun)
    }

    fn create_ipv4_udp_packet() -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let payload = [0, 1, 2, 3];
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    /// Move time forward past a pacing gate, whichever clock is compiled in.
    ///
    /// The imitation and Jc sequences are paced by `Instant::now()`, so a test
    /// that waits for the next datagram has to advance the clock the production
    /// code is actually reading. `std::thread::sleep` only advances the real
    /// one: under `mock-instant` the mocked clock stays put, `update_timers`
    /// finds nothing due, and the test sees `Done` where it expected a
    /// datagram. That is what `cargo hack test --each-feature` hit — these
    /// tests passed under every other feature and failed under this one.
    ///
    /// Advancing the mock is also strictly better where it applies: no real
    /// sleeping, and no dependence on the scheduler waking us late enough.
    fn advance_past_pacing_gate(d: Duration) {
        #[cfg(feature = "mock-instant")]
        mock_instant::thread_local::MockClock::advance(d);
        #[cfg(not(feature = "mock-instant"))]
        std::thread::sleep(d);
    }

    #[cfg(feature = "mock-instant")]
    fn update_timer_results_in_handshake(tun: &mut Tunn) {
        let mut dst = vec![0u8; 2048];
        let result = tun.update_timers(&mut dst);
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        let packet_data = if let TunnResult::WriteToNetwork(data) = result {
            data
        } else {
            unreachable!();
        };
        let packet = Tunn::parse_incoming_packet(tun.handshake.obf, packet_data).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn queued_data_starts_a_fresh_retry_budget_even_when_throttled() {
        let amnezia = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            max_handshake_attempts: (1, 1),
            rekey_timeout: (1, 1),
            ..amnezia::AwgTimers::default()
        });
        for throttled in [false, true] {
            let (mut tunnel, _) = create_two_tuns_with_amnezia(amnezia.clone());
            let mut dst = [0; 2048];
            create_handshake_init(&mut tunnel);
            let advance = || mock_instant::thread_local::MockClock::advance(Duration::from_secs(2));
            advance();
            update_timer_results_in_handshake(&mut tunnel);
            let deadline = tunnel.timers.retransmit_current;
            if !throttled {
                advance();
            }
            let data = create_ipv4_udp_packet();
            assert!(matches!(
                tunnel.encapsulate(&data, &mut dst),
                TunnResult::Done
            ));
            let result = tunnel.handshake_for_queued_data(&mut dst);
            if throttled {
                assert!(matches!(result, TunnResult::Done));
                assert_eq!(tunnel.timers.retransmit_current, deadline);
            } else {
                assert!(matches!(result, TunnResult::WriteToNetwork(_)));
            }
            for _ in 0..2 {
                advance();
                update_timer_results_in_handshake(&mut tunnel);
            }
            advance();
            assert!(matches!(
                tunnel.update_timers(&mut dst),
                TunnResult::Err(WireGuardError::ConnectionExpired)
            ));
        }
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn delayed_rekey_expires_old_keys_and_drains_over_the_latest_session() {
        use mock_instant::thread_local::MockClock;

        for started_at in [175, 178] {
            let (mut local, mut remote) = create_two_tuns_and_handshake();
            let mut dst = [0; 2048];
            let packet = create_ipv4_udp_packet();
            let old = unwrap_network_packet(remote.encapsulate(&packet, &mut dst));
            MockClock::advance(Duration::from_secs(started_at));
            local.expire_sessions();
            assert!(local.time_since_last_handshake().is_some());
            let delayed = create_handshake_init(&mut local);
            MockClock::advance(Duration::from_secs(181 - started_at));
            local.expire_sessions();
            assert!(local.time_since_last_handshake().is_none());
            assert!(matches!(
                local.decapsulate(None, &old, &mut dst),
                TunnResult::Err(_)
            ));
            assert!(matches!(
                local.encapsulate(&packet, &mut dst),
                TunnResult::Done
            ));
            let fresh = local.handshake_for_queued_data(&mut dst);
            let accepted = if started_at == 175 {
                let current = unwrap_network_packet(fresh);
                local.retain_latest_initiation();
                let stale = create_handshake_response(&mut remote, &delayed);
                assert!(matches!(
                    local.decapsulate(None, &stale, &mut dst),
                    TunnResult::Err(WireGuardError::UnexpectedPacket)
                ));
                MockClock::advance(Duration::from_secs(1));
                current
            } else {
                assert!(matches!(fresh, TunnResult::Done));
                delayed
            };
            let response = create_handshake_response(&mut remote, &accepted);
            let keepalive = parse_handshake_resp(&mut local, &response);
            parse_keepalive(&mut remote, &keepalive);
            let queued = unwrap_network_packet(local.decapsulate(None, &[], &mut dst));
            assert!(matches!(
                remote.decapsulate(None, &queued, &mut dst),
                TunnResult::WriteToTunnelV4(p, _) if p == packet.as_slice()
            ));
            assert!(local.packet_queue.is_empty());
        }
    }

    #[test]
    fn create_two_tunnels_linked_to_eachother() {
        let (_my_tun, _their_tun) = create_two_tuns();
    }

    #[test]
    fn handshake_init() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(my_tun.handshake.obf, &init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn handshake_init_and_response() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let packet = Tunn::parse_incoming_packet(my_tun.handshake.obf, &resp).unwrap();
        assert!(matches!(packet, Packet::HandshakeResponse(_)));
    }

    #[test]
    fn full_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        let packet = Tunn::parse_incoming_packet(my_tun.handshake.obf, &keepalive).unwrap();
        assert!(matches!(packet, Packet::PacketData(_)));
    }

    #[test]
    fn full_handshake_plus_timers() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        // Time has not yet advanced so their is nothing to do
        assert!(matches!(my_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn new_handshake_after_two_mins() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];

        // Advance time 1 second and "send" 1 packet so that we send a handshake
        // after the timeout
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));
        let sent_packet_buf = create_ipv4_udp_packet();
        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));

        //Advance to timeout
        mock_instant::thread_local::MockClock::advance(REKEY_AFTER_TIME);
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        update_timer_results_in_handshake(&mut my_tun);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn handshake_no_resp_rekey_timeout() {
        let (mut my_tun, _their_tun) = create_two_tuns();

        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(my_tun.handshake.obf, &init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));

        // Past the retransmission deadline whatever its jitter drew.
        mock_instant::thread_local::MockClock::advance(
            REKEY_TIMEOUT + Duration::from_millis(u64::from(timers::REKEY_TIMEOUT_JITTER_MAX_MS)),
        );
        update_timer_results_in_handshake(&mut my_tun)
    }

    #[test]
    fn one_ip_packet() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];
        let mut their_dst = [0u8; 1024];

        let sent_packet_buf = create_ipv4_udp_packet();

        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));
        let data = if let TunnResult::WriteToNetwork(sent) = data {
            sent
        } else {
            unreachable!();
        };

        let data = their_tun.decapsulate(None, data, &mut their_dst);
        assert!(matches!(data, TunnResult::WriteToTunnelV4(..)));
        let recv_packet_buf = if let TunnResult::WriteToTunnelV4(recv, _addr) = data {
            recv
        } else {
            unreachable!();
        };
        assert_eq!(sent_packet_buf, recv_packet_buf);
    }

    #[test]
    fn amnezia_s1_to_s4_full_handshake_and_data() {
        let amnezia = AmneziaConfig::new(5, 7, 11, 13);
        let (mut my_tun, mut their_tun) = create_two_tuns_with_amnezia(amnezia);
        let init = create_handshake_init(&mut my_tun);
        assert_eq!(init.len(), HANDSHAKE_INIT_SZ + 5);
        assert_eq!(
            u32::from_le_bytes(init[5..9].try_into().unwrap()),
            HANDSHAKE_INIT
        );

        let resp = create_handshake_response(&mut their_tun, &init);
        assert_eq!(resp.len(), HANDSHAKE_RESP_SZ + 7);
        assert_eq!(
            u32::from_le_bytes(resp[7..11].try_into().unwrap()),
            HANDSHAKE_RESP
        );

        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        assert_eq!(keepalive.len(), DATA_OVERHEAD_SZ + 13);
        assert_eq!(
            u32::from_le_bytes(keepalive[13..17].try_into().unwrap()),
            DATA
        );
        parse_keepalive(&mut their_tun, &keepalive);

        let sent_packet_buf = create_ipv4_udp_packet();
        let mut my_dst = [0u8; 2048];
        let mut their_dst = [0u8; 2048];
        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));
        let data = if let TunnResult::WriteToNetwork(sent) = data {
            sent
        } else {
            unreachable!();
        };
        assert_eq!(u32::from_le_bytes(data[13..17].try_into().unwrap()), DATA);

        let data = their_tun.decapsulate(None, data, &mut their_dst);
        assert!(matches!(data, TunnResult::WriteToTunnelV4(..)));
        let recv_packet_buf = if let TunnResult::WriteToTunnelV4(recv, _addr) = data {
            recv
        } else {
            unreachable!();
        };
        assert_eq!(sent_packet_buf, recv_packet_buf);
    }

    #[test]
    fn amnezia_full_handshake_and_data_for_each_imitation_protocol() {
        use amnezia::AmneziaImitationProtocol as P;

        for protocol in [P::None, P::Dns, P::Quic, P::Sip, P::Stun] {
            let amnezia = AmneziaConfig::new(5, 7, 11, 13)
                .with_protocol_imitation(protocol, Some("example.com".to_owned()));
            let (mut my_tun, mut their_tun) = create_two_tuns_with_amnezia(amnezia);

            // Each non-None protocol emits a standalone pre-handshake sequence
            // before the initiation (QUIC's omitted browser defaults to curl = 1
            // Initial). Sleep past the protocol-natural inter-datagram delays
            // (max 20 ms) so the queued datagrams become due.
            let pre_handshake_count = match protocol {
                P::Dns => 3,
                P::Sip | P::Stun => 2,
                P::Quic => 1,
                P::None | P::Auto => 0,
            };
            let mut dst = vec![0u8; 2048];
            let mut result = my_tun.format_handshake_initiation(&mut dst, false);
            for _ in 0..pre_handshake_count {
                assert!(
                    matches!(result, TunnResult::WriteToNetwork(_)),
                    "expected pre-handshake datagram for protocol={:?}",
                    protocol
                );
                advance_past_pacing_gate(Duration::from_millis(25));
                result = my_tun.update_timers(&mut dst);
            }
            let init = unwrap_network_packet(result);

            // Full handshake: every packet type carries a protocol-shaped S-prefix
            // and must still be stripped and parsed by the peer.
            assert_eq!(init.len(), HANDSHAKE_INIT_SZ + 5, "protocol={protocol:?}");
            let resp = create_handshake_response(&mut their_tun, &init);
            assert_eq!(resp.len(), HANDSHAKE_RESP_SZ + 7, "protocol={protocol:?}");
            let keepalive = parse_handshake_resp(&mut my_tun, &resp);
            assert_eq!(
                keepalive.len(),
                DATA_OVERHEAD_SZ + 13,
                "protocol={protocol:?}"
            );
            parse_keepalive(&mut their_tun, &keepalive);

            // Data packet round-trips through the real decapsulate path.
            let sent_packet_buf = create_ipv4_udp_packet();
            let mut my_dst = [0u8; 2048];
            let mut their_dst = [0u8; 2048];
            let data = unwrap_network_packet(my_tun.encapsulate(&sent_packet_buf, &mut my_dst));
            let recv = their_tun.decapsulate(None, &data, &mut their_dst);
            let recv_packet_buf = if let TunnResult::WriteToTunnelV4(recv, _addr) = recv {
                recv
            } else {
                panic!(
                    "expected WriteToTunnelV4 for protocol={:?}, got {:?}",
                    protocol, recv
                );
            };
            assert_eq!(sent_packet_buf, recv_packet_buf, "protocol={protocol:?}");
        }
    }

    /// The counter a data packet carries, read straight out of the wire format.
    ///
    /// The sending counter is private to `Session`, and the point of these
    /// checks is what a peer would see anyway.
    fn counter_of(packet: &[u8]) -> u64 {
        u64::from_le_bytes(packet[8..16].try_into().unwrap())
    }

    // The four checks below cover the two `dst`-too-small sites in
    // `noise::session`, which used to `panic!`. Every caller reaches them
    // through `ffi::wireguard_write` / `_read` / `_tick`, and those are
    // `extern "C"` -- so the panic met rustc's nounwind shim and aborted the
    // process instead of unwinding. What reads here as an ordinary error was,
    // for anyone coming through the C or JNI bindings, the loss of their whole
    // process, and for JNI callers specifically the loss of the JVM.

    #[test]
    fn encapsulate_errors_when_dst_cannot_hold_the_data_packet() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        let packet = create_ipv4_udp_packet();

        let mut one_short = vec![0u8; packet.len() + DATA_OVERHEAD_SZ - 1];
        assert!(matches!(
            my_tun.encapsulate(&packet, &mut one_short),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));

        // The boundary itself, not just the error: an off-by-one in the check
        // would satisfy the assertion above while rejecting valid calls.
        let mut exact = vec![0u8; packet.len() + DATA_OVERHEAD_SZ];
        assert!(matches!(
            my_tun.encapsulate(&packet, &mut exact),
            TunnResult::WriteToNetwork(_)
        ));
    }

    #[test]
    fn encapsulate_at_the_tunnel_mtu_errors_rather_than_aborting() {
        // The most ordinary way in: size both buffers to the tunnel MTU. 1420
        // bytes of payload needs 1452 to seal.
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        let src = vec![0u8; 1420];
        let mut dst = vec![0u8; 1420];
        assert!(matches!(
            my_tun.encapsulate(&src, &mut dst),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));
    }

    #[test]
    fn a_rejected_encapsulate_does_not_advance_the_nonce() {
        // The size check runs before the sending counter is incremented. If it
        // ran after, every rejected call would burn a nonce -- invisible until
        // a peer with a tight replay window started dropping live traffic.
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        let packet = create_ipv4_udp_packet();
        let mut dst = vec![0u8; 2048];

        let first = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
        let before = counter_of(&first);

        let mut too_small = vec![0u8; 8];
        for _ in 0..4 {
            assert!(matches!(
                my_tun.encapsulate(&packet, &mut too_small),
                TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
            ));
        }

        let next = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
        assert_eq!(
            counter_of(&next),
            before + 1,
            "four rejected calls advanced the nonce"
        );
    }

    /// Reject-After-Messages at the `Tunn` level: the last usable nonce is
    /// sent and delivered, the next write is accepted onto the queue and
    /// starts a handshake instead of reusing or wrapping a nonce, the spent
    /// session still receives meanwhile, and the queued packet is delivered on
    /// the new session.
    #[test]
    fn an_exhausted_session_rekeys_instead_of_reusing_a_nonce() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let packet = create_ipv4_udp_packet();
        let mut dst = vec![0u8; 2048];
        let mut their_dst = vec![0u8; 2048];

        my_tun.sessions[my_tun.current % N_SESSIONS]
            .as_ref()
            .unwrap()
            .set_sending_counter(session::REJECT_AFTER_MESSAGES - 1);

        let last = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
        assert_eq!(counter_of(&last), session::REJECT_AFTER_MESSAGES - 1);
        assert!(matches!(
            their_tun.decapsulate(None, &last, &mut their_dst),
            TunnResult::WriteToTunnelV4(p, _) if p == packet.as_slice()
        ));

        // Accepted (queued), and the output is an initiation, not data. Under
        // a frozen mock clock it would carry the first handshake's TAI64N
        // timestamp, and the responder would rightly refuse it as a replay.
        advance_past_pacing_gate(Duration::from_millis(5));
        let init = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
        assert!(matches!(
            Tunn::parse_incoming_packet(my_tun.handshake.obf, &init),
            Ok(Packet::HandshakeInit(_))
        ));
        assert_eq!(my_tun.packet_queue.len(), 1);

        // The spent session can no longer send but still receives.
        let reply = unwrap_network_packet(their_tun.encapsulate(&packet, &mut their_dst));
        assert!(matches!(
            my_tun.decapsulate(None, &reply, &mut dst),
            TunnResult::WriteToTunnelV4(p, _) if p == packet.as_slice()
        ));

        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);

        let queued = unwrap_network_packet(my_tun.decapsulate(None, &[], &mut dst));
        assert!(
            counter_of(&queued) < 2,
            "the queued packet went out on the new session"
        );
        assert!(my_tun.packet_queue.is_empty());
        assert!(matches!(
            their_tun.decapsulate(None, &queued, &mut their_dst),
            TunnResult::WriteToTunnelV4(p, _) if p == packet.as_slice()
        ));
    }

    #[test]
    fn decapsulate_errors_when_dst_cannot_hold_the_plaintext() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let packet = create_ipv4_udp_packet();
        let mut dst = vec![0u8; 2048];
        let sent = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));

        // A caller who sized dst for the plaintext is one AEAD tag short.
        let mut too_small = vec![0u8; packet.len()];
        assert!(matches!(
            their_tun.decapsulate(None, &sent, &mut too_small),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));

        // ... and the datagram survives the refusal. The size check runs before
        // the replay counter is marked, so retrying with a real buffer works
        // rather than being rejected as a replay.
        let mut big = vec![0u8; 2048];
        match their_tun.decapsulate(None, &sent, &mut big) {
            TunnResult::WriteToTunnelV4(recv, _) => assert_eq!(&packet[..], recv),
            // Positional, not `{other:?}`: this crate is edition 2018, where a
            // single-argument `panic!` is not a format string and would print
            // the braces verbatim.
            other => panic!("expected the retry to be accepted, got {:?}", other),
        }
    }

    #[test]
    fn a_padded_keepalive_is_a_keepalive_not_an_invalid_packet() {
        // AmneziaWG's `content_padding_addition` appends zeros to the plaintext,
        // so a keepalive from such a peer arrives as a run of zero bytes rather
        // than as a zero-length payload. amneziawg-go accepts both forms; we used
        // to reject the padded one as InvalidPacket, which makes the device layer
        // skip the endpoint update for a roaming peer and log one line per
        // keepalive.
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut dst = vec![0u8; 2048];
        let mut their_dst = vec![0u8; 2048];

        // 0 is the unpadded form: it pins the empty-plaintext case that the
        // padded one now shares a branch with, so neither can be removed alone.
        for pad in [0usize, 1, 16, 100] {
            let padded_keepalive = vec![0u8; pad];
            let sent = unwrap_network_packet(my_tun.encapsulate(&padded_keepalive, &mut dst));

            match their_tun.decapsulate(None, &sent, &mut their_dst) {
                TunnResult::Done => {}
                // Positional, not `{pad}`/`{other:?}`: this crate is edition
                // 2018, where the single-argument `panic!` next door would print
                // the braces verbatim. Keeping every message in one style is what
                // stops the broken arity from being reintroduced by copy-paste.
                other => panic!(
                    "a {}-byte padded keepalive must be Done, got {:?}",
                    pad, other
                ),
            }
        }

        // The actual new semantic: acceptance keys on the FIRST BYTE, not on the
        // plaintext being all zeros. amneziawg-go does the same
        // (`len(packet) == 0 || packet[0] == 0`), and matching it is the point --
        // narrowing this to `iter().all(|b| b == 0)` would reject a padded
        // keepalive from any implementation whose padding is not zero-filled,
        // restoring the roaming-endpoint bug this PR exists to fix. Nothing
        // pinned that until now: the narrowing left the whole suite green.
        let mut zero_prefixed = vec![0u8; 1];
        zero_prefixed.extend_from_slice(&[0x45, 0x00, 0x14]);
        let sent = unwrap_network_packet(my_tun.encapsulate(&zero_prefixed, &mut dst));
        assert!(
            matches!(
                their_tun.decapsulate(None, &sent, &mut their_dst),
                TunnResult::Done
            ),
            "a plaintext whose first byte is zero must be a keepalive even when \
             later bytes are not"
        );

        // The shape padding actually produces for *data*: a real packet with the
        // zeros appended. The IPv4 total-length field, not the plaintext length,
        // decides what reaches the tunnel, so the padding has to be trimmed --
        // neither delivered to the interface nor grounds for rejecting the
        // packet. This is the half of padding tolerance that the keepalive cases
        // above do not exercise, since a keepalive declares no length.
        let packet = create_ipv4_udp_packet();
        let mut padded = packet.clone();
        padded.extend_from_slice(&[0u8; 16]);
        let sent = unwrap_network_packet(my_tun.encapsulate(&padded, &mut dst));
        match their_tun.decapsulate(None, &sent, &mut their_dst) {
            TunnResult::WriteToTunnelV4(recv, _) => assert_eq!(&packet[..], recv),
            other => panic!("a padded IPv4 packet must arrive trimmed, got {:?}", other),
        }
    }

    #[test]
    fn an_ipv4_total_length_below_the_header_size_is_rejected_not_truncated() {
        // The total-length field covers the header, so anything under 20 is not a
        // packet. Only the upper bound was checked, so these truncated to
        // `packet[..computed_len]` and were handed to the tun device as a runt --
        // an empty write for a total length of 0 -- while `rx_bytes` was credited
        // with the field rather than the bytes actually received. Reaching this
        // needs a peer that completed the handshake, so it is a malicious- or
        // buggy-peer case, not a remote one; wireguard-go rejects it too
        // (`int(length) < ipv4.HeaderLen`).
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut dst = vec![0u8; 2048];
        let mut their_dst = vec![0u8; 2048];

        for bogus_total_len in [0u16, 1, IPV4_MIN_HEADER_SIZE as u16 - 1] {
            let mut runt = create_ipv4_udp_packet();
            runt[IPV4_LEN_OFF..IPV4_LEN_OFF + IP_LEN_SZ]
                .copy_from_slice(&bogus_total_len.to_be_bytes());
            let sent = unwrap_network_packet(my_tun.encapsulate(&runt, &mut dst));

            match their_tun.decapsulate(None, &sent, &mut their_dst) {
                TunnResult::Err(WireGuardError::InvalidPacket) => {}
                other => panic!(
                    "an IPv4 total length of {} must be InvalidPacket, got {:?}",
                    bogus_total_len, other
                ),
            }
        }

        // The smallest total length that does describe a packet still works, so
        // the new bound rejects only what it must.
        let mut minimal = create_ipv4_udp_packet();
        minimal[IPV4_LEN_OFF..IPV4_LEN_OFF + IP_LEN_SZ]
            .copy_from_slice(&(IPV4_MIN_HEADER_SIZE as u16).to_be_bytes());
        let sent = unwrap_network_packet(my_tun.encapsulate(&minimal, &mut dst));
        match their_tun.decapsulate(None, &sent, &mut their_dst) {
            TunnResult::WriteToTunnelV4(recv, _) => {
                assert_eq!(recv.len(), IPV4_MIN_HEADER_SIZE)
            }
            other => panic!(
                "a total length of exactly the header size must be accepted, got {:?}",
                other
            ),
        }
    }

    /// Set IHL (the low nibble of byte 0) and the total length of `packet`.
    fn with_ihl_and_total_len(mut packet: Vec<u8>, ihl: u8, total_len: u16) -> Vec<u8> {
        packet[0] = 0x40 | ihl;
        packet[IPV4_LEN_OFF..IPV4_LEN_OFF + IP_LEN_SZ].copy_from_slice(&total_len.to_be_bytes());
        packet
    }

    /// The total length must cover the header IHL declares, and IHL must
    /// declare at least the 20-byte fixed header. A packet carrying options
    /// is still delivered, trimmed to its total length.
    #[test]
    fn an_ipv4_header_length_the_packet_does_not_cover_is_rejected() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut dst = vec![0u8; 2048];
        let mut their_dst = vec![0u8; 2048];
        // 20-byte header, 8-byte UDP header and payload, padded with room for
        // up to 40 bytes of options.
        let mut base = create_ipv4_udp_packet();
        base.resize(base.len() + 40, 0);

        let mut refused = Vec::new();
        // IHL below the fixed header, with an otherwise valid total length.
        for ihl in 0..5u8 {
            refused.push((ihl, 32u16));
        }
        // IHL 6 (24 bytes) and 15 (60 bytes) with a total length short of it.
        for total in 20..24u16 {
            refused.push((6, total));
        }
        refused.push((15, 59));
        for (ihl, total) in refused {
            let bogus = with_ihl_and_total_len(base.clone(), ihl, total);
            let sent = unwrap_network_packet(my_tun.encapsulate(&bogus, &mut dst));
            match their_tun.decapsulate(None, &sent, &mut their_dst) {
                TunnResult::Err(WireGuardError::InvalidPacket) => {}
                other => panic!(
                    "IHL {} with total length {} must be InvalidPacket, got {:?}",
                    ihl, total, other
                ),
            }
        }

        // Exactly the declared header, and a header with options followed by
        // a payload and trailing bytes: both delivered, trimmed, byte-exact.
        for (ihl, total) in [(6u8, 24u16), (6, 30), (15, 60), (5, 20)] {
            let packet = with_ihl_and_total_len(base.clone(), ihl, total);
            let sent = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
            match their_tun.decapsulate(None, &sent, &mut their_dst) {
                TunnResult::WriteToTunnelV4(recv, src) => {
                    assert_eq!(recv, &packet[..usize::from(total)]);
                    assert_eq!(src, std::net::Ipv4Addr::new(192, 168, 1, 2));
                }
                other => panic!(
                    "IHL {} with total length {} must be delivered, got {:?}",
                    ihl, total, other
                ),
            }
        }
    }

    /// Fragments and the header checksum are deliberately not interpreted:
    /// reassembly and checksum verification belong to the stack the packet is
    /// delivered to, as in Linux WireGuard and wireguard-go, and the AEAD
    /// already proved the bytes are the peer's. Pinned so that neither starts
    /// happening by accident.
    #[test]
    fn ipv4_fragments_and_checksums_are_delivered_as_sent() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut dst = vec![0u8; 2048];
        let mut their_dst = vec![0u8; 2048];
        // More-fragments with offset 0; a later fragment (offset 64 bytes);
        // a header checksum that cannot be right.
        let mut first_fragment = create_ipv4_udp_packet();
        first_fragment[6] = 0x20;
        let mut later_fragment = create_ipv4_udp_packet();
        later_fragment[6..8].copy_from_slice(&8u16.to_be_bytes());
        let mut bad_checksum = create_ipv4_udp_packet();
        bad_checksum[10] ^= 0xff;
        for packet in [first_fragment, later_fragment, bad_checksum] {
            let sent = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
            match their_tun.decapsulate(None, &sent, &mut their_dst) {
                TunnResult::WriteToTunnelV4(recv, _) => assert_eq!(recv, &packet[..]),
                other => panic!("expected delivery, got {:?}", other),
            }
        }
    }

    #[test]
    fn handshake_response_with_a_short_dst_errors_and_stays_retryable() {
        // A dst that comfortably held the 148-byte initiation, but not the
        // 32-byte keepalive the response path emits on the way to a session.
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);

        let mut too_small = vec![0u8; DATA_OVERHEAD_SZ - 1];
        assert!(matches!(
            my_tun.decapsulate(None, &resp, &mut too_small),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));

        // The refusal must not have consumed the response.
        // `receive_handshake_response` clears the handshake state, and the
        // session is not stored until after the keepalive is formatted -- so an
        // error raised between those two points destroys a perfectly good
        // handshake, and the retry below comes back as UnexpectedPacket
        // instead. An error a caller cannot recover from is barely better than
        // the panic this replaced.
        let mut dst = vec![0u8; 2048];
        let keepalive = unwrap_network_packet(my_tun.decapsulate(None, &resp, &mut dst));
        assert_eq!(keepalive.len(), DATA_OVERHEAD_SZ);
    }

    #[test]
    fn update_timers_errors_when_dst_cannot_hold_a_keepalive() {
        // The nastiest shape of the original defect: identical calls with
        // identical arguments return Done, until a persistent keepalive falls
        // due and the same call reaches the formatter. Nothing the caller can
        // inspect beforehand tells the two apart, so this could not be fixed by
        // validating arguments at the FFI boundary.
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake_with_keepalive(Some(1));
        let mut small = vec![0u8; DATA_OVERHEAD_SZ - 1];

        assert!(matches!(my_tun.update_timers(&mut small), TunnResult::Done));

        advance_past_pacing_gate(Duration::from_millis(1100));
        assert!(matches!(
            my_tun.update_timers(&mut small),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));
    }

    #[test]
    fn a_rejected_amnezia_encapsulate_does_not_advance_the_nonce() {
        // The S4 form of the same rule, and the reason the preflight lives in
        // `encapsulate` rather than in `format_packet_data`: the formatter
        // bounds only the base frame and then advances the counter, while the
        // S4 prefix is added afterwards by `write_to_network`. A dst between
        // those two sizes burned one nonce per rejected call.
        const S4: usize = 600;
        let (mut my_tun, _their_tun) =
            create_two_tuns_and_handshake_with_amnezia(AmneziaConfig::new(0, 0, 0, S4 as u16));
        let packet = create_ipv4_udp_packet();
        let exact = packet.len() + DATA_OVERHEAD_SZ + S4;

        let mut roomy = vec![0u8; 2048];
        let first = unwrap_network_packet(my_tun.encapsulate(&packet, &mut roomy));
        // The emitted datagram carries the S4 prefix, so the WireGuard frame --
        // and the counter inside it -- begins S4 bytes in.
        let before = counter_of(&first[S4..]);

        let mut in_the_window = vec![0u8; exact - 1];
        for _ in 0..8 {
            assert!(matches!(
                my_tun.encapsulate(&packet, &mut in_the_window),
                TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
            ));
        }

        // The boundary pinned from below too: an off-by-one preflight would
        // satisfy every assertion above while rejecting a valid send.
        let mut at_the_boundary = vec![0u8; exact];
        let next = unwrap_network_packet(my_tun.encapsulate(&packet, &mut at_the_boundary));
        assert_eq!(next.len(), exact);
        assert_eq!(
            counter_of(&next[S4..]),
            before + 1,
            "eight rejected calls advanced the nonce"
        );
    }

    #[test]
    fn handshake_response_with_a_short_dst_stays_retryable_under_amnezia() {
        // As the non-Amnezia case, but the requirement is DATA_OVERHEAD_SZ + S4.
        // Preflighting only the base frame let a dst in between consume the
        // response and then fail, losing the keepalive for good.
        const S4: usize = 64;
        let (mut my_tun, mut their_tun) =
            create_two_tuns_with_amnezia(AmneziaConfig::new(0, 0, 0, S4 as u16));
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);

        let mut too_small = vec![0u8; DATA_OVERHEAD_SZ + S4 - 1];
        assert!(matches!(
            my_tun.decapsulate(None, &resp, &mut too_small),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));

        // Exactly enough, and the same response: this asserts both that the
        // preflight is not off by one and that the refusal did not consume it.
        let mut exact = vec![0u8; DATA_OVERHEAD_SZ + S4];
        let keepalive = unwrap_network_packet(my_tun.decapsulate(None, &resp, &mut exact));
        assert_eq!(keepalive.len(), DATA_OVERHEAD_SZ + S4);
    }

    #[test]
    fn encapsulate_without_a_session_is_not_gated_on_the_transport_size() {
        // The preflight belongs to the established-session branch alone. With
        // no session, `encapsulate` emits a 148-byte handshake initiation and
        // queues the packet for retry -- neither of which has anything to do
        // with src.len() or S4. Hoisting the preflight out of that branch would
        // fail this call, leave the tunnel unable to come up at all, and drop
        // the packet instead of queueing it.
        //
        // This is here because the rest of the suite does not notice that
        // mistake: every other test passes with the preflight hoisted.
        const S4: usize = 4000;
        let (mut my_tun, _their_tun) =
            create_two_tuns_with_amnezia(AmneziaConfig::new(0, 0, 0, S4 as u16));
        let packet = create_ipv4_udp_packet();

        // The buffer every other test here uses, and far short of the
        // src.len() + DATA_OVERHEAD_SZ + S4 a transport packet would need.
        let mut dst = vec![0u8; 2048];
        let init = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
        assert_eq!(init.len(), HANDSHAKE_INIT_SZ);
        assert_eq!(
            my_tun.packet_queue.len(),
            1,
            "the packet must be queued for retry, not dropped"
        );
    }

    /// A junk prefix too short to hold a nonce is refused at construction.
    ///
    /// Header protection reads its nonce out of the junk prefix, so with S below
    /// `NONCE_SIZE` every outbound packet is refused for the life of the tunnel.
    /// That used to surface at send time as `DestinationBufferTooSmall`, which
    /// points a library consumer at a buffer that was never the problem -- and
    /// it is reachable from the public API alone, not just from the UAPI where
    /// `validate` would have caught it.
    #[test]
    fn a_prefix_too_short_to_nonce_is_refused_at_construction() {
        const KEY: [u8; 32] = [0x5a; 32];
        let secret = x25519::StaticSecret::random_from_rng(OsRng);
        let public = x25519::PublicKey::from(&secret);

        // S1 = 0 with a key set: no nonce can ever be taken from it.
        let broken = AmneziaConfig::new(0, 130, 110, 80).with_header_protection(KEY);
        let err = match Tunn::new_with_obfuscation(
            secret.clone(),
            public,
            None,
            None,
            100,
            None,
            Default::default(),
            broken,
        ) {
            Ok(_) => panic!("a config that can never emit a datagram was accepted"),
            Err(e) => e,
        };
        assert!(
            err.contains("S1") && err.contains("nonce"),
            "the error must name the offending S size: {}",
            err
        );

        // The same sizes without a key are fine -- the rule is conditional on
        // header protection being on, which is also what upstream does.
        assert!(
            Tunn::new_with_obfuscation(
                secret,
                public,
                None,
                None,
                100,
                None,
                Default::default(),
                AmneziaConfig::new(0, 130, 110, 80),
            )
            .is_ok(),
            "the nonce rule must not fire when no key is set"
        );
    }

    /// The guard measures the datagram in hand, not the initiation it assumes.
    ///
    /// A cookie is demanded for a handshake **response** as well as an
    /// initiation (`RateLimiter::verify_packet` matches both), and a response is
    /// `HANDSHAKE_RESP_SZ + S2` on the wire -- 56 bytes shorter than an
    /// initiation before any prefix. So a reply that attenuates against an
    /// initiation can still amplify against a response, and the sibling test
    /// above cannot see it: every case there provokes with an initiation and
    /// sets S2 = 0.
    ///
    /// This is not hypothetical coverage. Replacing the guard's `wire_len` with
    /// `HANDSHAKE_INIT_SZ + S1` -- the shape someone writes when they picture
    /// only the initiation path -- leaves every case of the sibling test green,
    /// and is killed here.
    #[test]
    fn the_response_bound_is_measured_against_the_response() {
        use std::cmp::Ordering;

        // S1 = 120, S3 = 100: a 64 + 100 = 164-byte reply. Against the
        // initiation (148 + 120 = 268) it attenuates, so the initiation-only
        // view says "send". Against the response (92 + S2) it is the S2 that
        // decides.
        const S3: u16 = 100;
        let reply_len = COOKIE_REPLY_SZ + S3 as usize;
        assert_eq!(reply_len, 164, "sanity: the reply size every label assumes");

        // (S2, response wire length, reply vs response, what the sizes mean)
        //
        // The wire length and the ordering are stated rather than derived so
        // that a case cannot silently stop representing what its label says:
        // both are checked against the arithmetic and the packet in hand.
        let cases = [
            (
                0u16,
                92usize,
                Ordering::Greater,
                "amplifying: 164-byte reply to a 92-byte response",
            ),
            (
                200,
                292,
                Ordering::Less,
                "attenuating: 164-byte reply to a 292-byte response",
            ),
            (
                72,
                164,
                Ordering::Equal,
                "parity: 164-byte reply to a 164-byte response",
            ),
        ];
        for (s2, response_len, ordering, label) in cases {
            assert_eq!(
                HANDSHAKE_RESP_SZ + s2 as usize,
                response_len,
                "the case table's response length disagrees with S2: {}",
                label
            );
            assert_eq!(
                reply_len.cmp(&response_len),
                ordering,
                "the case table's ordering disagrees with its lengths: {}",
                label
            );
            let expect_suppressed = ordering == Ordering::Greater;

            // The *initiator* is starved here, so it is the one that demands a
            // cookie -- for the response its peer sends back.
            let (mut my_tun, mut their_tun) = cookie_provoking_pair_with_budgets(
                AmneziaConfig::new(120, s2, S3, 0),
                Some(0),
                None,
            );

            let mut dst = vec![0u8; 2048];
            let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));

            let src = Some(std::net::IpAddr::from([10, 0, 0, 1]));
            let mut their_dst = vec![0u8; 2048];
            let response =
                unwrap_network_packet(their_tun.decapsulate(src, &init, &mut their_dst)).to_vec();
            assert_eq!(
                response.len(),
                response_len,
                "sanity: the provoking packet must be a response: {}",
                label
            );

            let mut my_dst = vec![0u8; 2048];
            let result = my_tun.decapsulate(src, &response, &mut my_dst);

            // And the initiation view really would disagree, or this test is
            // not covering the thing it says it covers.
            assert!(
                reply_len <= init.len(),
                "sanity: this reply must attenuate against the initiation,                  or the sibling test would already catch the mutation: {}",
                label
            );

            if expect_suppressed {
                assert!(
                    matches!(result, TunnResult::Done),
                    "{}: the reply must be suppressed, got {:?}",
                    label,
                    result
                );
            } else {
                let cookie = match result {
                    TunnResult::WriteToNetwork(c) => c,
                    other => panic!("{}: the cookie must still be sent, got {:?}", label, other),
                };
                assert_eq!(cookie.len(), reply_len, "{}", label);
            }
        }
    }

    /// An initiator and a responder sharing `amnezia`, the responder's rate
    /// limiter opened with a zero budget.
    ///
    /// Budget zero means the first handshake message the responder sees is
    /// already "under load", so it draws a cookie reply instead of being
    /// processed -- which is the only way to reach the cookie arm of
    /// `decapsulate` without flooding, and why the tests that use this cannot
    /// flake. Three of them need exactly this pair and differ only in the
    /// config, so it is written once.
    fn cookie_provoking_pair(amnezia: AmneziaConfig) -> (Tunn, Tunn) {
        cookie_provoking_pair_with_budgets(amnezia, None, Some(0))
    }

    /// The same pair with either end's rate-limit budget chosen.
    ///
    /// `None` is the ordinary `PEER_HANDSHAKE_RATE_LIMIT`; `Some(0)` makes that
    /// end treat its first handshake message as already under load. Which end
    /// is starved decides *which packet kind* provokes the cookie, and that is
    /// the whole point of having this knob: starving the responder provokes a
    /// reply to an **initiation** (`HANDSHAKE_INIT_SZ + S1` on the wire),
    /// starving the initiator provokes one to a **response**
    /// (`HANDSHAKE_RESP_SZ + S2`). A guard that compared against the initiation
    /// bound instead of the datagram in hand passes every initiation-provoked
    /// test, so the second shape is not redundant coverage -- it is the only
    /// thing that distinguishes the two.
    fn cookie_provoking_pair_with_budgets(
        amnezia: AmneziaConfig,
        my_budget: Option<u64>,
        their_budget: Option<u64>,
    ) -> (Tunn, Tunn) {
        let my_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let my_public = x25519::PublicKey::from(&my_secret);
        let their_secret = x25519::StaticSecret::random_from_rng(OsRng);
        let their_public = x25519::PublicKey::from(&their_secret);

        let my_tun = Tunn::new_with_obfuscation(
            my_secret,
            their_public,
            None,
            None,
            100,
            my_budget.map(|b| Arc::new(RateLimiter::new(&my_public, b))),
            Default::default(),
            amnezia.clone(),
        )
        .unwrap();
        let their_tun = Tunn::new_with_obfuscation(
            their_secret,
            my_public,
            None,
            None,
            101,
            their_budget.map(|b| Arc::new(RateLimiter::new(&their_public, b))),
            Default::default(),
            amnezia,
        )
        .unwrap();
        (my_tun, their_tun)
    }

    /// The whole cookie exchange through `decapsulate_from`: the cookie is
    /// issued to one endpoint, and the initiation that carries it is accepted
    /// from that endpoint only. From another port of the same address --
    /// another client behind the same NAT -- a fresh cookie is demanded.
    #[test]
    fn a_cookie_is_honoured_only_from_the_endpoint_it_was_issued_to() {
        let (mut my_tun, mut their_tun) = cookie_provoking_pair(AmneziaConfig::default());
        let mut dst = vec![0u8; 2048];
        let issued: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let neighbour: SocketAddr = "198.51.100.7:40001".parse().unwrap();

        let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));
        let cookie =
            unwrap_network_packet(their_tun.decapsulate_from(Some(issued), &init, &mut dst));
        assert_eq!(cookie.len(), COOKIE_REPLY_SZ);
        assert!(matches!(
            my_tun.decapsulate(None, &cookie, &mut dst),
            TunnResult::Done
        ));

        // A fresh initiation, now carrying mac2 under that cookie (and, under
        // a frozen mock clock, a timestamp the responder has not seen).
        advance_past_pacing_gate(Duration::from_millis(5));
        let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, true));
        let refused =
            unwrap_network_packet(their_tun.decapsulate_from(Some(neighbour), &init, &mut dst));
        assert_eq!(
            refused.len(),
            COOKIE_REPLY_SZ,
            "a neighbour's mac2 was honoured"
        );
        let response =
            unwrap_network_packet(their_tun.decapsulate_from(Some(issued), &init, &mut dst));
        assert!(matches!(
            Tunn::parse_incoming_packet(their_tun.handshake.obf, &response),
            Ok(Packet::HandshakeResponse(_))
        ));
    }

    /// An accepted cookie reply stores the cookie and is not evidence that the
    /// peer is alive: `TimeLastPacketReceived` stays where it was, so the
    /// new-handshake trigger it gates is not deferred. A second delivery of the
    /// same reply is refused, since the mac1 it answers is spent.
    #[test]
    fn a_cookie_reply_is_stored_once_and_does_not_tick_last_packet_received() {
        let (mut my_tun, mut their_tun) = cookie_provoking_pair(AmneziaConfig::default());
        let mut dst = vec![0u8; 2048];
        let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));
        let src = Some(std::net::IpAddr::from([10, 0, 0, 1]));
        let cookie = unwrap_network_packet(their_tun.decapsulate(src, &init, &mut dst));
        assert_eq!(cookie.len(), COOKIE_REPLY_SZ);

        // A tick would record the current poll time; move it off zero first,
        // or the assertion below could not tell a tick from none.
        advance_past_pacing_gate(Duration::from_millis(50));
        my_tun.update_timers(&mut dst);
        let received_before = my_tun.timers[TimerName::TimeLastPacketReceived];
        assert!(my_tun.timers[TimerName::TimeCurrent] > received_before);

        assert!(matches!(
            my_tun.decapsulate(src, &cookie, &mut dst),
            TunnResult::Done
        ));
        assert!(my_tun.handshake.has_cookie());
        assert_eq!(
            my_tun.timers[TimerName::TimeLastPacketReceived],
            received_before,
            "a cookie reply ticked TimeLastPacketReceived"
        );
        assert_eq!(
            my_tun.timers[TimerName::TimeCookieReceived],
            my_tun.timers[TimerName::TimeCurrent]
        );

        assert!(matches!(
            my_tun.decapsulate(src, &cookie, &mut dst),
            TunnResult::Err(WireGuardError::UnexpectedPacket)
        ));
    }

    /// A cookie reply the caller's buffer cannot hold is an error, not a panic.
    ///
    /// `decapsulate` is reachable through `extern "C"` entry points, where a
    /// panic cannot unwind and the FFI panic hook turns it into `raise(SIGSEGV)`
    /// -- so the difference between these two outcomes is a host process that
    /// keeps running and one that does not. Every other short-buffer exit in
    /// `decapsulate` already reports `DestinationBufferTooSmall`; this arm did
    /// not, and panicked with "range end index 64 out of range for slice of
    /// length 32" instead.
    ///
    /// S3 = 0, so the amplification guard above does not claim the return
    /// first: this has to reach the copy to test anything.
    #[test]
    fn a_cookie_reply_that_does_not_fit_the_destination_is_an_error() {
        let (mut my_tun, mut their_tun) = cookie_provoking_pair(AmneziaConfig::default());

        let mut dst = vec![0u8; 2048];
        let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));

        let src = Some(std::net::IpAddr::from([10, 0, 0, 1]));
        let mut too_small = vec![0u8; COOKIE_REPLY_SZ - 1];
        assert!(
            matches!(
                their_tun.decapsulate(src, &init, &mut too_small),
                TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
            ),
            "a destination too small for the cookie reply must be reported, not panicked on"
        );

        // And a buffer that is exactly big enough still gets the reply, or the
        // check above could be refusing everything.
        let mut exact = vec![0u8; COOKIE_REPLY_SZ];
        let cookie = unwrap_network_packet(their_tun.decapsulate(src, &init, &mut exact));
        assert_eq!(cookie.len(), COOKIE_REPLY_SZ);
    }

    /// A `Tunn` refuses to emit a cookie reply larger than the packet that
    /// provoked it, whoever built the tunnel and however it is driven.
    ///
    /// This is the guard at the emit site itself, and it exists because every
    /// other defence is positional. The config-time complaint refuses nothing
    /// -- both the device's `set=1` door and the C constructors accept an
    /// amplification-prone S3 and warn, because a client is handed S3 by its
    /// server and the stock AmneziaWG installer rolls such values; the device's
    /// `reply_policy::cookie_verdict` runs only on the device's own ingress
    /// path; and the C ABI is safe only because `wireguard_read` passes no
    /// source address. None of that protects a Rust embedder calling
    /// `decapsulate(Some(addr), ..)` -- which is public API -- or a future
    /// address-carrying FFI read. This does: the comparison is wire length
    /// against wire length, the same parity rule `cookie_verdict` applies, so
    /// an amplifying configuration can exist without an amplifying *port*
    /// existing anywhere.
    ///
    /// Three shapes: an amplifying reply is suppressed, an attenuating reply
    /// still goes out (the guard is not a blanket drop of WireGuard's flood
    /// defence), and exact parity still goes out (the bound is `>`, matching
    /// `cookie_verdict` -- at parity reflection gains an attacker nothing).
    ///
    /// A limiter with a zero budget forces the cookie on the first message, so
    /// this needs no flooding and cannot flake.
    #[test]
    fn an_amplifying_cookie_reply_is_suppressed_at_the_emit_site() {
        // (S1, S3, must the reply be suppressed, what the sizes mean). The
        // provoking packet is an initiation of HANDSHAKE_INIT_SZ + S1 wire
        // bytes; the reply would be COOKIE_REPLY_SZ + S3.
        //
        // The expectation is declared per case, not recomputed from the sizes:
        // with `if reply_len > init.len()` deciding which assertion runs, moving
        // one S3 during a refactor could drop every case into the "must be sent"
        // branch and the suppression assertion would stop executing without any
        // test going red.
        let cases = [
            (
                0u16,
                100u16,
                true,
                "amplifying: 164-byte reply to a 148-byte packet",
            ),
            (
                120,
                110,
                false,
                "attenuating: 174-byte reply to a 268-byte packet",
            ),
            (0, 84, false, "parity: 148-byte reply to a 148-byte packet"),
        ];
        for (s1, s3, expect_suppressed, label) in cases {
            let (mut my_tun, mut their_tun) =
                cookie_provoking_pair(AmneziaConfig::new(s1, 0, s3, 0));

            let mut dst = vec![0u8; 2048];
            let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));
            assert_eq!(
                init.len(),
                HANDSHAKE_INIT_SZ + s1 as usize,
                "sanity: {}",
                label
            );

            let src = Some(std::net::IpAddr::from([10, 0, 0, 1]));
            let mut their_dst = vec![0u8; 2048];
            let result = their_tun.decapsulate(src, &init, &mut their_dst);

            // Named from the constants, not from 64 and 148, so a change to
            // either wire size is caught here rather than in the field -- the
            // reason `packet_sizes` exists for the `device` tests.
            let reply_len = COOKIE_REPLY_SZ + s3 as usize;
            assert_eq!(
                expect_suppressed,
                reply_len > init.len(),
                "the case table's own arithmetic disagrees with its expectation: {}",
                label
            );
            if expect_suppressed {
                assert!(
                    matches!(result, TunnResult::Done),
                    "{}: the reply must be suppressed, got {:?}",
                    label,
                    result
                );
            } else {
                let cookie = match result {
                    TunnResult::WriteToNetwork(c) => c,
                    other => panic!("{}: the cookie must still be sent, got {:?}", label, other),
                };
                assert_eq!(cookie.len(), reply_len, "{}", label);
            }
        }
    }

    /// The stock amneziawg-install profile, which every configuration door now
    /// loads with cookies on, never draws an amplifying cookie reply from a
    /// `Tunn` -- the path every connected-socket peer, FFI caller and Rust
    /// embedder takes.
    ///
    /// S1 = 136, S2 = 59, S3 = 149, S4 = 16, the installer's H1-H4 ranges,
    /// header protection and RandomTrailers on, DisableCookies off: exactly
    /// what the live Raspberry Pi run was handed. Its cookie reply is 213 bytes
    /// before any trailer. Both message kinds that reach the under-load gate
    /// are driven at their minimum wire size, each sent with RandomTrailers
    /// off so the size is exact. RandomTrailers must match on both peers -- an
    /// RT-off receiver takes only exact-size handshake messages -- so the
    /// provoking side is built RT-off, sends its exact message, and is then
    /// switched to the stock profile with `set_obfuscation` (which keeps the
    /// in-flight handshake) before the reply arrives:
    ///
    /// * a 151-byte **response** (92 + S2) to a starved initiator: 213 > 151,
    ///   so no reply at all -- this is the path the old `set=1` refusal was
    ///   worried about, now held by the emit-site guard alone;
    /// * a 284-byte **initiation** (148 + S1) to a starved responder:
    ///   213 <= 284, so the cookie goes out, never larger than the request
    ///   however much trailer room the draw uses (zero included), and the
    ///   initiator authenticates it and stores the cookie -- the flood defence
    ///   still works for the stock profile, which is what refusing it cost.
    ///
    /// With the configuration refusal gone, this and the device-level
    /// `an_amplification_prone_profile_loads_and_its_cookie_replies_never_amplify`
    /// are what stand between an accepted profile and a reflector.
    #[test]
    fn the_stock_installer_profile_never_draws_an_amplifying_cookie_reply() {
        const INIT_WIRE: usize = HANDSHAKE_INIT_SZ + 136;
        const RESP_WIRE: usize = HANDSHAKE_RESP_SZ + 59;
        const COOKIE_WIRE: usize = COOKIE_REPLY_SZ + 149;
        assert_eq!((INIT_WIRE, RESP_WIRE, COOKIE_WIRE), (284, 151, 213));

        let obf = ObfuscationRanges::new(
            21806348, 121806347, 880390969, 980390968, 1131164401, 1231164400, 1662290386,
            1762290385,
        )
        .unwrap();
        let stock = AmneziaConfig::new(136, 59, 149, 16)
            .with_header_protection([0x42; 32])
            .with_random_trailers(true);
        assert!(!stock.disable_cookies);
        assert!(
            stock.cookie_amplification_complaint().is_some(),
            "sanity: the profile is amplification-prone on the response bound"
        );
        // The sender of each provoking message: same framing, RandomTrailers
        // off, so its message is exactly the minimum size on the wire.
        let exact = stock.clone().with_random_trailers(false);

        let build = |secret: x25519::StaticSecret,
                     peer: x25519::PublicKey,
                     index: u32,
                     budget: Option<u64>,
                     amnezia: &AmneziaConfig| {
            let public = x25519::PublicKey::from(&secret);
            Tunn::new_with_obfuscation(
                secret,
                peer,
                None,
                None,
                index,
                budget.map(|b| Arc::new(RateLimiter::new(&public, b))),
                obf,
                amnezia.clone(),
            )
            .unwrap()
        };
        let src = Some(std::net::IpAddr::from([10, 0, 0, 1]));

        // --- a minimum response to a starved initiator: suppressed -----------
        for _ in 0..16 {
            let i_secret = x25519::StaticSecret::random_from_rng(OsRng);
            let r_secret = x25519::StaticSecret::random_from_rng(OsRng);
            let i_public = x25519::PublicKey::from(&i_secret);
            let r_public = x25519::PublicKey::from(&r_secret);
            let mut initiator = build(i_secret, r_public, 200, Some(0), &exact);
            let mut responder = build(r_secret, i_public, 201, None, &exact);

            let mut buf = vec![0u8; 2048];
            let init =
                unwrap_network_packet(initiator.format_handshake_initiation(&mut buf, false))
                    .to_vec();
            let mut rbuf = vec![0u8; 2048];
            let response =
                unwrap_network_packet(responder.decapsulate(src, &init, &mut rbuf)).to_vec();
            assert_eq!(response.len(), RESP_WIRE, "a minimum-size response");
            // The receiving end runs the full stock profile, trailers on.
            initiator.set_obfuscation(obf, stock.clone());

            let mut out = vec![0u8; 2048];
            match initiator.decapsulate(src, &response, &mut out) {
                TunnResult::Done => {}
                other => panic!(
                    "a {}-byte cookie reply to a {}-byte response must be suppressed, got {:?}",
                    COOKIE_WIRE, RESP_WIRE, other
                ),
            }
        }

        // --- a minimum initiation to a starved responder: sent, bounded -------
        for _ in 0..64 {
            let i_secret = x25519::StaticSecret::random_from_rng(OsRng);
            let r_secret = x25519::StaticSecret::random_from_rng(OsRng);
            let i_public = x25519::PublicKey::from(&i_secret);
            let r_public = x25519::PublicKey::from(&r_secret);
            let mut initiator = build(i_secret, r_public, 300, None, &exact);
            let mut responder = build(r_secret, i_public, 301, Some(0), &stock);

            let mut buf = vec![0u8; 2048];
            let init =
                unwrap_network_packet(initiator.format_handshake_initiation(&mut buf, false))
                    .to_vec();
            assert_eq!(init.len(), INIT_WIRE, "a minimum-size initiation");
            // To take a cookie reply that may carry a trailer, the initiator
            // must run the stock profile too.
            initiator.set_obfuscation(obf, stock.clone());

            let mut rbuf = vec![0u8; 2048];
            let cookie = match responder.decapsulate(src, &init, &mut rbuf) {
                TunnResult::WriteToNetwork(c) => c.to_vec(),
                other => panic!(
                    "a {}-byte cookie reply to a {}-byte initiation must be sent, got {:?}",
                    COOKIE_WIRE, INIT_WIRE, other
                ),
            };
            assert!(
                (COOKIE_WIRE..=INIT_WIRE).contains(&cookie.len()),
                "a {}-byte cookie reply to a {}-byte initiation: its trailer may use the \
                 room parity leaves, and no more",
                cookie.len(),
                INIT_WIRE
            );

            assert!(!initiator.handshake.has_cookie());
            let mut out = vec![0u8; 2048];
            assert!(
                matches!(
                    initiator.decapsulate(src, &cookie, &mut out),
                    TunnResult::Done
                ),
                "the initiator must accept the cookie reply"
            );
            assert!(
                initiator.handshake.has_cookie(),
                "and store the cookie: the flood defence works for the stock profile"
            );
        }
    }

    /// A cookie reply must round-trip masked too.
    ///
    /// It is the fourth packet kind and the one the handshake round-trip above
    /// cannot reach: cookies come out of the rate limiter under load, not the
    /// handshake formatter. It also takes different rows in the masking code --
    /// its own S3 prefix and its own H3 tag range -- and `masked_len` covers the
    /// whole 64-byte message rather than the 16-byte transport header, so none
    /// of the other kinds exercises that combination.
    ///
    /// A limiter with a zero budget forces the reply on the first message, so
    /// this needs no flooding and cannot flake.
    #[test]
    fn header_protection_round_trips_a_cookie_reply() {
        const KEY: [u8; 32] = [0x5a; 32];
        let (mut my_tun, mut their_tun) = cookie_provoking_pair(
            AmneziaConfig::new(120, 130, 110, 80).with_header_protection(KEY),
        );

        let mut dst = vec![0u8; 2048];
        let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));

        let src = Some(std::net::IpAddr::from([10, 0, 0, 1]));
        let mut their_dst = vec![0u8; 2048];
        let cookie = unwrap_network_packet(their_tun.decapsulate(src, &init, &mut their_dst));

        // S3 is the cookie prefix, so 110 -- not S1.
        assert_eq!(
            cookie.len(),
            110 + COOKIE_REPLY_SZ,
            "the reply must carry the S3 prefix"
        );

        // The tag on the wire must NOT be in the H3 range: if it were, the whole
        // reply went out unmasked and this test would pass vacuously.
        let obf = my_tun.handshake.obf;
        let wire_tag = u32::from_le_bytes(cookie[110..114].try_into().unwrap());
        assert!(
            !obf.matches_h3(wire_tag),
            "the cookie tag is still range-matchable on the wire, so nothing was masked"
        );

        // And the initiator must be able to consume it: a cookie it cannot
        // unmask is a handshake that never completes under load.
        let mut my_dst = vec![0u8; 2048];
        match my_tun.decapsulate(None, &cookie, &mut my_dst) {
            TunnResult::Done => {}
            other => panic!("expected the cookie to be accepted, got {:?}", other),
        }
        assert!(
            my_tun.handshake.has_cookie(),
            "mac2 must be derived from the cookie the responder sent"
        );
    }

    /// Header protection, end to end through the real state machine.
    ///
    /// The unit tests in `header_protection` prove the cipher round-trips a
    /// buffer. This proves the whole path lines up: masked at the right offset
    /// for the right length on the three kinds this test exchanges -- an
    /// initiation, a response, and transport data (the post-handshake keepalive
    /// and one payload packet) -- unmasked before the H1-H4 range test, and the
    /// keystream consumed contiguously across the type field and the body. Any
    /// of those wrong and the handshake never completes.
    ///
    /// The fourth kind does not cross *this* test: a cookie reply leaves the
    /// rate limiter under load, not the handshake formatter, and two handshake
    /// messages per tunnel never approach `PEER_HANDSHAKE_RATE_LIMIT`. It has
    /// its own round trip in `header_protection_round_trips_a_cookie_reply`.
    #[test]
    fn header_protection_round_trips_a_handshake_and_data() {
        const KEY: [u8; 32] = [0x5a; 32];
        // Every S at or above the 12-byte nonce minimum.
        let amnezia = AmneziaConfig::new(120, 130, 110, 80).with_header_protection(KEY);
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake_with_amnezia(amnezia);

        let packet = create_ipv4_udp_packet();
        let mut dst = vec![0u8; 2048];
        let sent = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));

        // The tag on the wire must NOT be in the H4 range -- if it were, the
        // masking would not have happened and this test would pass vacuously.
        let obf = my_tun.handshake.obf;
        let wire_tag = u32::from_le_bytes(sent[80..84].try_into().unwrap());
        assert!(
            !obf.matches_h4(wire_tag),
            "the transport tag is still range-matchable on the wire, so nothing was masked"
        );

        let mut their_dst = vec![0u8; 2048];
        match their_tun.decapsulate(None, &sent, &mut their_dst) {
            TunnResult::WriteToTunnelV4(recv, _) => assert_eq!(&packet[..], recv),
            other => panic!("expected the packet to arrive, got {:?}", other),
        }
    }

    /// The non-vacuity control for the round-trip test above: it proves the
    /// bytes on the wire are actually masked.
    ///
    /// Asserted at the classifier seam rather than through a handshake. The
    /// first version of this test built its two tunnels from two independent
    /// keypair generations and asserted only `TunnResult::Err(_)`, so mac1
    /// failed on the receiver whatever the masking did -- it passed with
    /// `masked_len` forced to 0, i.e. with masking a complete no-op, which is
    /// the one thing it existed to rule out.
    #[test]
    fn a_mismatched_header_protection_key_does_not_interoperate() {
        let protected = AmneziaConfig::new(120, 130, 110, 80).with_header_protection([0x5a; 32]);
        let unprotected = AmneziaConfig::new(120, 130, 110, 80);
        let wrong_key = AmneziaConfig::new(120, 130, 110, 80).with_header_protection([0xa5; 32]);

        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(protected.clone());
        let mut dst = vec![0u8; 2048];
        let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));
        let obf = my_tun.handshake.obf;

        // A receiver with no key range-tests the tag raw. If it matches, the
        // initiation went out unmasked and the feature did nothing.
        assert!(
            unprotected.strip_inbound(obf, &init).is_none(),
            "an unprotected receiver classified a protected initiation, so nothing was masked"
        );

        // The wrong key derives the wrong keystream, so the tag still misses.
        let mut buf = init.clone();
        assert!(
            wrong_key
                .unmask_and_classify_inbound(obf, &mut buf)
                .is_none(),
            "the wrong key must not unmask"
        );

        // ... and the matching key recovers it, at the S1 offset.
        let mut buf = init.clone();
        assert_eq!(
            protected.unmask_and_classify_inbound(obf, &mut buf),
            Some(120),
            "the matching key must unmask and report the S1 junk offset"
        );
    }

    /// A datagram the header-protection classifier rejects must be handed back
    /// byte-for-byte unchanged, because the caller passes it on to probe
    /// detection. The type-field XOR happens in place, so doing it before the
    /// body unmask can fail would corrupt four bytes of someone else's traffic.
    #[test]
    fn a_rejected_datagram_is_not_modified() {
        let cfg = AmneziaConfig::new(120, 130, 110, 80).with_header_protection([0x5a; 32]);
        let obf = ObfuscationRanges::default();

        // Not ours: right length for nothing, tag matches no range once unmasked.
        let original: Vec<u8> = (0..200u32).map(|i| (i * 7 + 1) as u8).collect();
        let mut buf = original.clone();
        assert_eq!(cfg.unmask_and_classify_inbound(obf, &mut buf), None);
        assert_eq!(buf, original, "a rejected datagram must be left untouched");
    }

    /// Header protection needs 12 bytes of prefix for its nonce, so a
    /// configuration that cannot supply one is refused rather than run
    /// unprotected -- an operator who set a key and got no masking would have
    /// no way to notice.
    /// A zero S size with header protection on must not emit in the clear.
    ///
    /// Every door refuses this configuration now -- the constructors, and
    /// `set_obfuscation`, which keeps the previous configuration instead. What
    /// is left is the send-time backstop, for a configuration no door lets in:
    /// installed here through the unchecked `apply_obfuscation`. Refusing to
    /// send is the only safe answer: emitting unmasked is precisely what
    /// setting a key is meant to prevent, and the caller could not tell it
    /// happened.
    #[test]
    fn a_zero_prefix_with_header_protection_refuses_rather_than_emitting_cleartext() {
        // S1 = 0, so the very first packet -- the handshake initiation -- has no
        // prefix and therefore no nonce. Using S4 instead would be a worse test:
        // it makes the tunnel unusable before a session exists, so the handshake
        // helper cannot even reach the assertion.
        let broken = AmneziaConfig::new(0, 130, 110, 80).with_header_protection([0x5a; 32]);
        assert!(
            broken.validate().is_err(),
            "precondition: validate must reject this, or the test proves nothing \
             about the path that bypasses it"
        );

        let (mut my_tun, _their_tun) =
            create_two_tuns_with_amnezia(AmneziaConfig::new(120, 130, 110, 80));
        let before = my_tun.amnezia.clone();
        assert!(
            my_tun
                .try_set_obfuscation(Default::default(), broken.clone())
                .expect_err("the live setter refuses it too")
                .contains("S1 is 0 bytes"),
            "and names the size"
        );
        my_tun.set_obfuscation(Default::default(), broken.clone());
        assert_eq!(my_tun.amnezia, before, "refused, so nothing was applied");

        // Past every door, to reach the backstop.
        my_tun.apply_obfuscation(Default::default(), broken);

        let packet = create_ipv4_udp_packet();
        let mut dst = vec![0u8; 2048];

        match my_tun.encapsulate(&packet, &mut dst) {
            TunnResult::Err(_) => {}
            TunnResult::WriteToNetwork(sent) => panic!(
                "emitted {} bytes with header protection on and no prefix to nonce it",
                sent.len()
            ),
            other => panic!("expected an error, got {:?}", other),
        }
    }

    #[test]
    fn header_protection_requires_every_s_to_hold_a_nonce() {
        let ok = AmneziaConfig::new(12, 12, 12, 12).with_header_protection([1u8; 32]);
        assert!(ok.validate().is_ok(), "12 bytes is exactly enough");

        // Every position, not just S1: the name says "every S", and pinning one
        // of them let a narrowing to S1-only pass. An S4 under the nonce length
        // is the nastiest of the four -- the handshake completes and then every
        // transport packet fails to send, so the tunnel is "up" and carries
        // nothing.
        //
        // S3 stays small in each case so the cookie-reply amplification rule --
        // a different check with a different reason -- cannot be what fails.
        // Exactly one size is under the nonce length in each case, and it is the
        // first one `validate` reaches -- otherwise the error would name an
        // earlier position and the assertion would pass for the wrong reason.
        for (label, sizes) in [
            ("S1", (11u16, 130u16, 12u16, 80u16)),
            ("S2", (120, 11, 12, 80)),
            ("S3", (120, 130, 11, 80)),
            ("S4", (120, 130, 12, 11)),
        ] {
            let too_small = AmneziaConfig::new(sizes.0, sizes.1, sizes.2, sizes.3)
                .with_header_protection([1u8; 32]);
            let err = too_small
                .validate()
                .expect_err("11 bytes cannot nonce a datagram");
            assert!(
                err.contains(label) && err.contains("header protection"),
                "the error must name {} and the reason: {}",
                label,
                err
            );
        }

        // ... and without a key the same sizes are fine, since nothing needs a
        // nonce. This is what keeps the rule scoped to header protection.
        assert!(AmneziaConfig::new(11, 130, 11, 80).validate().is_ok());
    }

    #[test]
    fn amnezia_encapsulate_errors_when_dst_cannot_hold_s4_prefix() {
        // Establish a session, then try to send into a buffer that comfortably
        // fits the base transport packet but not the configured 600-byte S4
        // prefix.
        let (mut my_tun, _their_tun) =
            create_two_tuns_and_handshake_with_amnezia(AmneziaConfig::new(0, 0, 0, 600));

        let sent_packet_buf = create_ipv4_udp_packet();
        let mut dst = vec![0u8; 256];
        assert!(matches!(
            my_tun.encapsulate(&sent_packet_buf, &mut dst),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));
    }

    #[test]
    fn amnezia_pre_handshake_junk_precedes_handshake_initiation() {
        let amnezia = AmneziaConfig::new(5, 0, 0, 0).with_pre_handshake_junk(2, 10, 20, 0);
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = vec![0u8; 2048];

        let junk1 = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));
        assert!((10..=20).contains(&junk1.len()));
        assert!(matches!(
            Tunn::parse_incoming_packet(my_tun.handshake.obf, &junk1),
            Err(WireGuardError::InvalidPacket)
        ));

        let junk2 = unwrap_network_packet(my_tun.update_timers(&mut dst));
        assert!((10..=20).contains(&junk2.len()));

        let init = unwrap_network_packet(my_tun.update_timers(&mut dst));
        assert_eq!(init.len(), HANDSHAKE_INIT_SZ + 5);
        assert_eq!(
            u32::from_le_bytes(init[5..9].try_into().unwrap()),
            HANDSHAKE_INIT
        );
    }

    #[test]
    fn set_preshared_key_treats_all_zero_as_absent() {
        // The handshake mixes `preshared_key.unwrap_or([0u8; 32])`, so an
        // all-zero key and `None` are the same key. wg clears a PSK by sending
        // 32 zero bytes, so this transition happens on ordinary reloads and
        // must not be mistaken for a key change.
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        assert!(my_tun.sessions.iter().any(|s| s.is_some()));

        my_tun.set_preshared_key(Some([0u8; 32]));
        assert!(
            my_tun.sessions.iter().any(|s| s.is_some()),
            "None -> all-zero is not a key change and must keep sessions"
        );
        assert_eq!(
            my_tun.preshared_key(),
            Some([0u8; 32]),
            "the stored value must follow the caller, so `Peer`'s copy cannot disagree"
        );

        my_tun.set_preshared_key(None);
        assert!(
            my_tun.sessions.iter().any(|s| s.is_some()),
            "all-zero -> None must keep sessions too"
        );
        assert_eq!(my_tun.preshared_key(), None, "stored value follows back");

        // A genuine key still resets, since sessions derived under the old key
        // are cryptographically stale.
        my_tun.set_preshared_key(Some([7u8; 32]));
        assert!(
            my_tun.sessions.iter().all(|s| s.is_none()),
            "a real key change must discard sessions"
        );
    }

    #[test]
    fn set_obfuscation_reframes_without_dropping_sessions() {
        // H/S are interface-wide, so a live change has to reach every peer or
        // the peer frames packets the interface can no longer parse. It is a
        // framing change, not a cryptographic one, so sessions must survive.
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        assert!(
            my_tun.sessions.iter().any(|s| s.is_some()),
            "session exists"
        );

        let new_obf = ObfuscationRanges::new(10, 20, 30, 40, 50, 60, 70, 80).unwrap();
        let new_amnezia = AmneziaConfig::new(3, 5, 7, 9);
        my_tun.set_obfuscation(new_obf, new_amnezia.clone());

        assert_eq!(my_tun.handshake.obf, new_obf, "tag ranges updated");
        assert_eq!(my_tun.amnezia, new_amnezia, "junk sizes updated");
        assert!(
            my_tun.sessions.iter().any(|s| s.is_some()),
            "reframing must not tear down established sessions"
        );

        // A handshake initiation now carries the new H1 tag and S1 prefix.
        let mut dst = vec![0u8; 2048];
        let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, true));
        assert_eq!(init.len(), HANDSHAKE_INIT_SZ + 3, "S1 = 3 applied");
        let tag = u32::from_le_bytes(init[3..7].try_into().unwrap());
        assert!((10..=20).contains(&tag), "H1 in new range, got {}", tag);
    }

    #[test]
    fn set_persistent_keepalive_updates_interval_without_dropping_sessions() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        assert!(
            my_tun.sessions.iter().any(|s| s.is_some()),
            "session exists"
        );

        my_tun.set_persistent_keepalive(Some(25));
        assert_eq!(my_tun.persistent_keepalive(), Some(25));
        assert!(
            my_tun.sessions.iter().any(|s| s.is_some()),
            "a keepalive change is a timer change; sessions must survive"
        );

        // None disables it, matching how Timers::new reads the same argument.
        my_tun.set_persistent_keepalive(None);
        assert_eq!(my_tun.persistent_keepalive(), None);
    }

    #[test]
    fn set_preshared_key_discards_sessions_only_when_it_actually_changes() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        assert!(
            my_tun.sessions.iter().any(|s| s.is_some()),
            "session exists"
        );

        // Re-applying the same value must not disturb live tunnels -- a config
        // reload re-sends every peer's block unchanged.
        let current = my_tun.preshared_key();
        my_tun.set_preshared_key(current);
        assert!(
            my_tun.sessions.iter().any(|s| s.is_some()),
            "unchanged key must not tear down sessions"
        );

        // A real change invalidates them: sessions derived under the old key are
        // cryptographically stale.
        my_tun.set_preshared_key(Some([7u8; 32]));
        assert_eq!(my_tun.preshared_key(), Some([7u8; 32]));
        assert!(
            my_tun.sessions.iter().all(|s| s.is_none()),
            "changed key must discard every session"
        );
    }

    #[test]
    fn amnezia_responder_skips_pre_handshake_but_keeps_padding() {
        // Same configuration as the test above, but adapted for a responder:
        // the initiation must come out immediately, with no junk datagrams
        // ahead of it, while S1 padding is still applied.
        let amnezia = AmneziaConfig::new(5, 0, 0, 0)
            .with_pre_handshake_junk(2, 10, 20, 0)
            .with_protocol_imitation(crate::noise::amnezia::AmneziaImitationProtocol::Quic, None)
            .as_responder();
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = vec![0u8; 2048];

        let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));

        assert_eq!(
            init.len(),
            HANDSHAKE_INIT_SZ + 5,
            "a responder emits the initiation directly, still S1-padded"
        );
        assert_eq!(
            u32::from_le_bytes(init[5..9].try_into().unwrap()),
            HANDSHAKE_INIT
        );
        // The imitation protocol is retained, so the padding is still
        // protocol-shaped rather than random: QUIC uses a 1-RTT short header.
        assert_eq!(init[0] & 0xc0, 0x40, "S1 padding keeps its QUIC shape");
    }

    #[test]
    fn amnezia_pending_junk_completes_after_expired_handshake_state() {
        let amnezia = AmneziaConfig::new(0, 0, 0, 0).with_pre_handshake_junk(1, 10, 20, 0);
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = vec![0u8; 2048];

        my_tun.handshake.set_expired();

        let junk = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));
        assert!((10..=20).contains(&junk.len()));

        let init = unwrap_network_packet(my_tun.update_timers(&mut dst));
        assert_eq!(init.len(), HANDSHAKE_INIT_SZ);
        assert_eq!(
            u32::from_le_bytes(init[..4].try_into().unwrap()),
            HANDSHAKE_INIT
        );
    }

    #[test]
    fn amnezia_init_buffer_too_small_preserves_pending_without_junk_replay() {
        // S1 = 64 so the handshake initiation needs HANDSHAKE_INIT_SZ + 64 bytes,
        // while a single pre-handshake junk packet is only 10..=20 bytes.
        let amnezia = AmneziaConfig::new(64, 0, 0, 0).with_pre_handshake_junk(1, 10, 20, 0);
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut big = vec![0u8; 2048];

        // First call drains the single junk packet. Use the non-forced path
        // (the one `encapsulate` uses): the failed initiation below moves the
        // handshake into `InitSent`, and a non-forced retry must still re-emit
        // the initiation rather than returning `Done` and dropping it.
        let junk = unwrap_network_packet(my_tun.format_handshake_initiation(&mut big, false));
        assert!((10..=20).contains(&junk.len()));

        // Retry the (now due) initiation into a buffer that fits the base
        // WireGuard packet but not the S1 prefix: prepend_outbound must reject it
        // and the pending junk state must survive so we don't replay junk.
        let mut small = vec![0u8; HANDSHAKE_INIT_SZ + 16];
        assert!(matches!(
            my_tun.update_timers(&mut small),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));
        assert!(my_tun.pending_amnezia_junk.is_some());

        // Retrying with a large enough buffer emits the initiation directly,
        // without re-emitting any junk packets.
        let init = unwrap_network_packet(my_tun.update_timers(&mut big));
        assert_eq!(init.len(), HANDSHAKE_INIT_SZ + 64);
        assert_eq!(
            u32::from_le_bytes(init[64..68].try_into().unwrap()),
            HANDSHAKE_INIT
        );
        assert!(my_tun.pending_amnezia_junk.is_none());
    }

    #[test]
    fn amnezia_quic_browser_imitation_emits_chrome_initials_before_handshake() {
        let amnezia = AmneziaConfig::new(0, 0, 0, 0).with_protocol_imitation_browser(
            amnezia::AmneziaImitationProtocol::Quic,
            None,
            amnezia::AmneziaImitationBrowser::Chrome,
        );
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = vec![0u8; 2048];

        // Chrome opens with two QUIC Initials carrying the split ClientHello.
        let p1 = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));
        assert_eq!(p1.len(), 1250);
        let p2 = unwrap_network_packet(my_tun.update_timers(&mut dst));
        assert_eq!(p2.len(), 1250);

        // Then the real handshake initiation follows.
        let init = unwrap_network_packet(my_tun.update_timers(&mut dst));
        assert_eq!(init.len(), HANDSHAKE_INIT_SZ);
        assert_eq!(
            u32::from_le_bytes(init[..4].try_into().unwrap()),
            HANDSHAKE_INIT
        );

        // The two emitted datagrams reassemble to a real Chrome ClientHello.
        let fp = quic::fingerprint::fingerprint_of_packets(&[p1, p2]);
        assert_eq!(fp.cipher_suites, vec![0x1301, 0x1302, 0x1303]);
        assert_eq!(fp.supported_groups, vec![0x11ec, 0x001d, 0x0017, 0x0018]);
        assert_eq!(fp.alpn, vec!["h3".to_string()]);
        assert!(fp.sni.is_some(), "imitation carries a generated SNI");
    }

    #[test]
    fn amnezia_dns_sip_stun_imitation_emit_sequence_before_handshake() {
        use amnezia::AmneziaImitationProtocol as P;

        for (protocol, count) in [(P::Dns, 3usize), (P::Sip, 2), (P::Stun, 2)] {
            let amnezia = AmneziaConfig::new(0, 0, 0, 0)
                .with_protocol_imitation(protocol, Some("example.com".to_owned()));
            let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
            let mut dst = vec![0u8; 2048];

            let mut datagrams = vec![unwrap_network_packet(
                my_tun.format_handshake_initiation(&mut dst, false),
            )];
            // Sleep past the protocol-natural inter-datagram delays (max 20 ms).
            for _ in 1..count {
                advance_past_pacing_gate(Duration::from_millis(25));
                datagrams.push(unwrap_network_packet(my_tun.update_timers(&mut dst)));
            }
            assert_eq!(datagrams.len(), count, "protocol={protocol:?}");

            // The handshake initiation follows the imitation sequence.
            let init = unwrap_network_packet(my_tun.update_timers(&mut dst));
            assert_eq!(init.len(), HANDSHAKE_INIT_SZ, "protocol={protocol:?}");
            assert_eq!(
                u32::from_le_bytes(init[..4].try_into().unwrap()),
                HANDSHAKE_INIT
            );

            // Spot-check the protocol shape of the first emitted datagram.
            match protocol {
                P::Dns => assert_eq!(&datagrams[0][2..4], &[0x01, 0x00], "DNS RD flag"),
                P::Stun => {
                    assert_eq!(&datagrams[0][0..2], &[0x00, 0x01], "STUN Binding Request");
                    assert_eq!(
                        &datagrams[0][4..8],
                        &[0x21, 0x12, 0xa4, 0x42],
                        "magic cookie"
                    );
                }
                P::Sip => assert!(datagrams[0].starts_with(b"INVITE sip:"), "SIP INVITE"),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn amnezia_imitation_and_jc_junk_both_precede_handshake() {
        // wgbooster emits the imitation sequence AND the Jc random/protocol-shaped
        // junk before the handshake; Jc is not dropped when imitation is set.
        let amnezia = AmneziaConfig::new(0, 0, 0, 0)
            .with_pre_handshake_junk(2, 28, 100, 0)
            .with_protocol_imitation(amnezia::AmneziaImitationProtocol::Stun, None);
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = vec![0u8; 2048];

        let mut datagrams = 0;
        let mut result = my_tun.format_handshake_initiation(&mut dst, false);
        loop {
            let pkt = unwrap_network_packet(result);
            if pkt.len() == HANDSHAKE_INIT_SZ
                && u32::from_le_bytes(pkt[..4].try_into().unwrap()) == HANDSHAKE_INIT
            {
                break;
            }
            datagrams += 1;
            assert!(datagrams <= 8, "imitation sequence did not terminate");
            advance_past_pacing_gate(Duration::from_millis(25));
            result = my_tun.update_timers(&mut dst);
        }
        // 2 STUN imitation packets + 2 Jc junk packets, then the initiation.
        assert_eq!(datagrams, 4);
    }

    #[test]
    fn amnezia_first_jc_packet_is_immediate_after_imitation_with_jd() {
        // wgbooster's delay-after model: the first send_random_packets() packet
        // is emitted immediately after the imitation sequence (no leading Jd),
        // and Jd only spaces the subsequent Jc packets.
        let amnezia = AmneziaConfig::new(0, 0, 0, 0)
            .with_pre_handshake_junk(2, 28, 100, 150) // Jc=2, Jd=150ms
            .with_protocol_imitation(amnezia::AmneziaImitationProtocol::Stun, None);
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = vec![0u8; 2048];

        // Drain the two STUN imitation packets (second after its 15 ms delay).
        let s1 = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));
        assert_eq!(&s1[0..2], &[0x00, 0x01], "STUN Binding Request");
        advance_past_pacing_gate(Duration::from_millis(20));
        let s2 = unwrap_network_packet(my_tun.update_timers(&mut dst));
        assert_eq!(&s2[0..2], &[0x00, 0x01]);

        // The first Jc packet must be due *immediately* — no extra Jd wait.
        let j1 = unwrap_network_packet(my_tun.update_timers(&mut dst));
        assert!((28..=100).contains(&j1.len()), "STUN-shaped Jc junk");

        // The second Jc packet, however, must wait Jd: an immediate poll is Done.
        assert!(matches!(my_tun.update_timers(&mut dst), TunnResult::Done));
    }

    #[test]
    fn amnezia_pre_handshake_junk_uses_protocol_imitation() {
        // QUIC imitation (omitted browser -> curl) emits one full Initial, then
        // the Jc QUIC-shaped junk packet, then the handshake.
        let amnezia = AmneziaConfig::new(0, 0, 0, 0)
            .with_pre_handshake_junk(1, 10, 20, 0)
            .with_protocol_imitation(amnezia::AmneziaImitationProtocol::Quic, None);
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = vec![0u8; 2048];

        // curl QUIC Initial.
        let initial = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));
        assert_eq!(initial.len(), 1250);
        assert_eq!(initial[0] & 0xc0, 0xc0);

        // Jc QUIC-shaped junk packet.
        let junk = unwrap_network_packet(my_tun.update_timers(&mut dst));
        assert!((1200..=1252).contains(&junk.len()));
        assert_eq!(junk[0] & 0xc0, 0xc0);

        let init = unwrap_network_packet(my_tun.update_timers(&mut dst));
        assert_eq!(init.len(), HANDSHAKE_INIT_SZ);
        assert_eq!(
            u32::from_le_bytes(init[..4].try_into().unwrap()),
            HANDSHAKE_INIT
        );
    }

    // ---- ObfuscationRanges unit tests ----

    use crate::noise::handshake::{ObfuscationRanges, TagRange};

    #[test]
    fn obf_default_mapping() {
        // (0,0) for all ranges yields default WG constants
        let obf = ObfuscationRanges::new(0, 0, 0, 0, 0, 0, 0, 0).unwrap();
        assert_eq!(obf.h1_init, TagRange { start: 1, end: 1 });
        assert_eq!(obf.h2_resp, TagRange { start: 2, end: 2 });
        assert_eq!(obf.h3_cookie, TagRange { start: 3, end: 3 });
        assert_eq!(obf.h4_data, TagRange { start: 4, end: 4 });
    }

    #[test]
    fn obf_fixed_mapping() {
        // start=end yields a single-element range
        let obf = ObfuscationRanges::new(10, 10, 20, 20, 30, 30, 40, 40).unwrap();
        assert_eq!(obf.h1_init, TagRange { start: 10, end: 10 });
        assert_eq!(obf.h2_resp, TagRange { start: 20, end: 20 });
        assert_eq!(obf.h3_cookie, TagRange { start: 30, end: 30 });
        assert_eq!(obf.h4_data, TagRange { start: 40, end: 40 });
    }

    #[test]
    fn obf_back_compat_single_value() {
        // (start, 0) where start != 0 => [start..=start]
        let obf = ObfuscationRanges::new(10, 0, 20, 0, 30, 0, 40, 0).unwrap();
        assert_eq!(obf.h1_init, TagRange { start: 10, end: 10 });
        assert_eq!(obf.h2_resp, TagRange { start: 20, end: 20 });
        assert_eq!(obf.h3_cookie, TagRange { start: 30, end: 30 });
        assert_eq!(obf.h4_data, TagRange { start: 40, end: 40 });
    }

    #[test]
    fn obf_overlap_detection() {
        // H1 [10..20] and H4 [20..30] overlap at boundary 20
        let result = ObfuscationRanges::new(10, 20, 100, 110, 200, 210, 20, 30);
        assert!(result.is_err());
        let msg = result.unwrap_err();
        assert!(msg.contains("H1"), "Error should mention H1: {}", msg);
        assert!(msg.contains("H4"), "Error should mention H4: {}", msg);
        assert!(
            msg.contains("overlaps"),
            "Error should mention overlaps: {}",
            msg
        );
    }

    #[test]
    fn obf_overlap_detection_h2_h3() {
        let result = ObfuscationRanges::new(10, 20, 50, 60, 55, 65, 100, 110);
        assert!(result.is_err());
        let msg = result.unwrap_err();
        assert!(msg.contains("H2"), "Error should mention H2: {}", msg);
        assert!(msg.contains("H3"), "Error should mention H3: {}", msg);
    }

    #[test]
    fn obf_start_greater_than_end() {
        let result = ObfuscationRanges::new(20, 10, 100, 110, 200, 210, 300, 310);
        assert!(result.is_err());
        let msg = result.unwrap_err();
        assert!(
            msg.contains("H1"),
            "Error should identify range H1: {}",
            msg
        );
        assert!(msg.contains("start"), "Error should mention start: {}", msg);
    }

    #[test]
    fn obf_incoming_accept_reject() {
        let obf = ObfuscationRanges::new(10, 20, 30, 40, 50, 60, 70, 80).unwrap();

        // H1: packet with correct range and size should be accepted
        let mut init_packet = vec![0u8; HANDSHAKE_INIT_SZ];
        init_packet[0..4].copy_from_slice(&15u32.to_le_bytes()); // within [10..20]
        let result = Tunn::parse_incoming_packet(obf, &init_packet);
        assert!(matches!(result, Ok(Packet::HandshakeInit(_))));

        // H1: tag outside range but correct size should be rejected
        init_packet[0..4].copy_from_slice(&25u32.to_le_bytes()); // outside [10..20]
        let result = Tunn::parse_incoming_packet(obf, &init_packet);
        assert!(matches!(result, Err(WireGuardError::InvalidPacket)));

        // H2: packet with correct range and size
        let mut resp_packet = vec![0u8; HANDSHAKE_RESP_SZ];
        resp_packet[0..4].copy_from_slice(&35u32.to_le_bytes()); // within [30..40]
        let result = Tunn::parse_incoming_packet(obf, &resp_packet);
        assert!(matches!(result, Ok(Packet::HandshakeResponse(_))));

        // H2: tag outside range
        resp_packet[0..4].copy_from_slice(&45u32.to_le_bytes()); // outside [30..40]
        let result = Tunn::parse_incoming_packet(obf, &resp_packet);
        assert!(matches!(result, Err(WireGuardError::InvalidPacket)));

        // H3: cookie reply
        let mut cookie_packet = vec![0u8; COOKIE_REPLY_SZ];
        cookie_packet[0..4].copy_from_slice(&55u32.to_le_bytes()); // within [50..60]
        let result = Tunn::parse_incoming_packet(obf, &cookie_packet);
        assert!(matches!(result, Ok(Packet::PacketCookieReply(_))));

        cookie_packet[0..4].copy_from_slice(&65u32.to_le_bytes()); // outside [50..60]
        let result = Tunn::parse_incoming_packet(obf, &cookie_packet);
        assert!(matches!(result, Err(WireGuardError::InvalidPacket)));

        // H4: data packet (minimum size)
        let mut data_packet = vec![0u8; DATA_OVERHEAD_SZ];
        data_packet[0..4].copy_from_slice(&75u32.to_le_bytes()); // within [70..80]
        let result = Tunn::parse_incoming_packet(obf, &data_packet);
        assert!(matches!(result, Ok(Packet::PacketData(_))));

        data_packet[0..4].copy_from_slice(&85u32.to_le_bytes()); // outside [70..80]
        let result = Tunn::parse_incoming_packet(obf, &data_packet);
        assert!(matches!(result, Err(WireGuardError::InvalidPacket)));
    }

    #[test]
    fn obf_outgoing_random_within_bounds() {
        let obf = ObfuscationRanges::new(100, 200, 300, 400, 500, 600, 700, 800).unwrap();
        let mut rng = OsRng;
        for _ in 0..1000 {
            let v = obf.random_h1(&mut rng);
            assert!(
                (100..=200).contains(&v),
                "H1 random {} out of range [100..200]",
                v
            );
            let v = obf.random_h2(&mut rng);
            assert!(
                (300..=400).contains(&v),
                "H2 random {} out of range [300..400]",
                v
            );
            let v = obf.random_h3(&mut rng);
            assert!(
                (500..=600).contains(&v),
                "H3 random {} out of range [500..600]",
                v
            );
            let v = obf.random_h4(&mut rng);
            assert!(
                (700..=800).contains(&v),
                "H4 random {} out of range [700..800]",
                v
            );
        }
    }

    #[test]
    fn obf_fixed_range_random_is_constant() {
        let obf = ObfuscationRanges::new(42, 42, 99, 99, 7, 7, 13, 13).unwrap();
        let mut rng = OsRng;
        for _ in 0..100 {
            assert_eq!(obf.random_h1(&mut rng), 42);
            assert_eq!(obf.random_h2(&mut rng), 99);
            assert_eq!(obf.random_h3(&mut rng), 7);
            assert_eq!(obf.random_h4(&mut rng), 13);
        }
    }

    #[test]
    fn obf_ranges_handshake_roundtrip() {
        // Verify that tunnels with matching range config can handshake
        let my_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let my_idx = OsRng.next_u32();

        let their_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let their_idx = OsRng.next_u32();

        let mut my_tun = Tunn::new(
            my_secret_key,
            their_public_key,
            None,
            None,
            my_idx,
            None,
            100,
            200,
            300,
            400,
            500,
            600,
            700,
            800,
        )
        .unwrap();
        let mut their_tun = Tunn::new(
            their_secret_key,
            my_public_key,
            None,
            None,
            their_idx,
            None,
            100,
            200,
            300,
            400,
            500,
            600,
            700,
            800,
        )
        .unwrap();

        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
    }

    #[test]
    fn obf_ranges_near_u32_max_random_within_bounds() {
        let h1_min = u32::MAX - 10;
        let h1_max = u32::MAX;
        let h2_min = u32::MAX - 30;
        let h2_max = u32::MAX - 21;
        let h3_min = u32::MAX - 50;
        let h3_max = u32::MAX - 41;
        let h4_min = u32::MAX - 70;
        let h4_max = u32::MAX - 61;
        let obf = ObfuscationRanges::new(
            h1_min, h1_max, h2_min, h2_max, h3_min, h3_max, h4_min, h4_max,
        )
        .unwrap();
        let mut rng = OsRng;
        for _ in 0..10_000 {
            let t1 = obf.random_h1(&mut rng);
            assert!(t1 >= h1_min && t1 <= h1_max);
            let t2 = obf.random_h2(&mut rng);
            assert!(t2 >= h2_min && t2 <= h2_max);
            let t3 = obf.random_h3(&mut rng);
            assert!(t3 >= h3_min && t3 <= h3_max);
            let t4 = obf.random_h4(&mut rng);
            assert!(t4 >= h4_min && t4 <= h4_max);
        }
    }

    #[test]
    fn obf_ranges_near_u32_max_overlap_rejected() {
        let h1_min = u32::MAX - 10;
        let h1_max = u32::MAX;
        let h2_min = u32::MAX - 5;
        let h2_max = u32::MAX - 1;
        let h3_min = u32::MAX - 30;
        let h3_max = u32::MAX - 21;
        let h4_min = u32::MAX - 50;
        let h4_max = u32::MAX - 41;
        let res = ObfuscationRanges::new(
            h1_min, h1_max, h2_min, h2_max, h3_min, h3_max, h4_min, h4_max,
        );
        assert!(res.is_err());
    }

    /// A content-padded data packet grows on the wire and round-trips intact.
    ///
    /// The peer trims by the IP length field, so the original bytes come back
    /// byte-for-byte across an untouched receive path. Padding is send-only.
    #[test]
    fn content_padding_grows_a_data_packet_and_round_trips() {
        // A wide, deterministic range and no MTU clamp (0), so a small packet is
        // always grown -- the packet is 32 bytes, far under any MTU.
        let amnezia =
            AmneziaConfig::new(120, 130, 110, 80).with_content_padding_addition(40, 80, 0);
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake_with_amnezia(amnezia);

        let packet = create_ipv4_udp_packet();
        let mut dst = vec![0u8; 2048];
        let sent = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst)).to_vec();

        // The wire datagram carries the padding: S4 + 16 header + plaintext(len +
        // pad) + 16 tag. With no padding it would be S4 + 32 + len; the added
        // 40..80 bytes must show.
        let unpadded = 80 + 32 + packet.len(); // S4 = 80
        assert!(
            sent.len() >= unpadded + 40,
            "wire len {} did not grow by the padding (unpadded {})",
            sent.len(),
            unpadded
        );

        let mut their_dst = vec![0u8; 2048];
        match their_tun.decapsulate(None, &sent, &mut their_dst) {
            TunnResult::WriteToTunnelV4(recv, _) => assert_eq!(&packet[..], recv),
            other => panic!("expected the padded packet to arrive, got {:?}", other),
        }
    }

    /// A padded keepalive is still classified as a keepalive by the peer.
    ///
    /// The zero-fill in `format_packet_data` is load-bearing: a non-zero trailer
    /// would be `InvalidPacket` at the receiver, breaking session establishment.
    #[test]
    fn a_content_padded_keepalive_is_still_a_keepalive() {
        let amnezia =
            AmneziaConfig::new(120, 130, 110, 80).with_content_padding_addition(40, 80, 0);
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake_with_amnezia(amnezia);

        // An empty encapsulate is a keepalive. The buffer is deliberately
        // dirty: the padding region must be zeroed by `format_packet_data`
        // itself, not inherited from a fresh allocation -- with a pre-zeroed
        // buffer, deleting the zero-fill leaves this test green while every
        // production caller that reuses buffers sends garbage trailers.
        let mut dst = vec![0xAA_u8; 2048];
        let sent = unwrap_network_packet(my_tun.encapsulate(&[], &mut dst)).to_vec();

        let mut their_dst = vec![0xAA_u8; 2048];
        match their_tun.decapsulate(None, &sent, &mut their_dst) {
            // A keepalive decapsulates to Done -- no tunnel write, no error.
            TunnResult::Done => {}
            other => panic!("a padded keepalive was not a keepalive: {:?}", other),
        }
    }

    /// Padding never eats the S4 headroom: with a dst that has no slack, the
    /// pad clamps to zero and the send still succeeds at the exact size.
    ///
    /// This is the `space` budget in `encapsulate` doing its job. A budget
    /// that forgets the junk prefix (`committed` without `transport_junk`)
    /// pads into the room the S4 prefix needs, and `write_to_network` then
    /// fails with `DestinationBufferTooSmall` *after* the sending counter
    /// advanced -- the burned-nonce regression
    /// `a_rejected_amnezia_encapsulate_does_not_advance_the_nonce` guards
    /// against, reintroduced only when padding is active.
    #[test]
    fn content_padding_clamps_to_zero_when_dst_has_no_slack() {
        const S4: usize = 64;
        let amnezia =
            AmneziaConfig::new(0, 0, 0, S4 as u16).with_content_padding_addition(40, 80, 0);
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake_with_amnezia(amnezia);

        let packet = create_ipv4_udp_packet();
        let exact = packet.len() + DATA_OVERHEAD_SZ + S4;
        let mut dst = vec![0u8; exact];
        let sent = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
        assert_eq!(
            sent.len(),
            exact,
            "no room means no padding, and the send must still succeed"
        );
    }

    /// The targeted MTU update moves the clamp and nothing else.
    ///
    /// `set_content_padding_mtu` exists so the device's once-a-second MTU
    /// refresh does not go through `set_obfuscation`, the operator's path.
    /// wg-quick sets the MTU after `wg setconf`, so the refresh lands
    /// precisely when the first handshake's burst is most likely in flight;
    /// this pins that the burst survives it.
    #[test]
    fn set_content_padding_mtu_updates_the_clamp_and_keeps_a_queued_burst() {
        let amnezia = AmneziaConfig::new(120, 130, 110, 80)
            .with_pre_handshake_junk(4, 64, 128, 0)
            .with_content_padding_addition(40, 80, 0);
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);

        // Start a handshake so a junk burst is queued and partially sent.
        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            my_tun.format_handshake_initiation(&mut dst, false),
            TunnResult::WriteToNetwork(_)
        ));
        assert!(
            my_tun.pending_amnezia_junk.is_some(),
            "precondition: a burst must be in flight, or this test proves nothing"
        );

        my_tun.set_content_padding_mtu(1280);
        assert_eq!(my_tun.amnezia.content_padding_mtu, 1280);
        assert_eq!(
            my_tun.amnezia.content_padding_addition,
            (40, 80),
            "only the clamp may move"
        );
        assert!(
            my_tun.pending_amnezia_junk.is_some(),
            "an MTU refresh must not cost a mid-handshake peer its junk burst"
        );
    }

    /// A configured rekey_after_time governs the active rekey, not the
    /// classic constant.
    ///
    /// The tunable mirror of `new_handshake_after_two_mins`, at 30 seconds:
    /// the band is pinned from both sides -- one second before the drawn
    /// deadline nothing happens, one second after it the initiator rekeys,
    /// ninety seconds before REKEY_AFTER_TIME would have fired.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_configured_rekey_after_time_governs_the_active_rekey() {
        let amnezia = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            rekey_after_time: (30, 30),
            ..amnezia::AwgTimers::default()
        });
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake_with_amnezia(amnezia);
        let mut my_dst = [0u8; 2048];

        mock_instant::thread_local::MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));

        // A full data round trip, not a lone send: an unanswered data packet
        // arms the KEEPALIVE+REKEY_TIMEOUT new-handshake trigger at ~15s,
        // which would fire long before the 30-second deadline under test.
        let packet = create_ipv4_udp_packet();
        let mut their_dst = [0u8; 2048];
        let sent = unwrap_network_packet(my_tun.encapsulate(&packet, &mut my_dst)).to_vec();
        assert!(matches!(
            their_tun.decapsulate(None, &sent, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        let reply = unwrap_network_packet(their_tun.encapsulate(&packet, &mut their_dst)).to_vec();
        assert!(matches!(
            my_tun.decapsulate(None, &reply, &mut my_dst),
            TunnResult::WriteToTunnelV4(..)
        ));

        // The reply is data nothing has answered: the passive keepalive
        // follows KEEPALIVE_TIMEOUT later, as in wireguard-go.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(10));
        let keepalive = unwrap_network_packet(my_tun.update_timers(&mut my_dst));
        assert_eq!(keepalive.len(), DATA_OVERHEAD_SZ);

        // 29 seconds into the session: not yet.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(18));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));

        // 31 seconds: past the configured deadline, far before the constant.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(2));
        update_timer_results_in_handshake(&mut my_tun);
    }

    /// A configured reject_after_time expires the session at its high end --
    /// the most permissive draw a re-picking peer could be running.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_configured_reject_after_time_expires_the_session() {
        let amnezia = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            rekey_after_time: (40, 40),
            reject_after_time: (50, 60),
            ..amnezia::AwgTimers::default()
        });
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake_with_amnezia(amnezia);
        let mut dst = [0u8; 2048];

        // 59 seconds: inside the high end, the session must survive.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(59));
        let _ = my_tun.update_timers(&mut dst);
        assert!(
            my_tun.time_since_last_handshake().is_some(),
            "session dropped before the reject high end"
        );

        // 61 seconds: past the high end, 119 seconds before the constant.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(2));
        let _ = my_tun.update_timers(&mut dst);
        assert!(
            my_tun.time_since_last_handshake().is_none(),
            "the tunable reject_after_time did not expire the session"
        );

        // 181 seconds: past reject-hi x 3, the key-zeroing window -- the
        // constant's would not fire until 540.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(120));
        assert!(matches!(
            my_tun.update_timers(&mut dst),
            TunnResult::Err(WireGuardError::ConnectionExpired)
        ));
    }

    /// A configured max_handshake_attempts caps the number of initiations, and
    /// caps it at the same number amneziawg-go would send.
    ///
    /// Counted, not timed. `N = 3` buys five initiations: upstream's counter
    /// starts at zero, increments once per retransmission, and gives up only
    /// once it is *greater than* N, which its own log line reports as `N + 2`.
    /// The knob has to mean the same number of packets on both ends, so the
    /// off-by-two is reproduced rather than corrected -- an operator sharing
    /// one profile between a go peer and this one gets one behaviour.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_configured_attempt_count_gives_up_early() {
        let amnezia = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            max_handshake_attempts: (3, 3),
            rekey_timeout: (2, 2),
            ..amnezia::AwgTimers::default()
        });
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = [0u8; 2048];

        // Initiation 1 of 5 starts the cycle.
        assert!(matches!(
            my_tun.format_handshake_initiation(&mut dst, false),
            TunnResult::WriteToNetwork(_)
        ));

        // Initiations 2..=5, each at the configured 2-second retransmission
        // interval -- a cadence the constant REKEY_TIMEOUT (5s) would not
        // produce, so these also pin that `rekey_timeout` is in force.
        for initiation in 2..=5 {
            mock_instant::thread_local::MockClock::advance(Duration::from_secs(3));
            assert!(
                matches!(
                    my_tun.update_timers(&mut dst),
                    TunnResult::WriteToNetwork(_)
                ),
                "initiation {} of 5 was not sent",
                initiation
            );
        }

        // The next retransmission deadline: the budget is spent, so the cycle
        // expires instead of sending a sixth initiation -- long before the
        // classic 18-initiation limit would have given up.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(3));
        assert!(matches!(
            my_tun.update_timers(&mut dst),
            TunnResult::Err(WireGuardError::ConnectionExpired)
        ));
    }

    /// An untuned tunnel keeps the classic absolute give-up bound, even when
    /// the caller polls sparsely.
    ///
    /// Counting retransmissions measures nothing if `update_timers` is not
    /// called: one poll 100 seconds after the initiation used to expire the
    /// cycle, and under a count-only rule would instead send a retry and carry
    /// on. The device's 250ms poll hides it; the FFI callers, which drive this
    /// loop themselves, do not. A tunnel with no timer tunables set must
    /// behave exactly as it did before they existed.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn an_untuned_tunnel_expires_on_the_classic_window_under_sparse_polling() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let mut dst = [0u8; 2048];

        assert!(matches!(
            my_tun.format_handshake_initiation(&mut dst, false),
            TunnResult::WriteToNetwork(_)
        ));

        // A single poll, well past REKEY_ATTEMPT_TIME: expire, do not retry.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(100));
        assert!(
            matches!(
                my_tun.update_timers(&mut dst),
                TunnResult::Err(WireGuardError::ConnectionExpired)
            ),
            "a 100-second gap must expire an untuned cycle, not retransmit"
        );
    }

    /// A tuned tunnel is bounded by its count, not by the classic window.
    ///
    /// The mirror of the test above: with `max_handshake_attempts` set, the
    /// same sparse poll must retry rather than expire, because the operator
    /// asked for a budget rather than for 90 seconds.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_tuned_tunnel_is_bounded_by_its_count_not_the_classic_window() {
        let amnezia = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            max_handshake_attempts: (6, 6),
            rekey_timeout: (2, 2),
            ..amnezia::AwgTimers::default()
        });
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = [0u8; 2048];

        assert!(matches!(
            my_tun.format_handshake_initiation(&mut dst, false),
            TunnResult::WriteToNetwork(_)
        ));

        mock_instant::thread_local::MockClock::advance(Duration::from_secs(100));
        assert!(
            matches!(
                my_tun.update_timers(&mut dst),
                TunnResult::WriteToNetwork(_)
            ),
            "a configured budget must survive a gap longer than REKEY_ATTEMPT_TIME"
        );
    }

    /// The two give-up paths say which one fired, and carry the numbers.
    ///
    /// They expire for different reasons -- an untuned tunnel on the classic
    /// 90-second window, a tuned one on its retransmission budget, at whatever
    /// time the draws reach it -- so one shared `REKEY_ATTEMPT_TIME` message
    /// would report a window for a cycle that never consulted one. An operator
    /// correlating a drop with their configuration reads this line.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn the_two_give_up_paths_are_distinguishable_in_the_log() {
        let _serialized = crate::tracing_test_lock();
        use std::sync::{Arc, Mutex};
        use tracing::field::{Field, Visit};
        use tracing::Subscriber;
        use tracing_subscriber::layer::{Context, Layer};
        use tracing_subscriber::prelude::*;

        #[derive(Default)]
        struct Captured {
            message: String,
            budget: Option<u64>,
        }
        impl Visit for Captured {
            fn record_u64(&mut self, field: &Field, value: u64) {
                if field.name() == "budget" {
                    self.budget = Some(value);
                }
            }
            fn record_str(&mut self, field: &Field, value: &str) {
                if field.name() == "message" {
                    self.message = value.to_owned();
                }
            }
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" && self.message.is_empty() {
                    self.message = format!("{:?}", value);
                }
            }
        }
        struct Capture(Arc<Mutex<Vec<Captured>>>);
        impl<S: Subscriber> Layer<S> for Capture {
            fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
                let mut c = Captured::default();
                event.record(&mut c);
                self.0.lock().unwrap().push(c);
            }
        }

        let run = |amnezia: Option<AmneziaConfig>| -> Vec<Captured> {
            let events: Arc<Mutex<Vec<Captured>>> = Arc::new(Mutex::new(Vec::new()));
            {
                let subscriber = tracing_subscriber::registry().with(Capture(Arc::clone(&events)));
                tracing::subscriber::with_default(subscriber, || {
                    let (mut tun, _peer) = match amnezia {
                        Some(a) => create_two_tuns_with_amnezia(a),
                        None => create_two_tuns(),
                    };
                    let mut dst = [0u8; 2048];
                    assert!(matches!(
                        tun.format_handshake_initiation(&mut dst, false),
                        TunnResult::WriteToNetwork(_)
                    ));
                    // One long gap: the untuned tunnel expires on the window,
                    // the tuned one retries until its budget runs out.
                    for _ in 0..12 {
                        mock_instant::thread_local::MockClock::advance(Duration::from_secs(30));
                        if matches!(
                            tun.update_timers(&mut dst),
                            TunnResult::Err(WireGuardError::ConnectionExpired)
                        ) {
                            break;
                        }
                    }
                });
            }
            let captured = std::mem::take(&mut *events.lock().unwrap());
            captured
        };

        let untuned = run(None);
        assert!(
            untuned
                .iter()
                .any(|c| c.message.contains("CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)")),
            "an untuned tunnel must report the window it expired on: {:?}",
            untuned.iter().map(|c| &c.message).collect::<Vec<_>>()
        );

        let tuned = run(Some(AmneziaConfig::default().with_tunable_timers(
            amnezia::AwgTimers {
                max_handshake_attempts: (2, 2),
                rekey_timeout: (7, 7),
                ..amnezia::AwgTimers::default()
            },
        )));
        let budget_line = tuned
            .iter()
            .find(|c| {
                c.message
                    .contains("CONNECTION_EXPIRED(MAX_HANDSHAKE_ATTEMPTS)")
            })
            .unwrap_or_else(|| {
                panic!(
                    "a tuned tunnel must report the budget it exhausted: {:?}",
                    tuned.iter().map(|c| &c.message).collect::<Vec<_>>()
                )
            });
        // N = 2 buys N + 1 retransmissions, and the line has to carry it.
        assert_eq!(budget_line.budget, Some(3));
        assert!(
            !tuned
                .iter()
                .any(|c| c.message.contains("CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)")),
            "a tuned tunnel must not blame the classic window"
        );
    }

    /// An unrelated AmneziaWG edit must not disturb the cached timer draws.
    ///
    /// `set_obfuscation` is called for any AWG change -- an `s1`, a magic
    /// header, a padding range. Re-drawing on those would move an established
    /// session's rekey deadline and replace the in-flight cycle's
    /// retransmission budget, which is exactly the per-session and per-cycle
    /// latching the caches exist to provide.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn an_unrelated_obfuscation_change_leaves_the_timer_draws_alone() {
        let timers = amnezia::AwgTimers {
            rekey_after_time: (30, 90),
            keepalive_timeout: (3, 9),
            ..amnezia::AwgTimers::default()
        };
        let amnezia = AmneziaConfig::default().with_tunable_timers(timers);
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake_with_amnezia(amnezia.clone());

        let rekey_before = my_tun.timers.rekey_after_current;
        let refresh_before = my_tun.timers.refresh_receive_current;

        // Same timers, different S1: the draws must survive.
        let mut only_s1 = amnezia.clone();
        only_s1.init_packet_junk_size = 77;
        my_tun.set_obfuscation(my_tun.handshake.obf, only_s1);
        assert_eq!(
            (
                my_tun.timers.rekey_after_current,
                my_tun.timers.refresh_receive_current
            ),
            (rekey_before, refresh_before),
            "an s1 edit re-drew the session's rekey deadlines"
        );

        // A real timer edit does reach them. The ranges are wide and disjoint
        // from the old ones, so a redraw cannot coincidentally land on the
        // same value.
        let mut retuned = amnezia;
        retuned.timers.rekey_after_time = (500, 900);
        my_tun.set_obfuscation(my_tun.handshake.obf, retuned);
        assert_ne!(
            my_tun.timers.rekey_after_current, rekey_before,
            "a timer edit did not reach the session's rekey deadline"
        );
    }

    /// A wide `rekey_timeout` range must not eat the attempt budget.
    ///
    /// The give-up rule used to be a wall-clock window sized as `attempts x
    /// rekey_timeout.lo`, while each retransmission drew from the whole range.
    /// With `rekey_timeout = 1-20` that window is 18 seconds, which two or
    /// three draws exhaust, so the peer expired after a couple of initiations
    /// where every reference implementation sends eighteen. Counting attempts
    /// removes the race: retries are bounded by the count, whatever interval
    /// each one happens to draw.
    ///
    /// The range's high end is kept modest on purpose. The whole cycle still
    /// has to finish inside `keychain_expire() * 3` (540s at the default
    /// `reject_after_time`), which zeroes key material on its own schedule
    /// regardless of the handshake -- 17 retries of up to 21s stay under it.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_wide_retransmission_range_still_gets_its_full_attempt_budget() {
        let amnezia = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            rekey_timeout: (1, 20),
            ..amnezia::AwgTimers::default()
        });
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = [0u8; 2048];

        assert!(matches!(
            my_tun.format_handshake_initiation(&mut dst, false),
            TunnResult::WriteToNetwork(_)
        ));

        // The classic count is 18 initiations: the first plus 17 retries. Step
        // past each drawn interval so every retry is actually due.
        for attempt in 2..=18 {
            let wait = my_tun.timers.retransmit_current;
            mock_instant::thread_local::MockClock::advance(wait + Duration::from_secs(1));
            assert!(
                matches!(
                    my_tun.update_timers(&mut dst),
                    TunnResult::WriteToNetwork(_)
                ),
                "attempt {} was cut short by the give-up rule",
                attempt
            );
        }

        // Only now is the budget spent.
        let wait = my_tun.timers.retransmit_current;
        mock_instant::thread_local::MockClock::advance(wait + Duration::from_secs(1));
        assert!(matches!(
            my_tun.update_timers(&mut dst),
            TunnResult::Err(WireGuardError::ConnectionExpired)
        ));
    }

    /// A configured keepalive_timeout governs the passive keepalive.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_configured_keepalive_timeout_governs_the_passive_keepalive() {
        let amnezia = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            keepalive_timeout: (3, 3),
            ..amnezia::AwgTimers::default()
        });
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake_with_amnezia(amnezia);
        let mut my_dst = [0u8; 2048];
        let mut their_dst = [0u8; 2048];

        // One data packet mine -> theirs, a second after the handshake, so
        // their side owes a keepalive: the trigger needs
        // `data_packet_received > aut_packet_sent`, and at the handshake
        // instant both timestamps are equal. `timer_tick` stamps events with
        // the `TimeCurrent` of the *last* `update_timers` call (the device
        // runs it every 250ms; a test must run it by hand), so their clock
        // reference is refreshed before the packet lands.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        let packet = create_ipv4_udp_packet();
        let sent = unwrap_network_packet(my_tun.encapsulate(&packet, &mut my_dst)).to_vec();
        assert!(matches!(
            their_tun.decapsulate(None, &sent, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));

        // 2 seconds since their side last sent: not yet.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(1));
        assert!(matches!(
            their_tun.update_timers(&mut their_dst),
            TunnResult::Done
        ));

        // 4 seconds: past the configured 3, six seconds before the constant.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(2));
        assert!(matches!(
            their_tun.update_timers(&mut their_dst),
            TunnResult::WriteToNetwork(_)
        ));
    }

    /// What `update_timers` emitted, by kind: `None` for `Done`.
    #[cfg(feature = "mock-instant")]
    fn poll_kind(tun: &mut Tunn) -> Option<&'static str> {
        let mut dst = vec![0u8; 2048];
        let obf = tun.handshake.obf;
        match tun.update_timers(&mut dst) {
            TunnResult::Done => None,
            TunnResult::WriteToNetwork(p) => match Tunn::parse_incoming_packet(obf, p) {
                Ok(Packet::HandshakeInit(_)) => Some("initiation"),
                Ok(Packet::PacketData(d)) if p.len() == DATA_OVERHEAD_SZ => {
                    let _ = d;
                    Some("keepalive")
                }
                Ok(Packet::PacketData(_)) => Some("data"),
                other => panic!("unexpected timer output {:?}", other.map(|_| ())),
            },
            other => panic!("unexpected timer result {:?}", other),
        }
    }

    #[cfg(feature = "mock-instant")]
    fn advance(d: Duration) {
        mock_instant::thread_local::MockClock::advance(d);
    }

    /// `from` sends `packet` (data, or a keepalive when empty) and `to`
    /// receives it, each having polled first so their ticks carry the current
    /// time.
    #[cfg(feature = "mock-instant")]
    fn deliver(from: &mut Tunn, to: &mut Tunn, packet: &[u8]) {
        let mut dst = vec![0u8; 2048];
        let mut out = vec![0u8; 2048];
        assert_eq!(poll_kind(from), None);
        assert_eq!(poll_kind(to), None);
        let wire = unwrap_network_packet(from.encapsulate(packet, &mut dst));
        let r = to.decapsulate(None, &wire, &mut out);
        assert!(!matches!(r, TunnResult::Err(_)), "{:?}", r);
    }

    /// A received keepalive is not answered with one: only data owes a
    /// passive keepalive, or two idle peers ping each other forever.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_keepalive_is_not_answered_with_a_keepalive() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        advance(Duration::from_secs(1));
        deliver(&mut my_tun, &mut their_tun, &[]);
        for _ in 0..30 {
            advance(Duration::from_secs(1));
            assert_eq!(poll_kind(&mut their_tun), None);
        }
    }

    /// The passive keepalive is due KEEPALIVE_TIMEOUT after the data that
    /// owes it, not after whatever this side last sent: a tunnel idle for
    /// minutes does not answer the first packet at once.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn the_passive_keepalive_waits_a_full_timeout_after_long_idle() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        for _ in 0..100 {
            advance(Duration::from_secs(1));
            assert_eq!(poll_kind(&mut their_tun), None);
        }
        deliver(&mut my_tun, &mut their_tun, &create_ipv4_udp_packet());
        advance(Duration::from_millis(250));
        assert_eq!(poll_kind(&mut their_tun), None, "answered at once");
        advance(KEEPALIVE_TIMEOUT - Duration::from_millis(350));
        assert_eq!(poll_kind(&mut their_tun), None);
        advance(Duration::from_millis(100));
        assert_eq!(poll_kind(&mut their_tun), Some("keepalive"));
        // Once: the keepalive answered it.
        advance(KEEPALIVE_TIMEOUT);
        assert_eq!(poll_kind(&mut their_tun), None);
    }

    /// The new-handshake deadline runs from the data that went unanswered,
    /// plus at most the jitter, not from the last packet heard: after a long
    /// quiet spell the first packet sent does not start a handshake at once.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn an_unanswered_packet_after_idle_rekeys_only_after_the_timeout() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        for _ in 0..60 {
            advance(Duration::from_secs(1));
            assert_eq!(poll_kind(&mut my_tun), None);
        }
        let mut dst = vec![0u8; 2048];
        unwrap_network_packet(my_tun.encapsulate(&create_ipv4_udp_packet(), &mut dst));
        advance(Duration::from_millis(250));
        assert_eq!(poll_kind(&mut my_tun), None, "rekeyed at once");
        let deadline = KEEPALIVE_TIMEOUT + REKEY_TIMEOUT;
        advance(deadline - Duration::from_millis(500));
        assert_eq!(poll_kind(&mut my_tun), None);
        advance(Duration::from_millis(
            250 + u64::from(timers::REKEY_TIMEOUT_JITTER_MAX_MS),
        ));
        assert_eq!(poll_kind(&mut my_tun), Some("initiation"));

        // And an answer in time cancels it.
        let (mut my_tun, mut their_tun2) = create_two_tuns_and_handshake();
        let _ = &mut their_tun;
        advance(Duration::from_secs(1));
        deliver(&mut my_tun, &mut their_tun2, &create_ipv4_udp_packet());
        advance(Duration::from_secs(5));
        deliver(&mut their_tun2, &mut my_tun, &create_ipv4_udp_packet());
        for _ in 0..30 {
            advance(Duration::from_secs(1));
            assert_ne!(poll_kind(&mut my_tun), Some("initiation"));
        }
    }

    /// The persistent keepalive is due one interval after the last
    /// authenticated packet either way, so with traffic flowing it is never
    /// sent (`deliver` polls both sides and asserts nothing is due; before,
    /// one went out every 25 seconds regardless).
    #[test]
    #[cfg(feature = "mock-instant")]
    fn persistent_keepalives_are_not_sent_while_traffic_flows() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake_with_keepalive(Some(25));
        // The handshake settled the keepalive owed at activation.
        assert_eq!(poll_kind(&mut my_tun), None);
        // Idle: the next one is a full interval after the handshake.
        for _ in 0..24 {
            advance(Duration::from_secs(1));
            assert_eq!(poll_kind(&mut my_tun), None);
        }
        advance(Duration::from_secs(1));
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"));

        let packet = create_ipv4_udp_packet();
        for _ in 0..12 {
            advance(Duration::from_secs(5));
            deliver(&mut my_tun, &mut their_tun, &packet);
            deliver(&mut their_tun, &mut my_tun, &packet);
        }
        // A received packet restarts the interval too: we last received.
        advance(Duration::from_secs(5));
        deliver(&mut my_tun, &mut their_tun, &[]);
        deliver(&mut their_tun, &mut my_tun, &[]);
        for _ in 0..24 {
            advance(Duration::from_secs(1));
            assert_eq!(poll_kind(&mut my_tun), None);
        }
        advance(Duration::from_secs(1));
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"));
    }

    /// Either direction alone restarts the persistent-keepalive interval:
    /// keepalives only sent, or only received, every five seconds.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn either_direction_alone_restarts_the_persistent_keepalive() {
        for sending in [true, false] {
            let (mut my_tun, mut their_tun) =
                create_two_tuns_and_handshake_with_keepalive(Some(25));
            for _ in 0..12 {
                advance(Duration::from_secs(5));
                if sending {
                    deliver(&mut my_tun, &mut their_tun, &[]);
                } else {
                    deliver(&mut their_tun, &mut my_tun, &[]);
                }
            }
        }
    }

    /// A persistent keepalive is sent at once when the interval is first
    /// configured -- to bring the tunnel up, without a session -- or turned
    /// on later; changing an interval that was already on owes nothing.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_persistent_keepalive_is_sent_at_once_on_activation() {
        let (mut fresh, _) = create_two_tuns_with_keepalive(Some(25));
        assert_eq!(poll_kind(&mut fresh), Some("initiation"));

        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        advance(Duration::from_secs(1));
        assert_eq!(poll_kind(&mut my_tun), None);
        my_tun.set_persistent_keepalive(Some(25));
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"));
        my_tun.set_persistent_keepalive(Some(30));
        advance(Duration::from_secs(1));
        assert_eq!(poll_kind(&mut my_tun), None);
        my_tun.set_persistent_keepalive(None);
        my_tun.set_persistent_keepalive(Some(30));
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"));
    }

    /// Retransmission and new-handshake deadlines carry 0-333 ms of jitter,
    /// untuned and on top of a configured range alike.
    #[test]
    fn handshake_deadlines_are_jittered() {
        let ms = |d: Duration| d.as_millis() as u64;
        for amnezia in [
            AmneziaConfig::default(),
            AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
                rekey_timeout: (7, 7),
                ..amnezia::AwgTimers::default()
            }),
        ] {
            let base = amnezia.timers.retransmit_timeout(&mut OsRng);
            let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
            let mut seen = std::collections::BTreeSet::new();
            let mut dst = vec![0u8; 2048];
            for _ in 0..64 {
                unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, true));
                let drawn = my_tun.timers.retransmit_current;
                assert!(drawn >= base && ms(drawn) < ms(base) + 334, "{:?}", drawn);
                seen.insert(drawn);
            }
            assert!(seen.len() > 1, "no jitter: {:?}", seen);
        }
    }

    /// A clock that steps back behind the tunnel's own ticks does not make the
    /// timers panic: elapsed times are measured from a `now` that never goes
    /// back.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_clock_stepping_back_does_not_panic_the_timers() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        advance(Duration::from_secs(20));
        let mut dst = vec![0u8; 2048];
        let _ = my_tun.update_timers(&mut dst);
        let _ = their_tun.update_timers(&mut dst);
        // Established, and every tick taken, at 20 s.
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        assert_eq!(
            my_tun.timers[TimerName::TimeSessionEstablished],
            my_tun.timers[TimerName::TimeCurrent]
        );
        let now = mock_instant::thread_local::MockClock::time();
        mock_instant::thread_local::MockClock::set_time(now - Duration::from_secs(15));
        for _ in 0..3 {
            let _ = my_tun.update_timers(&mut dst);
            let _ = their_tun.update_timers(&mut dst);
            let _ = my_tun.time_since_last_handshake();
            advance(Duration::from_secs(1));
        }
        // The timer reset reads the clock too, and the next poll compares the
        // session timers it leaves against it.
        my_tun.clear_all();
        let _ = my_tun.update_timers(&mut dst);
        let _ = my_tun.time_since_last_handshake();
    }

    /// The keepalive owed at activation is settled by any authenticated send:
    /// a handshake started by hand first is not followed by a redundant one.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn an_owed_persistent_keepalive_is_settled_by_any_send() {
        let (mut my_tun, mut their_tun) = create_two_tuns_with_keepalive(Some(25));
        let mut dst = vec![0u8; 2048];
        let init = unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, true));
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        assert_eq!(poll_kind(&mut my_tun), None, "a redundant keepalive");
    }

    /// Tick once a second until the cycle expires, within `limit`.
    #[cfg(feature = "mock-instant")]
    fn tick_until_expired(tun: &mut Tunn, limit: Duration) {
        let mut dst = vec![0u8; 2048];
        let mut waited = Duration::ZERO;
        loop {
            match tun.update_timers(&mut dst) {
                TunnResult::Err(WireGuardError::ConnectionExpired) => return,
                TunnResult::Err(e) => panic!("unexpected timer error {:?}", e),
                _ => {}
            }
            assert!(waited < limit, "the cycle never expired");
            advance(Duration::from_secs(1));
            waited += Duration::from_secs(1);
        }
    }

    /// A persistent keepalive turned on after an idle tunnel's keys expired
    /// is owed like any other: the next tick restarts the cycle with an
    /// initiation, and the handshake it starts completes.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_keepalive_turned_on_after_idle_expiry_restarts_the_cycle() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        tick_until_expired(
            &mut my_tun,
            timers::REJECT_AFTER_TIME * 3 + Duration::from_secs(5),
        );
        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            my_tun.update_timers(&mut dst),
            TunnResult::Err(WireGuardError::ConnectionExpired)
        ));

        my_tun.set_persistent_keepalive(Some(25));
        let init = unwrap_network_packet(my_tun.update_timers(&mut dst));
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        assert!(my_tun.time_since_last_handshake().is_some());
        assert_eq!(poll_kind(&mut my_tun), None, "a redundant keepalive");
    }

    /// The same after a handshake that ran out of attempts, and the restarted
    /// cycle is a fresh one: it retransmits instead of expiring at once on the
    /// old cycle's start time.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_keepalive_turned_on_after_exhausted_attempts_restarts_the_cycle() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let _ = create_handshake_init(&mut my_tun);
        tick_until_expired(&mut my_tun, timers::untuned_attempt_window() * 2);

        my_tun.set_persistent_keepalive(Some(25));
        assert_eq!(poll_kind(&mut my_tun), Some("initiation"));
        advance(
            REKEY_TIMEOUT + Duration::from_millis(u64::from(timers::REKEY_TIMEOUT_JITTER_MAX_MS)),
        );
        assert_eq!(poll_kind(&mut my_tun), Some("initiation"));
    }

    /// A restart the caller's buffer cannot hold stays owed, and the next tick
    /// with room sends it.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_keepalive_owed_after_expiry_survives_a_short_dst() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let _ = create_handshake_init(&mut my_tun);
        tick_until_expired(&mut my_tun, timers::untuned_attempt_window() * 2);

        my_tun.set_persistent_keepalive(Some(25));
        assert!(matches!(
            my_tun.update_timers(&mut [0u8; 64]),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));
        advance(Duration::from_millis(250));
        assert_eq!(poll_kind(&mut my_tun), Some("initiation"));
    }

    /// The same restart refused by a control budget (`wireguard_tick_ex`):
    /// the initiation it needs does not fit, nothing is queued, and the
    /// keepalive stays owed exactly as it does after a short `dst` -- the
    /// next tick with room sends the initiation.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_keepalive_owed_after_expiry_survives_a_budget_refusal() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let _ = create_handshake_init(&mut my_tun);
        tick_until_expired(&mut my_tun, timers::untuned_attempt_window() * 2);

        my_tun.set_persistent_keepalive(Some(25));
        let budget = OutputBudget {
            control: HANDSHAKE_INIT_SZ as u32 - 1,
            ..OutputBudget::UNBOUNDED
        };
        assert!(matches!(
            my_tun.update_timers_with_budget(&mut [0u8; 2048], budget),
            TunnResult::Err(WireGuardError::OutputBudgetExceeded)
        ));
        assert!(my_tun.packet_queue.is_empty(), "the keepalive was admitted");
        advance(Duration::from_millis(250));
        assert_eq!(poll_kind(&mut my_tun), Some("initiation"));
    }

    /// Only turning the interval on owes a keepalive: an interval that was
    /// already on, or one that is changed, leaves an expired cycle expired.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn an_interval_already_on_does_not_restart_an_expired_cycle() {
        let (mut my_tun, _their_tun) = create_two_tuns_with_keepalive(Some(25));
        let _ = create_handshake_init(&mut my_tun);
        tick_until_expired(&mut my_tun, timers::untuned_attempt_window() * 2);
        my_tun.set_persistent_keepalive(Some(30));
        for _ in 0..40 {
            advance(Duration::from_secs(1));
            assert!(matches!(
                my_tun.update_timers(&mut [0u8; 2048]),
                TunnResult::Err(WireGuardError::ConnectionExpired)
            ));
        }
    }

    /// A keepalive the caller's buffer cannot hold keeps its demand: the one
    /// owed at activation goes out at the next tick that has room, not an
    /// interval later.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_keepalive_refused_for_capacity_stays_owed() {
        let (mut fresh, _) = create_two_tuns_with_keepalive(Some(25));
        assert!(matches!(
            fresh.update_timers(&mut [0u8; 64]),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));
        advance(Duration::from_millis(250));
        assert_eq!(poll_kind(&mut fresh), Some("initiation"));

        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        advance(Duration::from_secs(1));
        deliver(&mut their_tun, &mut my_tun, &create_ipv4_udp_packet());
        advance(KEEPALIVE_TIMEOUT);
        let mut small = vec![0u8; DATA_OVERHEAD_SZ - 1];
        assert!(matches!(
            my_tun.update_timers(&mut small),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));
        advance(Duration::from_millis(250));
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"));
    }

    /// An untuned cycle sends every one of its retransmissions even when
    /// each one's jitter is at its largest: the absolute bound leaves room
    /// for the jitter, so the attempt count is what ends the cycle.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn an_untuned_cycle_keeps_its_last_retransmission_under_maximal_jitter() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let mut dst = vec![0u8; 2048];
        unwrap_network_packet(my_tun.format_handshake_initiation(&mut dst, false));
        let step = REKEY_TIMEOUT
            + Duration::from_millis(u64::from(timers::REKEY_TIMEOUT_JITTER_MAX_MS) - 1);
        let mut retransmissions = 0;
        loop {
            advance(step);
            match my_tun.update_timers(&mut dst) {
                TunnResult::WriteToNetwork(_) => retransmissions += 1,
                TunnResult::Err(WireGuardError::ConnectionExpired) => break,
                other => panic!("{:?}", other),
            }
            assert!(retransmissions < 100);
        }
        assert_eq!(
            retransmissions,
            (timers::REKEY_ATTEMPT_TIME.as_secs() / REKEY_TIMEOUT.as_secs() - 1) as u32
        );
    }

    /// A live `set_obfuscation` reaches the cached timer draws.
    ///
    /// The five deadlines other than key expiry are drawn where their timer
    /// arms, so a `set=1` on a running device would otherwise leave an
    /// established session on the *previous* configuration until its next
    /// handshake -- while `update_session_timers` already expires it on the
    /// new `reject_after_time`. This is not a hypothetical ordering: the
    /// assertion below failed before `set_obfuscation` re-drew, and the
    /// counterfactual (the same sequence with the short config present from
    /// construction) passed, so the stale draw was the whole difference.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_live_reconfiguration_reaches_the_cached_timer_draws() {
        // Session established under a long rekey age.
        let long = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            rekey_after_time: (100, 100),
            reject_after_time: (200, 200),
            ..amnezia::AwgTimers::default()
        });
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake_with_amnezia(long);
        let mut my_dst = [0u8; 2048];
        let mut their_dst = [0u8; 2048];

        // A full round trip, so the on-send rekey trigger is armed and the
        // unanswered-data trigger is not (see the sibling tests).
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));
        let packet = create_ipv4_udp_packet();
        let sent = unwrap_network_packet(my_tun.encapsulate(&packet, &mut my_dst)).to_vec();
        assert!(matches!(
            their_tun.decapsulate(None, &sent, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        let reply = unwrap_network_packet(their_tun.encapsulate(&packet, &mut their_dst)).to_vec();
        assert!(matches!(
            my_tun.decapsulate(None, &reply, &mut my_dst),
            TunnResult::WriteToTunnelV4(..)
        ));

        // The operator shortens the rekey age on the live tunnel.
        let short = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            rekey_after_time: (10, 10),
            reject_after_time: (200, 200),
            ..amnezia::AwgTimers::default()
        });
        let obf = my_tun.handshake.obf;
        my_tun.set_obfuscation(obf, short);

        // 21 seconds into the session: twice the new rekey age, a fifth of the
        // old one. It must be the handshake the new config asks for, not the
        // keepalive that also comes due around here.
        mock_instant::thread_local::MockClock::advance(Duration::from_secs(20));
        let data = unwrap_network_packet(my_tun.update_timers(&mut my_dst));
        let parsed = Tunn::parse_incoming_packet(obf, &data).expect("a well-formed packet");
        assert!(
            matches!(parsed, Packet::HandshakeInit(_)),
            "a live reconfiguration must reach rekey_after_current, not leave \
             the session on the draw made under the previous configuration"
        );
    }

    /// Each armed deadline is ONE draw: the latch guards in `timer_tick` are
    /// what make it so.
    ///
    /// Without them every packet re-draws, and a deadline re-drawn against a
    /// 250ms poll fires near the low end of its range with high probability
    /// (first passage) instead of uniformly across it -- which is not the
    /// distribution a range configures, and puts the RNG on the per-packet
    /// data path besides. Upstream guards the same way (`timersDataReceived`
    /// mods `sendKeepalive` only `if !peer.timers.sendKeepalive.IsPending()`).
    ///
    /// Pinned from the observable side: a latched deadline must keep the value
    /// drawn when it armed. Deleting either guard left the suite green before
    /// this test existed.
    ///
    /// Both ranges are wide *and both are set*, which is what makes the second
    /// half discriminating: `new_handshake_timeout` is
    /// `keepalive.hi + pick(rekey_timeout)`, so with `rekey_timeout` left unset
    /// it is a constant and a re-draw is indistinguishable from no re-draw.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_latched_deadline_keeps_the_draw_it_armed_with() {
        let amnezia = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            keepalive_timeout: (3, 9),
            rekey_timeout: (2, 40),
            ..amnezia::AwgTimers::default()
        });
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake_with_amnezia(amnezia);
        let mut my_dst = [0u8; 2048];
        let mut their_dst = [0u8; 2048];

        mock_instant::thread_local::MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));

        // One data packet mine -> theirs: their side now owes a keepalive, and
        // the deadline it will use was drawn at this instant.
        let packet = create_ipv4_udp_packet();
        let sent = unwrap_network_packet(my_tun.encapsulate(&packet, &mut my_dst)).to_vec();
        assert!(matches!(
            their_tun.decapsulate(None, &sent, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
        let armed = their_tun.timers.keepalive_current;
        assert!(
            (3..=9).contains(&armed.as_secs()),
            "the armed keepalive {:?} is outside the configured 3..=9",
            armed
        );

        // Further inbound packets re-latch an ALREADY latched keepalive. The
        // guard is what stops each of them re-drawing the deadline.
        for _ in 0..8 {
            let more = unwrap_network_packet(my_tun.encapsulate(&packet, &mut my_dst)).to_vec();
            assert!(matches!(
                their_tun.decapsulate(None, &more, &mut their_dst),
                TunnResult::WriteToTunnelV4(..)
            ));
            assert_eq!(
                their_tun.timers.keepalive_current, armed,
                "a packet arriving on an already-armed keepalive must not re-draw \
                 its deadline"
            );
        }

        // And the same holds for the unanswered-data deadline on the sending
        // side, whose latch `timer_tick(TimeLastPacketSent)` arms.
        let armed_new_handshake = my_tun.timers.new_handshake_current;
        for _ in 0..8 {
            let _ = my_tun.encapsulate(&packet, &mut my_dst);
            assert_eq!(
                my_tun.timers.new_handshake_current, armed_new_handshake,
                "a send on an already-armed new-handshake latch must not re-draw \
                 its deadline"
            );
        }
    }

    /// Every initiation send re-draws the retransmission interval, including a
    /// retransmission -- upstream's `timersHandshakeInitiated` runs on each
    /// send, not once per cycle.
    ///
    /// One draw per cycle would make every retry in that cycle wait the
    /// identical interval, which is the fixed inter-packet timing the tunable
    /// exists to remove. Moving the draw under `starting_new_handshake` left
    /// the suite green before this test existed.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn every_initiation_send_redraws_the_retransmission_interval() {
        let amnezia = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            rekey_timeout: (2, 30),
            // More attempts than the loop below consumes, so the retries are
            // never cut short by the cycle's attempt limit.
            max_handshake_attempts: (5_000, 5_000),
            ..amnezia::AwgTimers::default()
        });
        let (mut my_tun, _their_tun) = create_two_tuns_with_amnezia(amnezia);
        let mut dst = [0u8; 2048];

        assert!(matches!(
            my_tun.format_handshake_initiation(&mut dst, false),
            TunnResult::WriteToNetwork(_)
        ));

        let mut seen = std::collections::HashSet::new();
        seen.insert(my_tun.timers.retransmit_current);
        for _ in 0..24 {
            // Step past whatever this send drew, so the next poll retransmits.
            let wait = my_tun.timers.retransmit_current;
            mock_instant::thread_local::MockClock::advance(wait + Duration::from_secs(1));
            assert!(matches!(
                my_tun.update_timers(&mut dst),
                TunnResult::WriteToNetwork(_)
            ));
            seen.insert(my_tun.timers.retransmit_current);
        }
        assert!(
            seen.len() > 1,
            "every retransmission reused the same {:?} interval: the draw is \
             happening once per cycle, not once per send",
            seen
        );
    }

    /// The WRS-225 timer reproducer's ranges -- `RekeyAfterTime = 92-137`,
    /// `RekeyTimeout = 8-12`, `RejectAfterTime = 97-127`,
    /// `KeepaliveTimeout = 8-22`, `MaxHandshakeAttempts = 24-30`, with
    /// `ContentPaddingAddition = 18-80` -- on two seeded tunnels, handshaken.
    #[cfg(feature = "mock-instant")]
    fn wrs225_tuns(seed: u64) -> (Tunn, Tunn) {
        let amnezia = AmneziaConfig::default()
            .with_content_padding_addition(18, 80, 1420)
            .with_tunable_timers(amnezia::AwgTimers {
                rekey_after_time: (92, 137),
                rekey_timeout: (8, 12),
                reject_after_time: (97, 127),
                keepalive_timeout: (8, 22),
                max_handshake_attempts: (24, 30),
            });
        wrs225_tuns_with(amnezia, seed)
    }

    #[cfg(feature = "mock-instant")]
    fn wrs225_tuns_with(amnezia: AmneziaConfig, seed: u64) -> (Tunn, Tunn) {
        use rand_core::SeedableRng;
        let (mut my_tun, mut their_tun) = create_two_tuns_with_amnezia(amnezia);
        my_tun.handshake.rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
        my_tun.timers.jitter_rng = rand_chacha::ChaCha8Rng::seed_from_u64(!seed);
        their_tun.handshake.rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed + 1);
        their_tun.timers.jitter_rng = rand_chacha::ChaCha8Rng::seed_from_u64(!seed - 1);
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        (my_tun, their_tun)
    }

    /// Deliver `wire` from `a` to `b` and everything the exchange provokes,
    /// both ways, flushing each side's queue after a network write. Returns
    /// the inner packets each side wrote to its tunnel, `(to_a, to_b)`, and
    /// how many decapsulations failed.
    #[cfg(feature = "mock-instant")]
    fn settle(a: &mut Tunn, b: &mut Tunn, wire: Vec<u8>) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, usize) {
        let mut queue = std::collections::VecDeque::from([(true, wire)]);
        let (mut to_a, mut to_b, mut failed) = (Vec::new(), Vec::new(), 0);
        let mut steps = 0;
        while let Some((towards_b, wire)) = queue.pop_front() {
            steps += 1;
            assert!(steps < 64, "the exchange never settled");
            let (rx, delivered) = if towards_b {
                (&mut *b, &mut to_b)
            } else {
                (&mut *a, &mut to_a)
            };
            let mut dst = vec![0u8; 2048];
            match rx.decapsulate(None, &wire, &mut dst) {
                TunnResult::WriteToNetwork(p) => {
                    queue.push_back((!towards_b, p.to_vec()));
                    loop {
                        let mut more = vec![0u8; 2048];
                        match rx.decapsulate(None, &[], &mut more) {
                            TunnResult::WriteToNetwork(p) => {
                                queue.push_back((!towards_b, p.to_vec()))
                            }
                            _ => break,
                        }
                    }
                }
                TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                    delivered.push(p.to_vec())
                }
                TunnResult::Done => {}
                TunnResult::Err(_) => failed += 1,
            }
        }
        (to_a, to_b, failed)
    }

    /// Tick `tx` once and settle whatever it emits with `rx`; the kind of
    /// datagram it emitted, if any. Asserts a second tick at the same instant
    /// emits nothing: one demand per tick, no spinning.
    #[cfg(feature = "mock-instant")]
    fn tick_and_settle(tx: &mut Tunn, rx: &mut Tunn) -> Option<&'static str> {
        let mut dst = vec![0u8; 2048];
        let obf = tx.handshake.obf;
        let (kind, wire) = match tx.update_timers(&mut dst) {
            TunnResult::Done => return None,
            TunnResult::WriteToNetwork(p) => match Tunn::parse_incoming_packet(obf, p) {
                Ok(Packet::HandshakeInit(_)) => ("initiation", p.to_vec()),
                Ok(Packet::PacketData(_)) => ("keepalive", p.to_vec()),
                other => panic!("unexpected timer output {:?}", other.map(|_| ())),
            },
            other => panic!("unexpected timer result {:?}", other),
        };
        assert!(matches!(tx.update_timers(&mut dst), TunnResult::Done));
        let (_, _, failed) = settle(tx, rx, wire);
        assert_eq!(failed, 0);
        Some(kind)
    }

    /// `tx` seals `packet` and `rx` receives it; the inner packets `rx` wrote.
    #[cfg(feature = "mock-instant")]
    fn send_and_settle(tx: &mut Tunn, rx: &mut Tunn, packet: &[u8]) -> Vec<Vec<u8>> {
        let mut dst = vec![0u8; 2048];
        let wire = unwrap_network_packet(tx.encapsulate(packet, &mut dst));
        let (_, to_rx, failed) = settle(tx, rx, wire);
        assert_eq!(failed, 0);
        to_rx
    }

    /// Under the reproducer, an idle session's keys expire at the 127-second
    /// high end of `RejectAfterTime` -- before the 137-second high end of
    /// `RekeyAfterTime`, which is what the ordering warning is about -- and
    /// are not used afterwards: a packet the peer sealed under them before
    /// expiry is refused, and a new write starts a handshake instead of being
    /// sealed. That first initiation is lost; the retransmission comes one
    /// `RekeyTimeout` draw (8-12 s, plus at most the jitter) later, without a
    /// burst of initiations in between, and once it is answered data flows
    /// again, byte for byte.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn the_wrs225_timers_expire_keys_and_recover_after_a_lost_handshake() {
        let packet = create_ipv4_udp_packet();
        let (mut my_tun, mut their_tun) = wrs225_tuns(0x225);
        // This session's rekey-on-send draw at its high end, so nothing but
        // expiry ends the session.
        my_tun.timers.rekey_after_current = Duration::from_secs(137);
        let mut dst = vec![0u8; 2048];

        advance(Duration::from_secs(10));
        let valid = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
        let stale = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
        let (_, to_their, failed) = settle(&mut my_tun, &mut their_tun, valid);
        assert_eq!(
            (to_their.len(), failed),
            (1, 0),
            "inside the session's lifetime"
        );

        // Quiet, one tick a second (the passive keepalive answered), to just
        // past the 127-second expiry.
        for second in 11..=128 {
            advance(Duration::from_secs(1));
            let mine = tick_and_settle(&mut my_tun, &mut their_tun);
            assert_ne!(mine, Some("initiation"), "at {} s", second);
            let _ = tick_and_settle(&mut their_tun, &mut my_tun);
        }
        assert!(
            my_tun.sessions.iter().all(Option::is_none),
            "expired at 127 s"
        );
        assert!(their_tun.sessions.iter().all(Option::is_none), "both ends");
        let (_, to_their, failed) = settle(&mut my_tun, &mut their_tun, stale);
        assert_eq!(
            (to_their.len(), failed),
            (0, 1),
            "an expired key is refused"
        );

        // A write now queues behind an initiation rather than being sealed.
        let lost = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
        assert!(matches!(
            Tunn::parse_incoming_packet(my_tun.handshake.obf, &lost),
            Ok(Packet::HandshakeInit(_))
        ));

        // The initiation is lost. Exactly one retransmission arrives, between
        // the low end and the high end plus jitter of RekeyTimeout.
        let mut retry = None;
        for ms in (250..=13_000).step_by(250) {
            advance(Duration::from_millis(250));
            let obf = my_tun.handshake.obf;
            match my_tun.update_timers(&mut dst) {
                TunnResult::Done => {}
                TunnResult::WriteToNetwork(p) => {
                    assert!(matches!(
                        Tunn::parse_incoming_packet(obf, p),
                        Ok(Packet::HandshakeInit(_))
                    ));
                    retry = Some((ms, p.to_vec()));
                    break;
                }
                other => panic!("unexpected {:?} at {} ms", other, ms),
            }
        }
        let (ms, resent) = retry.expect("the lost initiation is retransmitted");
        assert!((8_000..=12_584).contains(&ms), "retransmitted at {} ms", ms);
        assert!(matches!(my_tun.update_timers(&mut dst), TunnResult::Done));

        // Answered: the handshake completes and the queued write reaches the
        // peer intact, then fresh data does too.
        let (_, to_their, failed) = settle(&mut my_tun, &mut their_tun, resent);
        assert_eq!(failed, 0);
        assert_eq!(to_their, vec![packet.clone()], "the queued packet, intact");
        let fresh = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
        let (_, to_their, failed) = settle(&mut my_tun, &mut their_tun, fresh);
        assert_eq!((to_their, failed), (vec![packet], 0));
    }

    /// A renewal that the reproducer's ordering can lose. With this session's
    /// `RekeyAfterTime` draw at its 137-second high end, a busy initiator has
    /// not rekeyed when the keys expire at 127 s. Traffic before that is
    /// sealed normally; at expiry the next write starts a handshake instead,
    /// its answer is delayed by two seconds, and data then resumes -- the
    /// tunnel stalls for the renewal, it does not wedge, spin or panic.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn the_wrs225_timers_can_expire_before_renewal_and_then_renew() {
        let packet = create_ipv4_udp_packet();
        let (mut my_tun, mut their_tun) = wrs225_tuns(0x2251);
        my_tun.timers.rekey_after_current = Duration::from_secs(137);
        let mut dst = vec![0u8; 2048];

        let mut stalled_at = None;
        for second in 1..=140u64 {
            advance(Duration::from_secs(1));
            // Every keepalive is delivered, so no unanswered-data handshake.
            let mine = tick_and_settle(&mut my_tun, &mut their_tun);
            assert_ne!(
                mine,
                Some("initiation"),
                "no rekey before 137 s ({} s)",
                second
            );
            let _ = tick_and_settle(&mut their_tun, &mut my_tun);
            let wire = unwrap_network_packet(my_tun.encapsulate(&packet, &mut dst));
            match Tunn::parse_incoming_packet(my_tun.handshake.obf, &wire) {
                Ok(Packet::PacketData(_)) => {
                    let (_, to_their, failed) = settle(&mut my_tun, &mut their_tun, wire);
                    assert_eq!((to_their.len(), failed), (1, 0), "at {} s", second);
                }
                Ok(Packet::HandshakeInit(_)) => {
                    stalled_at = Some((second, wire));
                    break;
                }
                _ => panic!("unexpected datagram at {} s", second),
            }
        }
        let (second, init) = stalled_at.expect("the keys expire before the rekey");
        assert_eq!(second, 128, "expired just past the 127-second high end");

        // The answer is delayed two seconds; the initiator does not storm.
        for _ in 0..8 {
            advance(Duration::from_millis(250));
            assert_eq!(poll_kind(&mut my_tun), None);
        }
        let (_, to_their, failed) = settle(&mut my_tun, &mut their_tun, init);
        assert_eq!(failed, 0);
        assert_eq!(to_their.len(), 1, "the write queued behind the renewal");
        for _ in 0..30 {
            advance(Duration::from_secs(1));
            let _ = tick_and_settle(&mut my_tun, &mut their_tun);
            let _ = tick_and_settle(&mut their_tun, &mut my_tun);
            assert_eq!(
                send_and_settle(&mut my_tun, &mut their_tun, &packet),
                vec![packet.clone()]
            );
        }
    }

    /// The second ordering's boundary profile (rekey 1, retry 12, passive
    /// keepalive 22, reject 34) zeroes the last-minute rekey window, so an
    /// initiator receiving data renews on its next tick after every
    /// handshake. Characterised, not endorsed: across a minute of two-way
    /// traffic with every datagram delivered, each tick emits at most one
    /// datagram, every renewal completes, and every data packet arrives.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_zero_last_minute_window_renews_without_spinning() {
        let packet = create_ipv4_udp_packet();
        let amnezia = AmneziaConfig::default().with_tunable_timers(amnezia::AwgTimers {
            rekey_after_time: (1, 1),
            rekey_timeout: (12, 12),
            keepalive_timeout: (22, 22),
            reject_after_time: (34, 34),
            ..amnezia::AwgTimers::default()
        });
        assert!(amnezia.timer_ordering_complaint().is_some());
        let (mut my_tun, mut their_tun) = wrs225_tuns_with(amnezia, 0x2252);
        let (mut renewals, mut delivered) = (0, 0);
        for _ in 0..60 {
            advance(Duration::from_secs(1));
            for kind in [
                tick_and_settle(&mut my_tun, &mut their_tun),
                tick_and_settle(&mut their_tun, &mut my_tun),
            ] {
                renewals += usize::from(kind == Some("initiation"));
            }
            delivered += send_and_settle(&mut my_tun, &mut their_tun, &packet).len();
            delivered += send_and_settle(&mut their_tun, &mut my_tun, &packet).len();
        }
        assert!(renewals >= 1, "the zero window renews");
        assert_eq!(delivered, 120, "every data packet arrives");
    }

    /// The WireSock normalization table for a persistent-keepalive range.
    #[test]
    fn persistent_keepalive_ranges_normalize_by_the_wiresock_table() {
        for (input, expected) in [
            ((25, 25), Some((25, 25))),
            ((25, 35), Some((25, 35))),
            ((0, 0), Some((0, 0))),
            ((0, 30), Some((1, 30))),
            ((0, 1), Some((1, 1))),
            ((70_000, 80_000), Some((65_535, 65_535))),
            ((65_535, 70_000), Some((65_535, 65_535))),
            ((65_534, u32::MAX), Some((65_534, 65_535))),
            ((u32::MAX, u32::MAX), Some((65_535, 65_535))),
            ((35, 25), None),
            ((80_000, 70_000), None),
        ] {
            assert_eq!(
                normalize_persistent_keepalive_range(input.0, input.1),
                expected,
                "{:?}",
                input
            );
        }
    }

    /// The draw reaches both inclusive ends, rejects the biased tail rather
    /// than folding it in with a modulo, and cannot overflow at the 65535
    /// cap.
    #[test]
    fn persistent_keepalive_draws_are_inclusive_and_unbiased() {
        struct Script(std::collections::VecDeque<u64>);
        impl rand_core::RngCore for Script {
            fn next_u32(&mut self) -> u32 {
                self.next_u64() as u32
            }
            fn next_u64(&mut self) -> u64 {
                self.0.pop_front().expect("script exhausted")
            }
            fn fill_bytes(&mut self, _: &mut [u8]) {
                unreachable!()
            }
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
                unreachable!()
            }
        }
        let draw = |lo, hi, script: &[u64]| {
            let mut rng = Script(script.iter().copied().collect());
            let v = amnezia::random_usize_inclusive(lo, hi, &mut rng);
            assert!(rng.0.is_empty(), "draws left over");
            v
        };
        assert_eq!(draw(25, 35, &[0]), 25);
        assert_eq!(draw(25, 35, &[10]), 35);
        assert_eq!(draw(25, 35, &[11]), 25);
        // The last full block ends at u64::MAX - u64::MAX % 11; above it a
        // modulo would favour the low values, so it draws again.
        let threshold = u64::MAX - (u64::MAX % 11);
        assert_eq!(
            draw(25, 35, &[threshold - 1]),
            25 + ((threshold - 1) % 11) as usize
        );
        assert_eq!(draw(25, 35, &[threshold, u64::MAX, 7]), 32);
        assert_eq!(draw(1, 65_535, &[0]), 1);
        assert_eq!(draw(1, 65_535, &[65_534]), 65_535);
        assert_eq!(draw(65_534, 65_535, &[1]), 65_535);
    }

    /// Seconds-resolution polling: tick `tun` once a second and return the
    /// second at which it first emits a keepalive, failing on anything else
    /// or if none comes within `limit` seconds.
    #[cfg(feature = "mock-instant")]
    fn seconds_to_keepalive(tun: &mut Tunn, limit: u64) -> u64 {
        for second in 1..=limit {
            advance(Duration::from_secs(1));
            match poll_kind(tun) {
                None => {}
                Some("keepalive") => return second,
                other => panic!("unexpected {:?} at {} s", other, second),
            }
        }
        panic!("no keepalive within {} s", limit);
    }

    /// A `25-35` range waits a fresh draw after each rearm, and only then:
    /// scripted draws of 35, 25 and an interior 30 each set the next
    /// deadline exactly, and the polls in between draw nothing. A fixed-low
    /// implementation (always 25) fails at the 35-second draw.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_ranged_persistent_keepalive_waits_each_rearms_draw() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        advance(Duration::from_secs(1));
        assert_eq!(poll_kind(&mut my_tun), None);
        my_tun
            .timers
            .persistent_keepalive_script
            .extend([31, 35, 25, 30, 27]);
        assert!(my_tun.set_persistent_keepalive_range(25, 35));
        assert_eq!(my_tun.persistent_keepalive_range(), Some((25, 35)));
        assert_eq!(
            my_tun.persistent_keepalive(),
            Some(25),
            "the low bound, not a draw"
        );
        assert_eq!(
            my_tun.timers.persistent_keepalive_draws, 1,
            "the update draws once"
        );
        // Turning it on owes one at once; sending it rearms with the next draw.
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"));
        assert_eq!(my_tun.timers.persistent_keepalive_draws, 2);
        assert_eq!(
            my_tun.persistent_keepalive_interval(),
            Duration::from_secs(35)
        );

        for expected in [35, 25, 30] {
            let draws = my_tun.timers.persistent_keepalive_draws;
            assert_eq!(seconds_to_keepalive(&mut my_tun, 40), expected);
            assert_eq!(
                my_tun.timers.persistent_keepalive_draws,
                draws + 1,
                "polling draws nothing; the sent keepalive draws once"
            );
            // The getters still report the configuration.
            assert_eq!(my_tun.persistent_keepalive_range(), Some((25, 35)));
        }
    }

    /// Both directions of authenticated traffic rearm with a draw: a received
    /// keepalive, then sent data. A datagram that fails authentication draws
    /// nothing and moves nothing.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn either_direction_rearms_a_ranged_keepalive_with_a_draw() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        my_tun
            .timers
            .persistent_keepalive_script
            .extend([30, 30, 33, 28]);
        assert!(my_tun.set_persistent_keepalive_range(25, 35));
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"));

        // Received: their keepalive at +10 s draws 33.
        advance(Duration::from_secs(10));
        deliver(&mut their_tun, &mut my_tun, &[]);
        assert_eq!(my_tun.timers.persistent_keepalive_draws, 3);
        assert_eq!(
            my_tun.persistent_keepalive_interval(),
            Duration::from_secs(33)
        );

        // A forged datagram does not rearm or draw.
        advance(Duration::from_secs(10));
        let mut forged = unwrap_network_packet(their_tun.encapsulate(&[], &mut [0u8; 2048]));
        let last = forged.len() - 1;
        forged[last] ^= 1;
        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            my_tun.decapsulate(None, &forged, &mut dst),
            TunnResult::Err(_)
        ));
        assert_eq!(my_tun.timers.persistent_keepalive_draws, 3);
        assert_eq!(
            seconds_to_keepalive(&mut my_tun, 40),
            23,
            "33 s after the receive"
        );

        // Sent: data draws (the keepalive above drew too). Polled first, so
        // the send is stamped with the current time.
        let draws = my_tun.timers.persistent_keepalive_draws;
        my_tun.timers.persistent_keepalive_script.clear();
        my_tun.timers.persistent_keepalive_script.extend([28, 31]);
        advance(Duration::from_secs(5));
        assert_eq!(poll_kind(&mut my_tun), None);
        let data = unwrap_network_packet(my_tun.encapsulate(&create_ipv4_udp_packet(), &mut dst));
        assert_eq!(my_tun.timers.persistent_keepalive_draws, draws + 1);
        assert_eq!(
            my_tun.persistent_keepalive_interval(),
            Duration::from_secs(28)
        );
        // Answered a second later, which rearms it again with the next draw.
        // Their side polls first too, so its receive is stamped now.
        assert_eq!(poll_kind(&mut their_tun), None);
        let (_, to_their, failed) = settle(&mut my_tun, &mut their_tun, data);
        assert_eq!((to_their.len(), failed), (1, 0));
        advance(Duration::from_secs(1));
        deliver(&mut their_tun, &mut my_tun, &[]);
        assert_eq!(my_tun.timers.persistent_keepalive_draws, draws + 2);
        assert_eq!(seconds_to_keepalive(&mut my_tun, 40), 31);
    }

    /// Disabled, scalar and range configurations in every transition: the
    /// first enablement owes a keepalive, a scalar replaces a range (and draws
    /// nothing), an identical update neither draws nor moves the deadline,
    /// off sends nothing, and an inverted range is refused with the whole
    /// prior timer state intact. Sessions and queued packets survive all of
    /// it.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn persistent_keepalive_range_transitions_keep_state() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        let session = my_tun.current;
        assert!(my_tun.sessions[session % N_SESSIONS].is_some());

        // Scalar on, then a range: the scalar was the activation.
        my_tun.set_persistent_keepalive(Some(25));
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"));
        my_tun.timers.persistent_keepalive_script.extend([34, 34]);
        assert!(my_tun.set_persistent_keepalive_range(25, 35));
        assert_eq!(
            poll_kind(&mut my_tun),
            None,
            "a change while on owes nothing"
        );
        assert_eq!(
            my_tun.persistent_keepalive_interval(),
            Duration::from_secs(34)
        );

        // An identical update: no draw, deadline unmoved.
        advance(Duration::from_secs(20));
        assert_eq!(poll_kind(&mut my_tun), None);
        let draws = my_tun.timers.persistent_keepalive_draws;
        assert!(my_tun.set_persistent_keepalive_range(25, 35));
        assert_eq!(my_tun.timers.persistent_keepalive_draws, draws);
        assert_eq!(
            seconds_to_keepalive(&mut my_tun, 20),
            14,
            "34 s after the last send"
        );

        // An inverted range is refused and changes nothing.
        let before = (
            my_tun.persistent_keepalive_range(),
            my_tun.persistent_keepalive_interval(),
            my_tun.timers.persistent_keepalive_state(),
            my_tun.timers.persistent_keepalive_draws,
        );
        assert!(!my_tun.set_persistent_keepalive_range(35, 25));
        assert!(!my_tun.set_persistent_keepalive_range(80_000, 70_000));
        let after = (
            my_tun.persistent_keepalive_range(),
            my_tun.persistent_keepalive_interval(),
            my_tun.timers.persistent_keepalive_state(),
            my_tun.timers.persistent_keepalive_draws,
        );
        assert_eq!(before, after);

        // A scalar replaces the range, drawing nothing.
        let draws = my_tun.timers.persistent_keepalive_draws;
        my_tun.set_persistent_keepalive(Some(30));
        assert_eq!(my_tun.persistent_keepalive_range(), Some((30, 30)));
        assert_eq!(my_tun.timers.persistent_keepalive_draws, draws);
        assert_eq!(seconds_to_keepalive(&mut my_tun, 40), 30);
        assert_eq!(
            my_tun.timers.persistent_keepalive_draws, draws,
            "a fixed interval"
        );

        // Off: nothing is sent, and the range getter says so.
        assert!(my_tun.set_persistent_keepalive_range(0, 0));
        assert_eq!(my_tun.persistent_keepalive_range(), None);
        assert_eq!(my_tun.persistent_keepalive(), None);
        for _ in 0..100 {
            advance(Duration::from_secs(1));
            assert_eq!(poll_kind(&mut my_tun), None);
        }
        // Back on as `0-30`: 1..=30, owed at once.
        my_tun.timers.persistent_keepalive_script.extend([1, 1]);
        assert!(my_tun.set_persistent_keepalive_range(0, 30));
        assert_eq!(my_tun.persistent_keepalive_range(), Some((1, 30)));
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"));
        assert_eq!(seconds_to_keepalive(&mut my_tun, 5), 1);

        assert_eq!(my_tun.current, session, "no rekey");
        assert!(
            my_tun.sessions[session % N_SESSIONS].is_some(),
            "session kept"
        );

        // Queued packets survive a range update on a tunnel without a session.
        let (mut fresh, _) = create_two_tuns();
        let mut dst = vec![0u8; 2048];
        unwrap_network_packet(fresh.encapsulate(&create_ipv4_udp_packet(), &mut dst));
        let queued = fresh.packet_queue.len();
        assert_eq!(queued, 1);
        assert!(fresh.set_persistent_keepalive_range(25, 35));
        assert!(!fresh.set_persistent_keepalive_range(9, 1));
        assert_eq!(fresh.packet_queue.len(), queued);
    }

    /// The owed keepalive of a range turned on without a session starts the
    /// handshake, as a scalar does; and a keepalive the budget refuses gives
    /// back the draw it was due under, so the next tick with room sends it at
    /// once rather than one interval later.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn a_ranged_keepalive_keeps_its_demand_through_refusals() {
        let (mut fresh, _) = create_two_tuns();
        assert!(fresh.set_persistent_keepalive_range(25, 35));
        assert_eq!(poll_kind(&mut fresh), Some("initiation"));

        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        my_tun
            .timers
            .persistent_keepalive_script
            .extend([33, 29, 26]);
        assert!(my_tun.set_persistent_keepalive_range(25, 35));
        let tight = budget::OutputBudget {
            transport: 1,
            ..budget::OutputBudget::UNBOUNDED
        };
        let mut dst = vec![0u8; 2048];
        let before = (
            my_tun.timers.persistent_keepalive_state(),
            my_tun.persistent_keepalive_interval(),
        );
        assert!(matches!(
            my_tun.update_timers_with_budget(&mut dst, tight),
            TunnResult::Err(WireGuardError::OutputBudgetExceeded)
        ));
        assert_eq!(
            (
                my_tun.timers.persistent_keepalive_state(),
                my_tun.persistent_keepalive_interval()
            ),
            before,
            "the refusal gives back what it took"
        );
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"), "still owed");
        assert_eq!(seconds_to_keepalive(&mut my_tun, 40), 29);

        // A deadline refused later keeps its draw too, and is sent at the
        // next tick with room.
        for _ in 0..25 {
            advance(Duration::from_secs(1));
            assert_eq!(poll_kind(&mut my_tun), None);
        }
        advance(Duration::from_secs(1));
        let draws = my_tun.timers.persistent_keepalive_draws;
        let before = my_tun.timers.persistent_keepalive_state();
        assert!(matches!(
            my_tun.update_timers_with_budget(&mut dst, tight),
            TunnResult::Err(WireGuardError::OutputBudgetExceeded)
        ));
        assert_eq!(
            my_tun.persistent_keepalive_interval(),
            Duration::from_secs(26)
        );
        assert_eq!(my_tun.timers.persistent_keepalive_state(), before);
        assert_eq!(my_tun.timers.persistent_keepalive_draws, draws);
        assert_eq!(poll_kind(&mut my_tun), Some("keepalive"));
        assert_eq!(my_tun.timers.persistent_keepalive_draws, draws + 1);
    }
}
