// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! R3 E control: contract vectors, real encrypted exchanges, negative cases and
//! a deterministic trusted owner driving the unchanged Task 1 controller.
//!
//! Raw-parser checks call [`parse`]/[`encode_plaintext`] only and are labelled
//! as such. Every evidence-bearing check passes real AEAD datagrams through
//! [`Tunn::pmtu_read`]; no test constructs `VerifiedAck` or
//! `CapabilityConfirmed` to make a codec check pass -- the only constructions
//! below are *expected values* compared against what the library produced.
//! Time is injected; no test sleeps or depends on the wall clock, so every test
//! runs under both feature configurations.

use super::amnezia::{AmneziaConfig, AmneziaImitationProtocol as P};
use super::budget::OutputBudget;
use super::handshake::ObfuscationRanges;
use super::inbound::fixtures;
use super::pmtu_control::*;
use super::rate_limiter::RateLimiter;
use super::session::{Session, REJECT_AFTER_MESSAGES};
use super::timers::TimerName;
use super::{Tunn, TunnResult, N_SESSIONS};
use crate::pmtu::*;
use crate::x25519;
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use rand_core::OsRng;
use std::collections::VecDeque;
use std::convert::TryInto;
use std::sync::Arc;
use std::time::Duration;

// ---------------------------------------------------------------------------
// Fixed test-only inputs. Never production keys or nonces.

/// A -> B and B -> A transport keys of the injected session pair.
const K_AB: [u8; 32] = [0x41; 32];
const K_BA: [u8; 32] = [0x42; 32];
/// Local indices; their ring slots are 1 and 2.
const IDX_A: u32 = 0x0a0a_0a01;
const IDX_B: u32 = 0x0b0b_0b02;

/// R3 section 11: origin nonce 01..10, receiver nonce 11..20.
const ORIGIN: [u8; 16] = seq16(0x01);
const RECEIVER: [u8; 16] = seq16(0x11);

const fn seq16(first: u8) -> [u8; 16] {
    let mut n = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        n[i] = first + i as u8;
        i += 1;
    }
    n
}

fn u(value: u32) -> UdpPayloadBytes {
    UdpPayloadBytes::new(value).unwrap()
}
fn at(ms: u64) -> MonotonicMillis {
    MonotonicMillis(ms)
}
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn le64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// R3 section 11 `H(kind,L,seq,U,observed,mask,selected,rx)`, written field by
/// field at the section 4 offsets -- independently of the production encoder.
#[allow(clippy::too_many_arguments)]
fn h(
    kind: u8,
    len: u32,
    seq: u64,
    u: u32,
    observed: u32,
    mask: u32,
    selected: u16,
    rx: u32,
) -> Vec<u8> {
    let mut b = vec![0u8; len as usize];
    b[0..8].copy_from_slice(&[0xf9, 0x42, 0x54, 0x50, 0x4d, 0x54, 0x55, 0x44]);
    b[8] = 1;
    b[9] = kind;
    b[10..12].copy_from_slice(&104u16.to_le_bytes());
    b[12..16].copy_from_slice(&len.to_le_bytes());
    b[16..32].copy_from_slice(&ORIGIN);
    if kind != 1 {
        b[32..48].copy_from_slice(&RECEIVER);
    }
    b[48..56].copy_from_slice(&seq.to_le_bytes());
    b[56..64].copy_from_slice(&1u64.to_le_bytes());
    b[64..72].copy_from_slice(&2u64.to_le_bytes());
    b[72..80].copy_from_slice(&3u64.to_le_bytes());
    b[80..84].copy_from_slice(&u.to_le_bytes());
    b[84..88].copy_from_slice(&observed.to_le_bytes());
    b[88..92].copy_from_slice(&mask.to_le_bytes());
    b[92..94].copy_from_slice(&selected.to_le_bytes());
    b[96..100].copy_from_slice(&rx.to_le_bytes());
    b
}

/// The independent oracle: RustCrypto ChaCha20-Poly1305 with WireGuard's
/// nonce layout (four zero bytes, then the little-endian counter).
fn oracle_seal(key: &[u8; 32], counter: u64, plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    ChaCha20Poly1305::new(key.into())
        .encrypt(&nonce.into(), plaintext)
        .unwrap()
}
fn oracle_open(key: &[u8; 32], counter: u64, sealed: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    ChaCha20Poly1305::new(key.into())
        .decrypt(&nonce.into(), sealed)
        .expect("oracle authenticates")
}

/// The expected unmasked wire frame after an `s4` prefix: tag 4, the peer's
/// index, the counter, then the oracle ciphertext.
fn oracle_frame(key: &[u8; 32], peer_idx: u32, counter: u64, plaintext: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&4u32.to_le_bytes());
    f.extend_from_slice(&peer_idx.to_le_bytes());
    f.extend_from_slice(&counter.to_le_bytes());
    f.extend_from_slice(&oracle_seal(key, counter, plaintext));
    f
}

// Encryption-level goldens under the fixed keys and counters above: the
// whole C1/C2 datagrams (S4 = 0), and the P1/P2/A1 frames after their S4
// prefix (whose bytes are random). Each is also checked byte for byte
// against the independent oracle, so these pin the bytes, not only the
// round trip.
const C1_WIRE_SHA256: &str = "a33a7fc22a78c1080a077aa2ac7ddd43120401da753a9c6373337675f2ce1ab8";
const C2_WIRE_SHA256: &str = "b98b383561d7bd2287224a1b3e88952ea364319f6a96b847e90aa332fb61c3a4";
const P1_FRAME_SHA256: &str = "1b7c19cae876381bbfa901f901e6a813e664fb3a5bbee3a2463f98d51cd626a0";
const P2_FRAME_SHA256: &str = "444109198b0caaad7ad45bf46e1b2c76472515158dc2844c64396008ded08872";
const A1_FRAME_SHA256: &str = "75ec4ed6768946dae2343daf1d158c845e5b5fe08d4d52836c76c8237433f4f5";

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes))
}

// ---------------------------------------------------------------------------
// Tunnels, sessions and the trusted test owner.

fn tunnel_with(amnezia: AmneziaConfig, obf: ObfuscationRanges) -> Tunn {
    let secret = x25519::StaticSecret::random_from_rng(OsRng);
    let peer = x25519::PublicKey::from(&x25519::StaticSecret::random_from_rng(OsRng));
    Tunn::new_with_obfuscation(secret, peer, None, None, 7, None, obf, amnezia).unwrap()
}

/// Install a real transport session with fixed keys in `local`'s ring slot and
/// select it, the way a committed handshake would.
fn inject(
    t: &mut Tunn,
    local: u32,
    peer: u32,
    rx: [u8; 32],
    tx: [u8; 32],
    select: bool,
) -> Option<u64> {
    let slot = local as usize % N_SESSIONS;
    t.sessions[slot] = Some(Session::new(local, peer, rx, tx));
    t.meta.session_stored(slot);
    t.timers.session_timers[slot] = t.timers[TimerName::TimeCurrent];
    if select {
        t.current = local as usize;
    }
    t.meta.unique_slot_serial(slot)
}

fn pair_with(amnezia: AmneziaConfig, obf: ObfuscationRanges) -> (Tunn, Tunn) {
    let mut a = tunnel_with(amnezia.clone(), obf);
    let mut b = tunnel_with(amnezia, obf);
    assert_eq!(inject(&mut a, IDX_A, IDX_B, K_BA, K_AB, true), Some(1));
    assert_eq!(inject(&mut b, IDX_B, IDX_A, K_AB, K_BA, true), Some(1));
    (a, b)
}

fn s4_of(t: &Tunn) -> u32 {
    t.amnezia.transport_junk_size() as u32
}

/// The counter a transport frame carries, read straight off the wire.
fn counter_of(t: &Tunn, wire: &[u8]) -> u64 {
    le64(wire, s4_of(t) as usize + 8)
}

/// Deterministic test entropy: scripted nonces, then a counter fill.
#[derive(Default)]
struct Script {
    nonces: VecDeque<[u8; 16]>,
    issued: Vec<[u8; 16]>,
    next: u8,
    fail: bool,
}
impl ControlEntropy for Script {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), EntropyFailure> {
        if self.fail {
            return Err(EntropyFailure);
        }
        match self.nonces.pop_front() {
            Some(n) => dest.copy_from_slice(&n[..dest.len()]),
            None => {
                self.next = self.next.wrapping_add(1).max(0x80);
                dest.fill(self.next);
            }
        }
        let mut n = [0u8; 16];
        n[..dest.len()].copy_from_slice(dest);
        self.issued.push(n);
        Ok(())
    }
}
impl Script {
    fn scripted(nonces: &[[u8; 16]]) -> Self {
        Self {
            nonces: nonces.iter().copied().collect(),
            ..Self::default()
        }
    }
    fn last(&self) -> [u8; 16] {
        *self.issued.last().expect("a nonce was issued")
    }
}

fn control(path: u64, profile: u64) -> ControlConfig {
    ControlConfig {
        enabled: true,
        peer: 1,
        path,
        profile,
        supported_versions: SUPPORTED_V1,
        receive_max_u: 1472,
        local_max_u: 1472,
        response_cap_u: 1472,
        family_floor_u: 548,
    }
}
fn limits() -> Limits {
    Limits::new(1472, 1472, 1472).unwrap()
}
fn wide() -> Limits {
    Limits::new(MAX_U, MAX_U, MAX_U).unwrap()
}

#[derive(Debug)]
enum Res {
    Done,
    Network(Vec<u8>),
    Tunnel(Vec<u8>),
    Err(String),
}
impl From<TunnResult<'_>> for Res {
    fn from(r: TunnResult<'_>) -> Self {
        match r {
            TunnResult::Done => Res::Done,
            TunnResult::WriteToNetwork(b) => Res::Network(b.to_vec()),
            TunnResult::WriteToTunnelV4(b, _) | TunnResult::WriteToTunnelV6(b, _) => {
                Res::Tunnel(b.to_vec())
            }
            TunnResult::Err(e) => Res::Err(format!("{:?}", e)),
        }
    }
}
impl Res {
    fn err(&self) -> &str {
        match self {
            Res::Err(e) => e,
            other => panic!("expected an error, got {:?}", other),
        }
    }
}

/// One endpoint as its trusted owner holds it.
struct End {
    tun: Tunn,
    ctx: PmtuControl,
    entropy: Script,
    shared: SharedAdmission,
    limits: Limits,
}

impl End {
    fn new(tun: Tunn, config: ControlConfig) -> Self {
        Self {
            tun,
            ctx: PmtuControl::new(config).unwrap(),
            entropy: Script::default(),
            shared: SharedAdmission::new(),
            limits: limits(),
        }
    }

    fn ingress(&self, len: usize, now: u64) -> Ingress {
        Ingress {
            original_u: len as u32,
            truncated: false,
            retired: false,
            candidate_path: self.ctx.path(),
            source: None,
            limits: self.limits,
            now: at(now),
            candidate: None,
        }
    }

    fn read(&mut self, wire: &[u8], now: u64) -> (Res, ReadReport) {
        let ingress = self.ingress(wire.len(), now);
        self.read_with(wire, ingress)
    }

    fn read_with(&mut self, wire: &[u8], ingress: Ingress) -> (Res, ReadReport) {
        let mut dst = vec![0u8; MAX_U as usize];
        let (r, report) =
            self.tun
                .pmtu_read(&mut self.ctx, &mut self.entropy, ingress, wire, &mut dst);
        (r.into(), report)
    }

    fn encode(
        &mut self,
        r: &ProbeRequest,
        emitted: u64,
        now: u64,
    ) -> Result<(Vec<u8>, Event), Refusal> {
        let limits = self.limits;
        self.encode_with(r, emitted, now, limits, MAX_U as usize, None)
    }

    fn encode_with(
        &mut self,
        r: &ProbeRequest,
        emitted: u64,
        now: u64,
        limits: Limits,
        dst_len: usize,
        shared: Option<&mut SharedAdmission>,
    ) -> Result<(Vec<u8>, Event), Refusal> {
        let mut dst = vec![0u8; dst_len];
        let input = EncodeInput {
            request: r,
            emitted_at: at(emitted),
            srtt_ms: None,
            limits,
            now: at(now),
        };
        let shared = match shared {
            Some(s) => s,
            None => &mut self.shared,
        };
        self.tun
            .pmtu_encode(&mut self.ctx, shared, input, &mut dst)
            .map(|e| (e.bytes.to_vec(), e.serialized()))
    }

    /// Encode and report a full Sent at `now`.
    fn send(&mut self, r: &ProbeRequest, now: u64) -> Vec<u8> {
        let (wire, _) = self.encode(r, now, now).expect("encode");
        assert!(self.ctx.initiated_completion(
            r.handle,
            Completion::Sent {
                bytes: wire.len() as u32,
                accepted_at: at(now)
            },
            at(now)
        ));
        wire
    }

    fn poll(&mut self, now: u64) -> Result<(SendHandle, Kind, Vec<u8>), Refusal> {
        let limits = self.limits;
        self.poll_with(now, limits, None)
    }

    fn poll_with(
        &mut self,
        now: u64,
        limits: Limits,
        shared: Option<&mut SharedAdmission>,
    ) -> Result<(SendHandle, Kind, Vec<u8>), Refusal> {
        let mut dst = vec![0u8; MAX_U as usize];
        let shared = match shared {
            Some(s) => s,
            None => &mut self.shared,
        };
        self.tun
            .pmtu_poll(&mut self.ctx, shared, limits, at(now), &mut dst)
            .map(|o| (o.handle, o.kind, o.bytes.to_vec()))
    }

    /// Serialize the queued response and complete it as sent.
    fn respond(&mut self, now: u64) -> Vec<u8> {
        let (handle, _, wire) = self.poll(now).expect("a queued response");
        assert!(self.ctx.response_completion(
            handle,
            Completion::Sent {
                bytes: wire.len() as u32,
                accepted_at: at(now)
            },
            at(now)
        ));
        wire
    }
}

fn binding(session: u64) -> Binding {
    Binding {
        peer: 1,
        path: 2,
        session,
        profile: 3,
        evidence: 1,
    }
}

/// A hand-built CAP_REQ request, as a controller would emit it at `emitted`.
fn cap_request(seq: u64, s4: u32, session: u64, emitted: u64) -> ProbeRequest {
    ProbeRequest {
        kind: RequestKind::Capability,
        id: ProbeId {
            epoch_nonce: ORIGIN,
            sequence: seq,
        },
        binding: binding(session),
        handle: SendHandle(seq),
        target: u(160 + s4),
        receiver_nonce: [0; 16],
        local_deadline: at(emitted + 16000),
    }
}

fn probe_request(
    seq: u64,
    target: u32,
    receiver: [u8; 16],
    session: u64,
    emitted: u64,
) -> ProbeRequest {
    ProbeRequest {
        kind: RequestKind::Probe,
        id: ProbeId {
            epoch_nonce: ORIGIN,
            sequence: seq,
        },
        binding: binding(session),
        handle: SendHandle(seq),
        target: u(target),
        receiver_nonce: receiver,
        local_deadline: at(emitted + 16000),
    }
}

/// Two endpoints on one injected session pair, at the R3 fixture path 2 and
/// profile 3, with B's first challenge the R3 receiver nonce.
fn ends(amnezia: AmneziaConfig) -> (End, End) {
    ends_obf(amnezia, ObfuscationRanges::default())
}
fn ends_obf(amnezia: AmneziaConfig, obf: ObfuscationRanges) -> (End, End) {
    let (a, b) = pair_with(amnezia, obf);
    let a = End::new(a, control(2, 3));
    let mut b = End::new(b, control(2, 3));
    b.entropy = Script::scripted(&[RECEIVER]);
    (a, b)
}

/// A -> B capability exchange at `now` with request `seq`; returns B's challenge.
fn negotiate(a: &mut End, b: &mut End, seq: u64, now: u64) -> [u8; 16] {
    negotiate_on(a, b, seq, 1, now)
}

/// [`negotiate`] on the session pair with serial `session`.
fn negotiate_on(a: &mut End, b: &mut End, seq: u64, session: u64, now: u64) -> [u8; 16] {
    let s4 = s4_of(&a.tun);
    let r = cap_request(seq, s4, session, now);
    let wire = a.send(&r, now);
    let (res, report) = b.read(&wire, now);
    assert!(matches!(res, Res::Done), "{:?}", res);
    assert_eq!(report.control, Some(Disposition::Responded));
    let ack = b.respond(now);
    let (_, report) = a.read(&ack, now);
    assert_eq!(report.control, Some(Disposition::Evidence));
    assert!(matches!(
        report.evidence,
        Some(ControlEvidence::Capability(_))
    ));
    b.entropy.last()
}

/// A probe exchange after [`negotiate`]: returns (probe wire, ACK wire, report).
fn probe_exchange(
    a: &mut End,
    b: &mut End,
    seq: u64,
    target: u32,
    rx: [u8; 16],
    now: u64,
) -> (Vec<u8>, Vec<u8>, ReadReport) {
    let r = probe_request(seq, target, rx, 1, now);
    let wire = a.send(&r, now);
    assert_eq!(wire.len(), target as usize);
    let (res, report) = b.read(&wire, now);
    assert!(matches!(res, Res::Done), "{:?}", res);
    assert_eq!(report.control, Some(Disposition::Responded));
    let ack = b.respond(now);
    let (_, report) = a.read(&ack, now);
    (wire, ack, report)
}

fn expected_ack(r: &ProbeRequest, arrived: u64, observed: u32) -> ControlEvidence {
    ControlEvidence::Ack(VerifiedAck::new(
        Receipt {
            id: r.id,
            binding: r.binding,
            handle: r.handle,
            arrived_at: at(arrived),
        },
        u(observed),
        r.receiver_nonce,
    ))
}

// ---------------------------------------------------------------------------
// The controller-driven owner.

/// Controller profile-1 configuration for an E direction under `s4`.
fn ctl_config(policy: Policy, s4: u32) -> Config {
    Config {
        policy,
        fallback: Some(u(1200)),
        mandatory_control: u(160 + s4),
        capability_request: u(160 + s4),
        ..Config::default()
    }
}

/// A's outbound controller, moved to the R3 fixture path 2 / profile 3 with
/// the fixture epoch nonce, then given A's session. Returns the CAP request.
fn fixture_controller(policy: Policy, s4: u32, session: u64) -> (Controller, ProbeRequest) {
    let cfg = ctl_config(policy, s4);
    let mut c = Controller::new(cfg, [0xee; 16]).unwrap();
    let a = c.on_event(
        at(0),
        Event::PathChanged {
            path: 2,
            config: cfg,
            epoch_nonce: [0xdd; 16],
        },
    );
    assert_eq!(a.error, None);
    let a = c.on_event(
        at(0),
        Event::ProfileChanged {
            profile: 3,
            config: cfg,
            epoch_nonce: ORIGIN,
        },
    );
    assert_eq!(a.error, None);
    let a = c.on_event(
        at(0),
        Event::SessionChanged {
            session: Some(session),
            epoch_nonce: [0xcc; 16],
        },
    );
    (c, a.probe.expect("capability request"))
}

fn sent_event(r: &ProbeRequest, accepted: u64) -> Event {
    Event::Sent {
        binding: r.binding,
        handle: r.handle,
        bytes: r.target.get(),
        accepted_at: at(accepted),
    }
}

/// Owner step: encode, report Serialized and Sent to both the controller and
/// the context, and return the wire.
fn owner_send(a: &mut End, c: &mut Controller, r: &ProbeRequest, now: u64) -> Vec<u8> {
    let (wire, serialized) = a.encode(r, now, now).expect("encode");
    assert_eq!(c.on_event(at(now), serialized).error, None);
    assert_eq!(c.on_event(at(now), sent_event(r, now)).error, None);
    assert!(a.ctx.initiated_completion(
        r.handle,
        Completion::Sent {
            bytes: wire.len() as u32,
            accepted_at: at(now)
        },
        at(now)
    ));
    wire
}

/// Feed one A read's evidence to the controller.
fn owner_evidence(c: &mut Controller, report: &ReadReport, now: u64) -> Actions {
    let e = report.evidence.expect("library-verified evidence");
    c.on_event(at(now), e.event())
}

// ===========================================================================
// Contract vectors.

#[test]
fn r3_capability_vectors() {
    // Raw codec, against the independent field writer.
    let c1 = h(1, 128, 1, 0, 0, 1, 0, 1472);
    let c2 = h(2, 104, 1, 0, 0, 1, 1, 1472);
    let c3 = h(2, 104, 1, 0, 0, 2, 0, 1472);
    for (name, bytes) in [("C1", &c1), ("C2", &c2), ("C3", &c3)] {
        let header = parse(bytes).unwrap_or_else(|e| panic!("{}: {:?}", name, e));
        let mut out = vec![0xaa; bytes.len()];
        assert_eq!(
            encode_plaintext(&header, &mut out),
            Ok(bytes.len()),
            "{}",
            name
        );
        assert_eq!(&out, bytes, "{}", name);
        assert_eq!(header.origin_nonce, ORIGIN, "{}", name);
        assert_eq!(
            (
                header.origin_session,
                header.origin_path,
                header.origin_profile
            ),
            (1, 2, 3)
        );
        assert_eq!(
            header.requested_u, 0,
            "{}: a capability carries no size",
            name
        );
    }
    assert_eq!(
        &c1[104..],
        &[0u8; 24],
        "C1 filler is 24 authenticated zeros"
    );

    // Encrypted: the controller emits CAP_REQ; A serializes C1, B answers C2.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let (mut c, cap) = fixture_controller(Policy::Required, 0, 1);
    assert_eq!(cap.target, u(160), "C1 full U is 160");
    let wire = owner_send(&mut a, &mut c, &cap, 0);
    assert_eq!(wire.len(), 160);
    assert_eq!(
        wire,
        oracle_frame(&K_AB, IDX_B, 0, &c1),
        "C1 golden ciphertext"
    );
    assert_eq!(
        oracle_open(&K_AB, 0, &wire[16..]),
        c1,
        "C1 independently decrypted"
    );
    assert_eq!(sha256_hex(&wire), C1_WIRE_SHA256);

    let (_, report) = b.read(&wire, 10);
    assert_eq!(
        report.accepted,
        Some(super::AuthenticatedPacketKind::Transport)
    );
    assert_eq!(report.control, Some(Disposition::Responded));
    assert_eq!(report.evidence, None, "a request is never evidence");
    let ack = b.respond(10);
    assert_eq!(ack.len(), 136, "C2 full U is 136");
    assert_eq!(
        ack,
        oracle_frame(&K_BA, IDX_A, 0, &c2),
        "C2 golden ciphertext"
    );
    assert_eq!(sha256_hex(&ack), C2_WIRE_SHA256);

    let (_, report) = a.read(&ack, 20);
    let expected = ControlEvidence::Capability(CapabilityConfirmed::new(
        Receipt {
            id: cap.id,
            binding: cap.binding,
            handle: cap.handle,
            arrived_at: at(20),
        },
        RECEIVER,
        1,
        u(1472),
    ));
    assert_eq!(report.evidence, Some(expected));
    owner_evidence(&mut c, &report, 20);
    let s = c.status();
    assert_eq!(s.capability, CapabilityOutcome::Confirmed);
    assert_eq!(s.confirmed, None, "a capability never confirms a size");
    assert_eq!(s.observed, None);

    // C3: a responder offering only protocol 2 answers selected 0. This build
    // implements protocol 1 only and never offers 2, so that responder is an
    // external peer: it opens the C1 request and answers the C3 plaintext,
    // sealed on B's genuine session through the production exact-size path.
    let (mut a, b) = ends(AmneziaConfig::default());
    let mut external = b.tun;
    let (mut c, cap) = fixture_controller(Policy::Preferred, 0, 1);
    let wire = owner_send(&mut a, &mut c, &cap, 0);
    assert_eq!(oracle_open(&K_AB, 0, &wire[16..]), c1);
    let ack = external.pmtu_seal_raw(&c3);
    assert_eq!(
        ack,
        oracle_frame(&K_BA, IDX_A, 0, &c3),
        "C3 golden ciphertext"
    );
    let (_, report) = a.read(&ack, 20);
    let expected = ControlEvidence::Capability(CapabilityConfirmed::new(
        Receipt {
            id: cap.id,
            binding: cap.binding,
            handle: cap.handle,
            arrived_at: at(20),
        },
        RECEIVER,
        0,
        u(1472),
    ));
    assert_eq!(
        report.evidence,
        Some(expected),
        "authenticated no-common-version"
    );
    owner_evidence(&mut c, &report, 20);
    assert_eq!(c.status().capability, CapabilityOutcome::UnsupportedVersion);
    assert_eq!(c.status().reason, Reason::UnsupportedVersion);
    assert_eq!(c.status().confirmed, None);
    // No outbound negotiation: a PROBE is refused before any nonce.
    let p = probe_request(2, 1200, RECEIVER, 1, 1000);
    assert_eq!(
        a.encode(&p, 1000, 1000).unwrap_err(),
        Refusal::NotNegotiated
    );
}

#[test]
fn r3_probe_ack_vectors() {
    let p1 = {
        let mut b = h(3, 1168, 2, 1200, 0, 0, 1, 0);
        assert_eq!(b.len(), 104 + 1064);
        b.truncate(1168);
        b
    };
    let p2 = h(3, 1104, 2, 1200, 0, 0, 1, 0);
    let a1 = h(4, 104, 2, 1200, 1200, 0, 1, 0);
    assert_eq!(parse(&p1).unwrap().requested_u, 1200);
    assert_eq!(parse(&p2).unwrap().plaintext_len, 1104);
    assert_eq!(parse(&a1).unwrap().observed_u, 1200);

    for (s4, probe_plain, name) in [(0u32, &p1, "P1"), (64, &p2, "P2")] {
        let (mut a, mut b) = ends(AmneziaConfig::new(0, 0, 0, s4 as u16));
        let (mut c, cap) = fixture_controller(Policy::Required, s4, 1);
        let wire = owner_send(&mut a, &mut c, &cap, 0);
        b.read(&wire, 10);
        let ack = b.respond(10);
        let (_, report) = a.read(&ack, 20);
        owner_evidence(&mut c, &report, 20);
        // The base probe comes from the unchanged controller after its pacing.
        let probe = c.on_event(at(1000), Event::Tick).probe.expect("base probe");
        assert_eq!(probe.kind, RequestKind::Probe);
        assert_eq!(probe.target, u(1200));
        assert_eq!(probe.id.sequence, 2);
        assert_eq!(probe.receiver_nonce, RECEIVER);

        let (wire, serialized) = a.encode(&probe, 1000, 1000).unwrap();
        assert_eq!(
            wire.len(),
            1200,
            "{}: U=1200 exactly, S4 counted once",
            name
        );
        let frame = &wire[s4 as usize..];
        assert_eq!(
            frame,
            &oracle_frame(&K_AB, IDX_B, 1, probe_plain)[..],
            "{} golden",
            name
        );
        assert_eq!(oracle_open(&K_AB, 1, &frame[16..]), *probe_plain);
        let golden = if s4 == 0 {
            P1_FRAME_SHA256
        } else {
            P2_FRAME_SHA256
        };
        assert_eq!(sha256_hex(frame), golden, "{}", name);
        assert_eq!(c.on_event(at(1000), serialized).error, None);

        // B acknowledges before A's Sent completes.
        let (_, report) = b.read(&wire, 1010);
        assert_eq!(report.control, Some(Disposition::Responded));
        assert!(b.ctx.inbound_ready(), "inbound base observation only");
        let ack = b.respond(1010);
        if s4 == 64 {
            assert_eq!(ack.len(), 200, "A1 full U is 200");
            assert_eq!(
                &ack[64..],
                &oracle_frame(&K_BA, IDX_A, 1, &a1)[..],
                "A1 golden"
            );
            assert_eq!(sha256_hex(&ack[64..]), A1_FRAME_SHA256);
        } else {
            assert_eq!(ack.len(), 136);
        }
        let (_, report) = a.read(&ack, 1020);
        assert_eq!(report.evidence, Some(expected_ack(&probe, 1020, 1200)));
        owner_evidence(&mut c, &report, 1020);
        assert_eq!(
            c.status().confirmed,
            None,
            "{}: ACK before Sent is held",
            name
        );
        assert!(
            a.ctx.initiated_completion(
                probe.handle,
                Completion::Sent {
                    bytes: 1200,
                    accepted_at: at(1005)
                },
                at(1030)
            ),
            "{}: the delayed Sent completes the same request",
            name
        );
        assert_eq!(c.on_event(at(1030), sent_event(&probe, 1005)).error, None);
        assert_eq!(
            c.status().confirmed,
            Some(u(1200)),
            "{}: matching Sent releases it",
            name
        );
        assert_eq!(c.status().observed, Some(u(1200)));
    }
}

#[test]
fn exact_size_boundary_and_preflight() {
    // Raw arithmetic.
    assert_eq!(probe_plaintext_len(1200, 1064), Some(104));
    assert_eq!(probe_plaintext_len(1200, 1065), None);
    assert_eq!(probe_plaintext_len(1200, 0), Some(1168));
    assert_eq!(probe_plaintext_len(0, 0), None, "underflow");
    assert_eq!(probe_plaintext_len(31, 0), None);
    assert_eq!(
        probe_plaintext_len(u32::MAX, 0),
        None,
        "above the absolute ceiling"
    );
    assert_eq!(probe_plaintext_len(MAX_U, 0), Some(MAX_U - 32));
    assert_eq!(probe_plaintext_len(MAX_U + 1, 0), None);
    assert_eq!(probe_plaintext_len(MAX_U, u32::MAX), None);
    assert_eq!(control_u(u32::MAX, 0), None, "overflow");
    assert_eq!(control_u(128, 0), Some(160));
    assert_eq!(control_u(MAX_U - 31, 0), None);
    assert_eq!(Limits::new(0, 1, 1), None, "zero is never unbounded");
    assert_eq!(Limits::new(1, 0, 1), None);
    assert_eq!(Limits::new(1, 1, 0), None);
    assert_eq!(Limits::new(MAX_U + 1, 1, 1), None, "finite maximum");

    // S4 = 1064: CAP_REQ 1224, CAP_ACK 1200, PROBE 1200 => L = 104 exactly.
    let (mut a, mut b) = ends(AmneziaConfig::new(0, 0, 0, 1064));
    let rx = negotiate(&mut a, &mut b, 1, 0);
    let p = probe_request(2, 1200, rx, 1, 1000);
    // A short destination refuses first, consuming nothing.
    let short = a.encode_with(&p, 1000, 1000, limits(), 1199, None);
    assert_eq!(
        short.unwrap_err(),
        Refusal::DestinationTooSmall {
            required: 1200,
            allowed: 1199
        }
    );
    let (wire, _) = a.encode(&p, 1000, 1000).unwrap();
    assert_eq!(wire.len(), 1200);
    assert_eq!(counter_of(&a.tun, &wire), 1, "the refusal used no nonce");
    let (_, report) = b.read(&wire, 1000);
    assert_eq!(
        report.control,
        Some(Disposition::Responded),
        "L=104 fits exactly"
    );

    // S4 = 1065: the same target is unrepresentable, refused before the nonce.
    let (mut a, mut b) = ends(AmneziaConfig::new(0, 0, 0, 1065));
    let rx = negotiate(&mut a, &mut b, 1, 0);
    let p = probe_request(2, 1200, rx, 1, 1000);
    assert_eq!(a.encode(&p, 1000, 1000).unwrap_err(), Refusal::SizeMismatch);
    let p = probe_request(3, 1201, rx, 1, 2000);
    let (wire, _) = a.encode(&p, 2000, 2000).unwrap();
    assert_eq!(wire.len(), 1201);
    assert_eq!(
        counter_of(&a.tun, &wire),
        1,
        "nonce 1 was not claimed by the refusal"
    );

    // A finite ceiling below the target is a local refusal, nothing consumed.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let rx = negotiate(&mut a, &mut b, 1, 0);
    let small = Limits::new(1472, 1472, 1199).unwrap();
    let p = probe_request(2, 1200, rx, 1, 1000);
    assert_eq!(
        a.encode_with(&p, 1000, 1000, small, MAX_U as usize, None)
            .unwrap_err(),
        Refusal::ExceedsLimit {
            required: 1200,
            allowed: 1199
        }
    );
    // A CAP_REQ target that is not 160 + S4 is refused as a size mismatch.
    let mut bad = cap_request(9, 0, 1, 1000);
    bad.target = u(161);
    assert_eq!(
        a.encode(&bad, 1000, 1000).unwrap_err(),
        Refusal::SizeMismatch
    );
    let (wire, _) = a.encode(&p, 1000, 1000).unwrap();
    assert_eq!(counter_of(&a.tun, &wire), 1);
}

/// One AWG profile: its tunnels' amnezia and H ranges.
struct Profile {
    name: &'static str,
    amnezia: AmneziaConfig,
    obf: ObfuscationRanges,
}

fn ranges(h: [(u32, u32); 4]) -> ObfuscationRanges {
    ObfuscationRanges::new(
        h[0].0, h[0].1, h[1].0, h[1].1, h[2].0, h[2].1, h[3].0, h[3].1,
    )
    .unwrap()
}

fn profiles() -> Vec<Profile> {
    let key = [0x5a; 32];
    let fixed = ranges([
        (0x1111, 0x1111),
        (0x2222, 0x2222),
        (0x3333, 0x3333),
        (0x4444, 0x4444),
    ]);
    let wide_h = ranges([(100, 199), (200, 299), (300, 399), (400, 499)]);
    let mut v = vec![
        Profile {
            name: "plain WG",
            amnezia: AmneziaConfig::default(),
            obf: ObfuscationRanges::default(),
        },
        Profile {
            name: "AWG1 S1-S4, Jc, fixed H",
            amnezia: AmneziaConfig::new(15, 20, 25, 30).with_pre_handshake_junk(3, 40, 70, 0),
            obf: fixed,
        },
        Profile {
            name: "AWG2 H ranges",
            amnezia: AmneziaConfig::new(15, 20, 25, 30),
            obf: wide_h,
        },
        Profile {
            name: "AWG3 header protection",
            amnezia: AmneziaConfig::new(16, 20, 24, 28).with_header_protection(key),
            obf: wide_h,
        },
        Profile {
            name: "AWG3.1 trailers + padding",
            amnezia: AmneziaConfig::new(16, 20, 24, 28)
                .with_header_protection(key)
                .with_random_trailers(true)
                .with_content_padding_addition(8, 64, 0),
            obf: wide_h,
        },
        Profile {
            name: "H1-H4 collision lengths",
            amnezia: fixtures::colliding(Some(key)).with_random_trailers(true),
            obf: ObfuscationRanges::default(),
        },
    ];
    for protocol in [P::Dns, P::Quic, P::Sip, P::Stun] {
        v.push(Profile {
            name: protocol.as_str(),
            amnezia: AmneziaConfig::new(16, 20, 24, 64)
                .with_protocol_imitation(protocol, Some("example.com".to_owned())),
            obf: ObfuscationRanges::default(),
        });
        // Header protection with every S below the SIP request-line minimum,
        // the only SIP layout it accepts.
        v.push(Profile {
            name: protocol.as_str(),
            amnezia: AmneziaConfig::new(16, 20, 24, 28)
                .with_header_protection(key)
                .with_protocol_imitation(protocol, Some("example.com".to_owned())),
            obf: ObfuscationRanges::default(),
        });
    }
    v
}

#[test]
fn control_profiles_preserve_mandatory_framing() {
    for p in profiles() {
        let hp = p.amnezia.header_protection_enabled();
        let (mut a, mut b) = ends_obf(p.amnezia.clone(), p.obf);
        let s4 = s4_of(&a.tun);
        let cap = cap_request(1, s4, 1, 0);
        let wire = a.send(&cap, 0);
        assert_eq!(wire.len() as u32, 160 + s4, "{}: CAP_REQ keeps S4", p.name);
        let tag = le32(&wire, s4 as usize);
        assert_eq!(
            p.obf.matches_h4(tag),
            !hp,
            "{}: the transport header is masked iff header protection is on",
            p.name
        );
        let (res, report) = b.read(&wire, 0);
        assert!(matches!(res, Res::Done), "{}: {:?}", p.name, res);
        assert_eq!(report.control, Some(Disposition::Responded), "{}", p.name);
        let ack = b.respond(0);
        assert_eq!(ack.len() as u32, 136 + s4, "{}", p.name);
        let (_, report) = a.read(&ack, 0);
        assert_eq!(report.control, Some(Disposition::Evidence), "{}", p.name);
        let rx = b.entropy.last();
        let (probe, ack, report) = probe_exchange(&mut a, &mut b, 2, 1200, rx, 1000);
        assert_eq!(report.control, Some(Disposition::Evidence), "{}", p.name);
        assert_eq!(probe.len(), 1200, "{}", p.name);
        assert_eq!(ack.len() as u32, 136 + s4, "{}", p.name);

        // Mandatory camouflage: the E prefix is the same protocol shape as
        // an ordinary transport frame from the same tunnel.
        let mut dst = vec![0u8; 2048];
        let mut packet = vec![0u8; 100];
        packet[0] = 0x45;
        let data = Res::from(a.tun.encapsulate(&packet, &mut dst));
        let Res::Network(data) = data else {
            panic!("{}: data {:?}", p.name, data)
        };
        assert_eq!(
            super::imitation::detect::detect(&probe),
            super::imitation::detect::detect(&data),
            "{}: same imitation shape as data",
            p.name
        );
        if matches!(p.amnezia.imitation.protocol, P::Dns | P::Sip) && !hp {
            assert!(
                super::imitation::detect::detect(&probe).is_some(),
                "{}",
                p.name
            );
        }
    }

    // Existing refusals are unchanged: E adds none and removes none.
    let refuse = |amnezia: AmneziaConfig| {
        let secret = x25519::StaticSecret::random_from_rng(OsRng);
        let peer = x25519::PublicKey::from(&x25519::StaticSecret::random_from_rng(OsRng));
        Tunn::new_with_obfuscation(
            secret,
            peer,
            None,
            None,
            7,
            None,
            Default::default(),
            amnezia,
        )
        .is_err()
    };
    let key = [0x5a; 32];
    assert!(refuse(
        AmneziaConfig::new(16, 16, 16, 8).with_header_protection(key)
    ));
    assert!(refuse(
        AmneziaConfig::new(16, 20, 24, 64)
            .with_header_protection(key)
            .with_protocol_imitation(P::Sip, Some("example.com".to_owned()))
    ));
    // The live door refuses it too; installed unchecked anyway, header
    // protection without an S4 nonce is a local E refusal before the nonce,
    // never cleartext.
    let (mut a, mut b) = ends(AmneziaConfig::new(16, 16, 16, 16).with_header_protection(key));
    negotiate(&mut a, &mut b, 1, 0);
    let short = AmneziaConfig::new(16, 16, 16, 8).with_header_protection(key);
    assert!(a
        .tun
        .try_set_obfuscation(ObfuscationRanges::default(), short.clone())
        .is_err());
    a.tun.apply_obfuscation(ObfuscationRanges::default(), short);
    let cap = cap_request(2, 8, 1, 1000);
    assert_eq!(
        a.encode(&cap, 1000, 1000).unwrap_err(),
        Refusal::UnrepresentableProfile
    );
    a.tun.apply_obfuscation(
        ObfuscationRanges::default(),
        AmneziaConfig::new(16, 16, 16, 16).with_header_protection(key),
    );
    let (wire, _) = a.encode(&cap_request(3, 16, 1, 2000), 2000, 2000).unwrap();
    let (_, report) = b.read(&wire, 2000);
    assert_eq!(
        report.control,
        Some(Disposition::Responded),
        "nonce 1 still the next one"
    );
}

#[test]
fn control_ignores_optional_padding_and_window() {
    for (name, amnezia) in [
        ("16-byte rounding", AmneziaConfig::default()),
        (
            "content padding",
            AmneziaConfig::new(0, 0, 0, 32).with_content_padding_addition(40, 200, 0),
        ),
        (
            "3.1 trailers and window",
            AmneziaConfig::new(0, 0, 0, 32)
                .with_random_trailers(true)
                .with_content_padding_addition(40, 200, 0),
        ),
    ] {
        let (mut a, mut b) = ends(amnezia);
        let s4 = s4_of(&a.tun);
        // The profile pads ordinary data.
        let mut dst = vec![0u8; 4096];
        let packet = {
            let mut p = vec![0u8; 101];
            p[0] = 0x45;
            p
        };
        let Res::Network(data) = Res::from(a.tun.encapsulate(&packet, &mut dst)) else {
            panic!("{}", name)
        };
        assert!(
            data.len() as u32 > 101 + 32 + s4,
            "{}: data is padded",
            name
        );
        // A wide window is in force on both ends.
        a.tun.set_udp_window(8000);
        b.tun.set_udp_window(8000);
        let (wa, wb) = (a.tun.udp_window(), b.tun.udp_window());
        let rx = negotiate(&mut a, &mut b, 1, 0);
        // 1205: L = 1173 is not a 16-multiple, and no rounding adds to it.
        let (probe, ack, report) = probe_exchange(&mut a, &mut b, 2, 1205, rx, 1000);
        assert_eq!(probe.len(), 1205, "{}", name);
        assert_eq!(ack.len() as u32, 136 + s4, "{}", name);
        assert_eq!(report.control, Some(Disposition::Evidence));
        assert_eq!(
            (a.tun.udp_window(), b.tun.udp_window()),
            (wa, wb),
            "{}: E observes no window",
            name
        );
        // And E traffic does not grow a small window either.
        a.tun.set_udp_window(500);
        b.tun.set_udp_window(500);
        let (_, _, _) = probe_exchange(&mut a, &mut b, 3, 1400, rx, 2000);
        assert_eq!(
            (a.tun.udp_window(), b.tun.udp_window()),
            (500, 500),
            "{}",
            name
        );
        // Ordinary large data, and its window growth, are never evidence.
        let big = {
            let mut p = vec![0u8; 1300];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&1300u16.to_be_bytes());
            p
        };
        let Res::Network(data) = Res::from(a.tun.encapsulate(&big, &mut dst)) else {
            panic!()
        };
        let (_, report) = b.read(&data, 3000);
        assert_eq!((report.control, report.evidence), (None, None), "{}", name);
        assert!(
            b.tun.udp_window() > 500,
            "{}: data still observes the window",
            name
        );
    }
}

#[test]
fn original_length_and_candidate_provenance() {
    for s4 in [0u16, 64] {
        let (mut a, mut b) = ends(AmneziaConfig::new(0, 0, 0, s4));
        let rx = negotiate(&mut a, &mut b, 1, 0);
        let r = probe_request(2, 1200, rx, 1, 1000);
        let wire = a.send(&r, 1000);
        // Appended unauthenticated bytes never authenticate.
        for extra in [1usize, 16, 64] {
            let mut longer = wire.clone();
            longer.extend(std::iter::repeat(0u8).take(extra));
            let (res, report) = b.read(&longer, 1000);
            assert_eq!(res.err(), "InvalidAeadTag", "s4 {} +{}", s4, extra);
            assert_eq!((report.accepted, report.control), (None, None));
        }
        // Trimmed mandatory bytes never authenticate either.
        let (res, report) = b.read(&wire[1..], 1000);
        assert!(matches!(res, Res::Err(_)), "{:?}", res);
        assert_eq!(report.accepted, None);
        // The genuine bytes still complete the request.
        let (_, report) = b.read(&wire, 1000);
        assert_eq!(report.control, Some(Disposition::Responded));
        let ack = b.respond(1000);
        let (_, report) = a.read(&ack, 1000);
        assert_eq!(report.evidence, Some(expected_ack(&r, 1000, 1200)));
        // A host that trimmed the datagram it hands over -- claiming the
        // original was longer -- gets authentication but no evidence.
        for extra in [1u32, 16, 64] {
            let r = probe_request(10 + u64::from(extra), 1200, rx, 1, 2000 * u64::from(extra));
            let wire = a.send(&r, 2000 * u64::from(extra));
            let mut ingress = b.ingress(wire.len(), 2000 * u64::from(extra));
            ingress.original_u += extra;
            let (res, report) = b.read_with(&wire, ingress);
            assert!(matches!(res, Res::Done));
            assert_eq!(
                report.accepted,
                Some(super::AuthenticatedPacketKind::Transport)
            );
            assert_eq!(
                report.control,
                Some(Disposition::Ignored(Ignored::NotExact))
            );
            assert!(
                !b.ctx.response_pending(),
                "no response from an inexact probe"
            );
            // The replay state was consumed: the same bytes do not retry.
            let (res, _) = b.read(&wire, 2000 * u64::from(extra));
            assert!(matches!(res, Res::Err(_)), "{:?}", res);
        }
        // Truncated: authenticated, consumed, no evidence. Each unanswered
        // probe holds the initiated slot until its timeout.
        let r = probe_request(100, 1200, rx, 1, 200_000);
        let wire = a.send(&r, 200_000);
        let mut ingress = b.ingress(wire.len(), 200_000);
        ingress.truncated = true;
        let (_, report) = b.read_with(&wire, ingress);
        assert_eq!(
            report.control,
            Some(Disposition::Ignored(Ignored::NotExact))
        );
        // Retired socket: dropped before authentication, nothing consumed.
        let r = probe_request(101, 1200, rx, 1, 216_000);
        let wire = a.send(&r, 216_000);
        let mut ingress = b.ingress(wire.len(), 216_000);
        ingress.retired = true;
        let (_, report) = b.read_with(&wire, ingress);
        assert_eq!(report.refused, Some(Refusal::RetiredInput));
        assert_eq!(report.accepted, None);
        let (_, report) = b.read(&wire, 216_000);
        assert_eq!(
            report.control,
            Some(Disposition::Responded),
            "still unconsumed"
        );
        b.respond(216_000);
    }

    // Mixed candidates: an E datagram that also fits an initiation reading
    // authenticates only as transport; with an inexact host length it is no
    // evidence even though that transport reading authenticates.
    let amnezia = fixtures::colliding(None).with_random_trailers(true);
    let (mut a, mut b) = ends(amnezia.clone());
    let rx = negotiate(&mut a, &mut b, 1, 0);
    for (seq, exact) in [(2u64, true), (3, false)] {
        let now = seq * 1000;
        let r = probe_request(seq, 1200, rx, 1, now);
        let mut wire = a.send(&r, now);
        fixtures::plant(&mut wire, &amnezia, fixtures::INIT_AT, 1, 0x1234);
        let offsets = amnezia
            .inbound_candidates(ObfuscationRanges::default(), &wire)
            .offsets();
        assert!(
            offsets.contains(&fixtures::INIT_AT) && offsets.contains(&fixtures::DATA_AT),
            "{:?}",
            offsets
        );
        let mut ingress = b.ingress(wire.len(), now);
        if !exact {
            ingress.original_u += 16;
        }
        let (_, report) = b.read_with(&wire, ingress);
        assert_eq!(
            report.accepted,
            Some(super::AuthenticatedPacketKind::Transport)
        );
        if exact {
            assert_eq!(report.control, Some(Disposition::Responded));
            let ack = b.respond(now);
            let (_, report) = a.read(&ack, now);
            assert_eq!(report.evidence, Some(expected_ack(&r, now, 1200)));
        } else {
            assert_eq!(
                report.control,
                Some(Disposition::Ignored(Ignored::NotExact))
            );
        }
    }
}

/// Byte surgery on a valid encoded plaintext.
fn mutate(base: &[u8], f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = base.to_vec();
    f(&mut b);
    b
}

#[test]
fn malformed_authenticated_control_consumes_replay() {
    // Raw parser table first.
    let probe = {
        let mut b = h(3, 1168, 2, 1200, 0, 0, 1, 0);
        b.truncate(1168);
        b
    };
    let cap = h(1, 128, 1, 0, 0, 1, 0, 1472);
    let probe_ack = h(4, 104, 2, 1200, 1200, 0, 1, 0);
    type Case = (&'static str, Vec<u8>, ParseError);
    let m = ParseError::Malformed;
    let cases: Vec<Case> = vec![
        ("short", probe[..103].to_vec(), m(Malformed::Length)),
        (
            "declared L",
            mutate(&probe, |b| {
                b[12..16].copy_from_slice(&1169u32.to_le_bytes())
            }),
            m(Malformed::Length),
        ),
        (
            "header_len",
            mutate(&probe, |b| b[10] = 103),
            m(Malformed::HeaderLen),
        ),
        (
            "envelope",
            mutate(&probe, |b| b[8] = 2),
            ParseError::UnknownEnvelope,
        ),
        ("kind 0", mutate(&probe, |b| b[9] = 0), m(Malformed::Kind)),
        ("kind 5", mutate(&probe, |b| b[9] = 5), m(Malformed::Kind)),
        ("flags", mutate(&probe, |b| b[94] = 1), m(Malformed::Flags)),
        (
            "reserved",
            mutate(&probe, |b| b[103] = 1),
            m(Malformed::Reserved),
        ),
        (
            "filler",
            mutate(&probe, |b| b[600] = 1),
            m(Malformed::Filler),
        ),
        (
            "last filler",
            mutate(&probe, |b| b[1167] = 0x80),
            m(Malformed::Filler),
        ),
        (
            "probe supported",
            mutate(&probe, |b| b[88] = 1),
            m(Malformed::Version),
        ),
        (
            "probe receive max",
            mutate(&probe, |b| b[96] = 1),
            m(Malformed::Size),
        ),
        (
            "probe observed",
            mutate(&probe, |b| b[84] = 1),
            m(Malformed::Size),
        ),
        (
            "probe selected 2",
            mutate(&probe, |b| b[92] = 2),
            m(Malformed::Version),
        ),
        (
            "probe zero receiver",
            mutate(&probe, |b| b[32..48].fill(0)),
            m(Malformed::Nonce),
        ),
        (
            "zero origin",
            mutate(&probe, |b| b[16..32].fill(0)),
            m(Malformed::Nonce),
        ),
        (
            "zero sequence",
            mutate(&probe, |b| b[48..56].fill(0)),
            m(Malformed::Identity),
        ),
        (
            "zero origin session",
            mutate(&probe, |b| b[56..64].fill(0)),
            m(Malformed::Identity),
        ),
        (
            "cap receiver nonce",
            mutate(&cap, |b| b[40] = 1),
            m(Malformed::Nonce),
        ),
        (
            "cap requested",
            mutate(&cap, |b| b[80] = 1),
            m(Malformed::Size),
        ),
        (
            "cap selected",
            mutate(&cap, |b| b[92] = 1),
            m(Malformed::Version),
        ),
        (
            "cap no versions",
            mutate(&cap, |b| b[88] = 0),
            m(Malformed::Version),
        ),
        (
            "cap zero receive max",
            mutate(&cap, |b| b[96..100].fill(0)),
            m(Malformed::Size),
        ),
        (
            "cap length 104",
            mutate(&cap, |b| {
                b.truncate(104);
                b[12..16].copy_from_slice(&104u32.to_le_bytes());
            }),
            m(Malformed::Length),
        ),
        (
            "ack observed",
            mutate(&probe_ack, |b| b[84] = 0xff),
            m(Malformed::Size),
        ),
        (
            "ack length",
            mutate(&probe_ack, |b| {
                b.push(0);
                b[12..16].copy_from_slice(&105u32.to_le_bytes());
            }),
            m(Malformed::Length),
        ),
    ];
    for (name, bytes, want) in &cases {
        assert_eq!(parse(bytes), Err(*want), "raw {}", name);
    }

    // Authenticated: each sealed under valid test AEAD and delivered. No
    // response, no evidence, and the replay window has consumed it.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let rx = negotiate(&mut a, &mut b, 1, 0);
    let mut now = 1000;
    for (name, bytes, want) in &cases {
        // Make the probe-shaped cases carry B's real challenge.
        let bytes = if bytes[9] == 3 && bytes.len() >= 48 && bytes[32..48] == RECEIVER {
            mutate(bytes, |b| b[32..48].copy_from_slice(&rx))
        } else {
            bytes.clone()
        };
        let wire = a.tun.pmtu_seal_raw(&bytes);
        let (res, report) = b.read(&wire, now);
        assert!(matches!(res, Res::Done), "{}: {:?}", name, res);
        assert_eq!(
            report.accepted,
            Some(super::AuthenticatedPacketKind::Transport),
            "{}",
            name
        );
        let disposition = match want {
            ParseError::UnknownEnvelope => Disposition::UnknownEnvelope,
            ParseError::Malformed(m) => Disposition::Malformed(*m),
        };
        assert_eq!(report.control, Some(disposition), "{}", name);
        assert_eq!(report.evidence, None, "{}", name);
        assert!(!b.ctx.response_pending(), "{}: no response", name);
        let (res, _) = b.read(&wire, now);
        assert_eq!(res.err(), "DuplicateCounter", "{}: consumed", name);
        now += 1;
    }
    // A well-formed probe whose requested U is not its original U.
    let lie = mutate(&probe, |b| {
        b[32..48].copy_from_slice(&rx);
        b[80..84].copy_from_slice(&1300u32.to_le_bytes());
    });
    let wire = a.tun.pmtu_seal_raw(&lie);
    let (_, report) = b.read(&wire, now);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::NotExact))
    );
    assert!(!b.ctx.response_pending());
    // The negotiation survives all of it: a valid probe is still answered.
    let (_, _, report) = probe_exchange(&mut a, &mut b, 2, 1200, rx, 2000);
    assert_eq!(report.control, Some(Disposition::Evidence));

    // A malformed ACK at the initiator leaves its live request alone.
    let r = probe_request(3, 1200, rx, 1, 3000);
    let wire = a.send(&r, 3000);
    b.read(&wire, 3000);
    let good = b.respond(3000);
    let bad_ack = mutate(&probe_ack, |b| {
        b[32..48].copy_from_slice(&rx);
        b[48..56].copy_from_slice(&3u64.to_le_bytes());
        b[84..88].copy_from_slice(&1199u32.to_le_bytes());
    });
    let wire = b.tun.pmtu_seal_raw(&bad_ack);
    let (_, report) = a.read(&wire, 3001);
    assert_eq!(
        report.control,
        Some(Disposition::Malformed(Malformed::Size))
    );
    assert_eq!(report.evidence, None);
    let (_, report) = a.read(&good, 3002);
    assert_eq!(report.evidence, Some(expected_ack(&r, 3002, 1200)));
}

#[test]
fn invalid_aead_cannot_create_control_state() {
    let (mut a, mut b) = ends(AmneziaConfig::new(0, 0, 0, 16));
    let cap = cap_request(1, 16, 1, 0);
    let wire = a.send(&cap, 0);
    for byte in [16 + 16, wire.len() - 1, 16 + 16 + 50] {
        let mut forged = wire.clone();
        forged[byte] ^= 0x01;
        let mut ingress = b.ingress(forged.len(), 0);
        ingress.candidate_path = 9;
        let (res, report) = b.read_with(&forged, ingress);
        assert_eq!(res.err(), "InvalidAeadTag", "byte {}", byte);
        assert_eq!(report.accepted, None);
        assert!(!report.path_adopted && !report.peer_authenticated);
        assert_eq!(b.ctx.path(), 2, "a forgery adopts nothing");
        assert!(!b.ctx.has_inbound_negotiation() && !b.ctx.response_pending());
    }
    // The genuine datagram was never consumed by the forgeries.
    let (_, report) = b.read(&wire, 0);
    assert_eq!(report.control, Some(Disposition::Responded));
    let ack = b.respond(0);
    // A tampered ACK cannot create evidence; the live request remains.
    let mut forged = ack.clone();
    forged[40] ^= 0x80;
    let (res, report) = a.read(&forged, 1);
    assert_eq!(res.err(), "InvalidAeadTag");
    assert_eq!(report.evidence, None);
    assert_eq!(a.ctx.initiated_handle(), Some(cap.handle));
    let (_, report) = a.read(&ack, 2);
    assert_eq!(report.control, Some(Disposition::Evidence));
}

#[test]
fn negotiation_is_opt_in_and_directional() {
    // Disabled is the default for the owner's config: nothing is emitted or answered.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let off = ControlConfig {
        enabled: false,
        ..control(2, 3)
    };
    let mut disabled = End::new(
        tunnel_with(AmneziaConfig::default(), Default::default()),
        off,
    );
    inject(&mut disabled.tun, IDX_A, IDX_B, K_BA, K_AB, true);
    assert_eq!(
        disabled.encode(&cap_request(1, 0, 1, 0), 0, 0).unwrap_err(),
        Refusal::Disabled
    );

    // A PROBE before any matched CAP_ACK is refused locally.
    let early = probe_request(1, 1200, RECEIVER, 1, 0);
    assert_eq!(a.encode(&early, 0, 0).unwrap_err(), Refusal::NotNegotiated);

    // A disabled peer keeps legacy plaintext rules: a CAP_REQ is an invalid
    // packet, no response, no record. So does an old peer with no context.
    let cap = cap_request(1, 0, 1, 0);
    let wire = a.send(&cap, 0);
    let mut b_off = End::new(
        std::mem::replace(
            &mut b.tun,
            tunnel_with(AmneziaConfig::default(), Default::default()),
        ),
        off,
    );
    let (res, report) = b_off.read(&wire, 0);
    assert_eq!(res.err(), "InvalidPacket");
    assert_eq!(report.control, None);
    assert_eq!(b_off.poll(0).unwrap_err(), Refusal::Disabled);
    let mut legacy = b_off.tun;
    let mut dst = vec![0u8; 2048];
    let wire = a.tun.pmtu_seal_raw(&h(1, 128, 7, 0, 0, 1, 0, 1472));
    assert!(matches!(
        legacy.decapsulate(None, &wire, &mut dst),
        TunnResult::Err(super::errors::WireGuardError::InvalidPacket)
    ));

    // Enabled responder: an unsolicited PROBE outside a negotiation is ignored.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let mut stray = h(3, 1168, 9, 1200, 0, 0, 1, 0);
    stray.truncate(1168);
    let wire = a.tun.pmtu_seal_raw(&stray);
    let (_, report) = b.read(&wire, 0);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::NotNegotiated))
    );
    assert!(!b.ctx.response_pending() && !b.ctx.inbound_ready());

    // A's CAP_REQ authorizes B to serve A; it does not authorize B's probes.
    let rx = negotiate(&mut a, &mut b, 1, 0);
    let mut b_probe = probe_request(1, 1200, rx, 1, 1000);
    b_probe.binding = binding(1);
    assert_eq!(
        b.encode(&b_probe, 1000, 1000).unwrap_err(),
        Refusal::NotNegotiated
    );
    let (_, _, report) = probe_exchange(&mut a, &mut b, 2, 1200, rx, 1000);
    assert_eq!(report.control, Some(Disposition::Evidence));
    assert!(b.ctx.inbound_ready());
    assert_eq!(
        b.encode(&b_probe, 1000, 1000).unwrap_err(),
        Refusal::NotNegotiated
    );
}

#[test]
fn capability_version_and_silence_outcomes() {
    // Unknown envelope: silently dropped, distinct from malformed.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let wire = a
        .tun
        .pmtu_seal_raw(&mutate(&h(1, 128, 1, 0, 0, 1, 0, 1472), |b| b[8] = 9));
    let (_, report) = b.read(&wire, 0);
    assert_eq!(report.control, Some(Disposition::UnknownEnvelope));
    assert!(!b.ctx.response_pending());
    assert_eq!(b.ctx.diagnostics().unknown_envelope, 1);

    // Inconsistent selected version: B claims {1,2} and selects 2; A offered 1.
    let cap = cap_request(1, 0, 1, 0);
    let _ = a.send(&cap, 0);
    let lie = mutate(&h(2, 104, 1, 0, 0, 3, 2, 1472), |_| {});
    let wire = b.tun.pmtu_seal_raw(&lie);
    let (_, report) = a.read(&wire, 1);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::InconsistentVersion))
    );
    assert_eq!(report.evidence, None);
    // B claims {2} but selects 1: not even well-formed.
    let wire = b.tun.pmtu_seal_raw(&h(2, 104, 1, 0, 0, 2, 1, 1472));
    let (_, report) = a.read(&wire, 2);
    assert_eq!(
        report.control,
        Some(Disposition::Malformed(Malformed::Version))
    );

    // Silence: lost CAP_REQs, then lost CAP_ACKs, each three accepted attempts.
    for lose_ack in [false, true] {
        let (mut a, mut b) = ends(AmneziaConfig::default());
        let (mut c, mut r) = fixture_controller(Policy::Preferred, 0, 1);
        let mut now = 0;
        // One local refusal first: pressure, not loss.
        let (_, serialized) = a.encode(&r, now, now).unwrap();
        c.on_event(at(now), serialized);
        c.on_event(
            at(now),
            Event::LocalFailure {
                binding: r.binding,
                handle: r.handle,
                failure: LocalFailure::Refused,
            },
        );
        a.ctx
            .initiated_completion(r.handle, Completion::Refused, at(now));
        assert_eq!(c.status().network_timeouts, 0, "local pressure is not loss");
        now += 1000;
        r = c
            .on_event(at(now), Event::Tick)
            .probe
            .expect("first accepted attempt");
        for attempt in 0..3 {
            assert_eq!(r.kind, RequestKind::Capability);
            let wire = owner_send(&mut a, &mut c, &r, now);
            if lose_ack {
                let (_, report) = b.read(&wire, now);
                assert_eq!(report.control, Some(Disposition::Responded));
                let _lost = b.respond(now);
            }
            assert_ne!(
                c.status().capability,
                CapabilityOutcome::Unconfirmed,
                "attempt {}",
                attempt
            );
            assert_eq!(c.status().network_timeouts, attempt);
            now += 16000;
            let next = c.on_event(at(now), Event::Tick).probe;
            if attempt < 2 {
                r = next.expect("retry after a true timeout");
            } else {
                assert!(next.is_none());
            }
        }
        let s = c.status();
        assert_eq!(s.network_timeouts, 3);
        assert_eq!(s.capability, CapabilityOutcome::Unconfirmed);
        assert_eq!(s.reason, Reason::CapabilityUnconfirmed);
        assert_eq!(s.state, State::LocalFallback, "preferred: visible fallback");
        assert_eq!(s.confirmed, None);
    }
}

#[test]
fn capability_counter_reordering() {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    // The older request times out at 16000 unanswered; the newer one follows.
    let older = a.send(&cap_request(1, 0, 1, 0), 0);
    let newer = a.send(&cap_request(2, 0, 1, 16000), 16000);
    assert!(counter_of(&a.tun, &older) < counter_of(&a.tun, &newer));
    b.entropy = Script::scripted(&[[0x21; 16], [0x22; 16]]);
    let (_, report) = b.read(&newer, 16000);
    assert_eq!(report.control, Some(Disposition::Responded));
    let ack = b.respond(16000);
    // The older request arrives late: authenticated, but it cannot replace.
    let (_, report) = b.read(&older, 16001);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::Reordered))
    );
    assert!(!b.ctx.response_pending());
    let (res, _) = b.read(&newer, 16002);
    assert_eq!(res.err(), "DuplicateCounter");
    // The newer challenge is the live one; the reordered one never existed.
    let (_, report) = a.read(&ack, 16003);
    assert_eq!(report.control, Some(Disposition::Evidence));
    let mut stale = h(3, 1168, 3, 1200, 0, 0, 1, 0);
    stale.truncate(1168);
    stale[32..48].copy_from_slice(&[0x23; 16]);
    let wire = a.tun.pmtu_seal_raw(&stale);
    let (_, report) = b.read(&wire, 16500);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::NotNegotiated))
    );
    let (_, _, report) = probe_exchange(&mut a, &mut b, 3, 1200, [0x21; 16], 17000);
    assert_eq!(report.control, Some(Disposition::Evidence));
    // A third, newer request replaces the record: the old challenge dies.
    b.entropy = Script::scripted(&[[0x24; 16]]);
    negotiate(&mut a, &mut b, 4, 18000);
    let mut old = h(3, 1168, 5, 1200, 0, 0, 1, 0);
    old.truncate(1168);
    old[32..48].copy_from_slice(&[0x21; 16]);
    let wire = a.tun.pmtu_seal_raw(&old);
    let (_, report) = b.read(&wire, 18500);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::NotNegotiated))
    );
}

#[test]
fn ack_matches_pending_identity_and_actual_session() {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    // Both ends rekey first, at one cached timer stamp: everything below runs
    // on pair 2, and pair 1 is a genuinely retired session.
    assert_eq!(
        inject(&mut a.tun, IDX_A + 2, IDX_B + 2, K_BA, K_AB, true),
        Some(2)
    );
    inject(&mut b.tun, IDX_B + 2, IDX_A + 2, K_AB, K_BA, true);
    let rx = negotiate_on(&mut a, &mut b, 1, 2, 0);
    let r = probe_request(2, 1200, rx, 2, 1000);
    let wire = a.send(&r, 1000);
    b.read(&wire, 1000);
    let genuine = b.respond(1000);
    let on_pair_2 = |b: &mut Vec<u8>| {
        b[32..48].copy_from_slice(&rx);
        b[56..64].copy_from_slice(&2u64.to_le_bytes());
    };
    let good = mutate(&h(4, 104, 2, 1200, 1200, 0, 1, 0), on_pair_2);
    let wrong: Vec<(&str, Vec<u8>)> = vec![
        ("origin nonce", mutate(&good, |b| b[16] ^= 1)),
        ("receiver nonce", mutate(&good, |b| b[32] ^= 1)),
        ("sequence", mutate(&good, |b| b[48] = 3)),
        ("origin session", mutate(&good, |b| b[56] = 1)),
        ("origin path", mutate(&good, |b| b[64] = 1)),
        ("origin profile", mutate(&good, |b| b[72] = 4)),
        (
            "size",
            mutate(&good, |b| {
                b[80..84].copy_from_slice(&1192u32.to_le_bytes());
                b[84..88].copy_from_slice(&1192u32.to_le_bytes());
            }),
        ),
        ("kind", mutate(&h(2, 104, 2, 0, 0, 1, 1, 1472), on_pair_2)),
    ];
    for (name, bytes) in &wrong {
        let wire = b.tun.pmtu_seal_raw(bytes);
        let (_, report) = a.read(&wire, 1100);
        assert_eq!(
            report.control,
            Some(Disposition::Ignored(Ignored::Unmatched)),
            "{}",
            name
        );
        assert_eq!(report.evidence, None, "{}", name);
    }
    // The right bytes on the wrong session: the retired real pair, its timer
    // stamp equal to the current one's.
    assert_eq!(
        a.tun.timers.session_timers[slot(IDX_A)],
        a.tun.timers.session_timers[slot(IDX_A + 2)]
    );
    let wire = b.tun.pmtu_seal_raw_on(slot(IDX_B), &good);
    let (res, report) = a.read(&wire, 1200);
    assert!(matches!(res, Res::Done), "{:?}", res);
    assert_eq!(report.control, Some(Disposition::Ignored(Ignored::Session)));
    assert_eq!(report.evidence, None);
    assert_eq!(a.tun.pmtu_current_session(), Some(2), "not reselected");
    // The genuine ACK: identity and local binding come from the request.
    let (_, report) = a.read(&genuine, 1300);
    assert_eq!(report.evidence, Some(expected_ack(&r, 1300, 1200)));
    // Evidence is produced once per request.
    let wire = b.tun.pmtu_seal_raw(&good);
    let (_, report) = a.read(&wire, 1400);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::Unmatched))
    );
}

#[test]
fn invalidation_precedes_control_dispatch() {
    // Rekey: a new current session discards the old identities and records.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    assert_eq!(
        a.tun.pmtu_sync(&mut a.ctx),
        Some(SessionChange { session: Some(1) })
    );
    let rx = negotiate(&mut a, &mut b, 1, 0);
    let r = probe_request(2, 1200, rx, 1, 1000);
    let wire = a.send(&r, 1000);
    b.read(&wire, 1000);
    let old_ack = b.respond(1000);
    // The rekey lands at the same cached timer stamp as pair 1.
    inject(&mut a.tun, IDX_A + 2, IDX_B + 2, K_BA, K_AB, true);
    inject(&mut b.tun, IDX_B + 2, IDX_A + 2, K_AB, K_BA, true);
    assert_eq!(
        a.tun.pmtu_sync(&mut a.ctx),
        Some(SessionChange { session: Some(2) })
    );
    let (_, report) = a.read(&old_ack, 1100);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::Session)),
        "retired-session ACK"
    );
    assert_eq!(a.ctx.initiated_handle(), None);
    assert_eq!(
        a.encode(&probe_request(3, 1200, rx, 2, 2000), 2000, 2000)
            .unwrap_err(),
        Refusal::NotNegotiated
    );
    assert_eq!(
        b.tun.pmtu_sync(&mut b.ctx),
        Some(SessionChange { session: Some(2) })
    );
    assert!(
        !b.ctx.has_inbound_negotiation(),
        "the old session's record is gone"
    );
    // A fresh CAP_REQ on the new session negotiates again.
    let cap = ProbeRequest {
        binding: binding(2),
        ..cap_request(4, 0, 2, 3000)
    };
    let wire = a.send(&cap, 3000);
    let (_, report) = b.read(&wire, 3000);
    assert_eq!(report.control, Some(Disposition::Responded));

    // Profile change cancels the queued response and the record.
    assert!(b.ctx.response_pending());
    assert!(b.ctx.profile_changed(4));
    assert_eq!(b.ctx.profile(), 4);
    assert!(!b.ctx.profile_changed(4), "generations only increase");
    assert!(!b.ctx.response_pending() && !b.ctx.has_inbound_negotiation());
    assert_eq!(b.ctx.diagnostics().response_canceled, 1);

    // Disable: legacy plaintext rules from then on. A's unanswered request 4
    // held its slot until its timeout.
    b.ctx.disable();
    let wire = a.send(
        &ProbeRequest {
            binding: binding(2),
            ..cap_request(5, 0, 2, 19000)
        },
        19000,
    );
    let (res, report) = b.read(&wire, 19000);
    assert_eq!(res.err(), "InvalidPacket");
    assert_eq!(report.control, None);

    // Expiry: a session past reject-after-time is refused both ways.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let wire = a.send(&cap_request(1, 0, 1, 0), 0);
    b.tun.timers[TimerName::TimeCurrent] = Duration::from_secs(181);
    let (_, report) = b.read(&wire, 0);
    assert_eq!(report.control, Some(Disposition::Ignored(Ignored::Session)));
    a.tun.timers[TimerName::TimeCurrent] = Duration::from_secs(181);
    assert_eq!(
        a.encode(&cap_request(2, 0, 1, 1000), 1000, 1000)
            .unwrap_err(),
        Refusal::SessionExpired
    );

    // Roaming: an authenticated CAP_REQ from a new source adopts it first --
    // the old path's record dies -- then may establish a new record.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let rx = negotiate(&mut a, &mut b, 1, 0);
    let wire = a.send(&probe_request(2, 1200, rx, 1, 1000), 1000);
    let mut ingress = b.ingress(wire.len(), 1000);
    ingress.candidate_path = 3;
    let (_, report) = b.read_with(&wire, ingress);
    assert!(report.path_adopted && report.peer_authenticated);
    assert_eq!(b.ctx.path(), 3);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::NotNegotiated)),
        "old-path probe"
    );
    // A's unanswered probe holds its slot until its timeout at 17000.
    let wire = a.send(&cap_request(3, 0, 1, 17000), 17000);
    let (_, report) = b.read(&wire, 17000);
    assert_eq!(
        report.control,
        Some(Disposition::Responded),
        "new-path CAP_REQ"
    );
    assert!(b.ctx.has_inbound_negotiation());
    // A stale token for the old path is dropped before authentication.
    let mut ingress = b.ingress(wire.len(), 17000);
    ingress.candidate_path = 2;
    let (_, report) = b.read_with(&wire, ingress);
    assert_eq!(report.refused, Some(Refusal::RetiredInput));

    // Roaming old ACK: adoption at A precedes dispatch, so it cannot confirm.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let rx = negotiate(&mut a, &mut b, 1, 0);
    let r = probe_request(2, 1200, rx, 1, 1000);
    let wire = a.send(&r, 1000);
    b.read(&wire, 1000);
    let ack = b.respond(1000);
    let mut ingress = a.ingress(ack.len(), 1001);
    ingress.candidate_path = 3;
    let (_, report) = a.read_with(&ack, ingress);
    assert!(report.path_adopted);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::Unmatched))
    );
    assert_eq!(report.evidence, None);

    // A cookie reply authenticates no peer and adopts nothing.
    let secret = x25519::StaticSecret::random_from_rng(OsRng);
    let public = x25519::PublicKey::from(&secret);
    let their_secret = x25519::StaticSecret::random_from_rng(OsRng);
    let their_public = x25519::PublicKey::from(&their_secret);
    let initiator = Tunn::new_with_obfuscation(
        secret,
        their_public,
        None,
        None,
        100,
        None,
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let mut responder = Tunn::new_with_obfuscation(
        their_secret,
        public,
        None,
        None,
        101,
        Some(Arc::new(RateLimiter::new(&their_public, 0))),
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let mut a = End::new(initiator, control(2, 3));
    let mut dst = vec![0u8; 2048];
    let Res::Network(init) = Res::from(a.tun.format_handshake_initiation(&mut dst, false)) else {
        panic!("initiation")
    };
    let Res::Network(cookie) =
        Res::from(responder.decapsulate(Some("203.0.113.9".parse().unwrap()), &init, &mut dst))
    else {
        panic!("cookie reply")
    };
    let mut ingress = a.ingress(cookie.len(), 0);
    ingress.candidate_path = 7;
    let (_, report) = a.read_with(&cookie, ingress);
    assert_eq!(
        report.accepted,
        Some(super::AuthenticatedPacketKind::CookieReply)
    );
    assert!(!report.peer_authenticated && !report.path_adopted);
    assert_eq!(a.ctx.path(), 2);
}

#[test]
fn ack_before_sent_and_expiry_boundaries() {
    /// A controller-driven A with CAP done and its base probe serialized
    /// (not yet Sent) at 1000; returns the probe, B's ACK wire and parts.
    fn staged() -> (End, End, Controller, ProbeRequest, Vec<u8>) {
        let (mut a, mut b) = ends(AmneziaConfig::default());
        let (mut c, cap) = fixture_controller(Policy::Required, 0, 1);
        let wire = owner_send(&mut a, &mut c, &cap, 0);
        b.read(&wire, 10);
        let ack = b.respond(10);
        let (_, report) = a.read(&ack, 20);
        owner_evidence(&mut c, &report, 20);
        let probe = c.on_event(at(1000), Event::Tick).probe.unwrap();
        let (wire, serialized) = a.encode(&probe, 1000, 1000).unwrap();
        c.on_event(at(1000), serialized);
        b.read(&wire, 1000);
        let ack = b.respond(1000);
        (a, b, c, probe, ack)
    }

    // ACK before Sent: held once; a matching full Sent releases it.
    let (mut a, _b, mut c, probe, ack) = staged();
    let (_, report) = a.read(&ack, 1100);
    owner_evidence(&mut c, &report, 1100);
    assert_eq!(c.status().confirmed, None);
    let (res, report) = a.read(&ack, 1101);
    assert_eq!(
        res.err(),
        "DuplicateCounter",
        "no second copy of the early ACK"
    );
    assert_eq!(report.evidence, None);
    let sent = |accepted: u64| Completion::Sent {
        bytes: 1200,
        accepted_at: at(accepted),
    };
    assert!(a
        .ctx
        .initiated_completion(probe.handle, sent(1050), at(1150)));
    c.on_event(at(1150), sent_event(&probe, 1050));
    assert_eq!(c.status().confirmed, Some(u(1200)));
    assert_eq!(a.ctx.initiated_handle(), None);

    // ACK before its own acceptance time cannot be released by that Sent.
    let (mut a, _b, mut c, probe, ack) = staged();
    let (_, report) = a.read(&ack, 1100);
    owner_evidence(&mut c, &report, 1100);
    assert!(a
        .ctx
        .initiated_completion(probe.handle, sent(1120), at(1150)));
    c.on_event(at(1150), sent_event(&probe, 1120));
    assert_eq!(c.status().confirmed, None, "arrival precedes acceptance");
    // Both layers keep the attempt to its network deadline, then drop it.
    assert_eq!(a.ctx.initiated_handle(), Some(probe.handle));
    assert!(!a.ctx.may_send_initiated(probe.handle, at(17120)));
    assert_eq!(a.ctx.initiated_handle(), None);

    // Network deadline equality: the ACK one millisecond early confirms;
    // exactly at accepted_at + T it is expired at both layers.
    for (arrival, confirms) in [(16999u64, true), (17000, false)] {
        let (mut a, _b, mut c, probe, ack) = staged();
        c.on_event(at(1000), sent_event(&probe, 1000));
        assert!(a
            .ctx
            .initiated_completion(probe.handle, sent(1000), at(1000)));
        let (_, report) = a.read(&ack, arrival);
        if confirms {
            owner_evidence(&mut c, &report, arrival);
            assert_eq!(c.status().confirmed, Some(u(1200)));
        } else {
            assert_eq!(
                report.control,
                Some(Disposition::Ignored(Ignored::Unmatched))
            );
            c.on_event(at(arrival), Event::Tick);
            assert_eq!(c.status().confirmed, None);
        }
    }

    // A late Sent after the local deadline revives nothing.
    let (mut a, _b, mut c, probe, ack) = staged();
    assert!(!a.ctx.initiated_completion(
        probe.handle,
        Completion::Sent {
            bytes: 1200,
            accepted_at: at(1000)
        },
        at(17000)
    ));
    c.on_event(at(17000), sent_event(&probe, 1000));
    let (_, report) = a.read(&ack, 17001);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::Unmatched))
    );
    assert_eq!(c.status().confirmed, None);

    // Refused, unknown, canceled and short sends are terminal.
    for (completion, failure) in [
        (Completion::Refused, Some(LocalFailure::Refused)),
        (
            Completion::OutcomeUnknown,
            Some(LocalFailure::OutcomeUnknown),
        ),
        (Completion::Canceled, None),
        (
            Completion::Sent {
                bytes: 1199,
                accepted_at: at(1000),
            },
            None,
        ),
    ] {
        let (mut a, _b, mut c, probe, ack) = staged();
        assert!(a
            .ctx
            .initiated_completion(probe.handle, completion, at(1000)));
        if let Some(failure) = failure {
            c.on_event(
                at(1000),
                Event::LocalFailure {
                    binding: probe.binding,
                    handle: probe.handle,
                    failure,
                },
            );
        } else if let Completion::Sent { bytes, .. } = completion {
            c.on_event(
                at(1000),
                Event::Sent {
                    binding: probe.binding,
                    handle: probe.handle,
                    bytes,
                    accepted_at: at(1000),
                },
            );
        }
        let (_, report) = a.read(&ack, 1100);
        assert_eq!(
            report.control,
            Some(Disposition::Ignored(Ignored::Unmatched)),
            "{:?}",
            completion
        );
        c.on_event(at(1150), sent_event(&probe, 1000));
        assert_eq!(c.status().confirmed, None, "{:?}", completion);
        // Stale completions for the dead handle change nothing.
        assert!(!a
            .ctx
            .initiated_completion(probe.handle, Completion::Writable, at(1200)));
        assert!(!a.ctx.may_send_initiated(probe.handle, at(1200)));
    }
}

#[test]
fn would_block_reuses_exact_ciphertext() {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let cap = cap_request(1, 0, 1, 0);
    let (wire, _) = a.encode(&cap, 0, 0).unwrap();
    assert!(a.ctx.may_send_initiated(cap.handle, at(0)));
    assert!(a
        .ctx
        .initiated_completion(cap.handle, Completion::WouldBlock, at(0)));
    assert!(
        !a.ctx.may_send_initiated(cap.handle, at(1)),
        "wait for writable"
    );
    assert_eq!(
        a.encode(&cap, 0, 2).unwrap_err(),
        Refusal::AlreadySerialized,
        "no re-encryption"
    );
    assert!(a
        .ctx
        .initiated_completion(cap.handle, Completion::Writable, at(5)));
    assert!(a.ctx.may_send_initiated(cap.handle, at(5)));
    // The owner resends the same bytes.
    let resent = wire.clone();
    assert!(a.ctx.initiated_completion(
        cap.handle,
        Completion::Sent {
            bytes: resent.len() as u32,
            accepted_at: at(6)
        },
        at(6)
    ));
    assert!(
        !a.ctx.may_send_initiated(cap.handle, at(6)),
        "accepted: never again"
    );
    let (_, report) = b.read(&resent, 6);
    assert_eq!(report.control, Some(Disposition::Responded));
    // Once that request times out unanswered (accepted at 6, T = 16000), the
    // next encode takes the next nonce: nothing was re-encrypted.
    let r = cap_request(2, 0, 1, 16006);
    let (next, _) = a.encode(&r, 16006, 16006).unwrap();
    assert_eq!(counter_of(&a.tun, &next), counter_of(&a.tun, &wire) + 1);
    assert!(a
        .ctx
        .initiated_completion(r.handle, Completion::Canceled, at(16006)));

    // Cancellation, unknown outcome and expiry prohibit any retry.
    for (seq, end) in [
        (3u64, Some(Completion::Canceled)),
        (4, Some(Completion::OutcomeUnknown)),
        (5, None),
    ] {
        let now = seq * 20_000;
        let r = cap_request(seq, 0, 1, now);
        a.encode(&r, now, now).unwrap();
        a.ctx
            .initiated_completion(r.handle, Completion::WouldBlock, at(now));
        a.ctx
            .initiated_completion(r.handle, Completion::Writable, at(now + 1));
        match end {
            Some(c) => assert!(a.ctx.initiated_completion(r.handle, c, at(now + 2))),
            None => assert!(a.ctx.may_send_initiated(r.handle, at(now + 15999))),
        }
        let late = if end.is_some() { now + 3 } else { now + 16000 };
        assert!(!a.ctx.may_send_initiated(r.handle, at(late)), "seq {}", seq);
    }

    // The response path keeps its handle and bytes across WouldBlock too.
    let (handle, _, bytes) = b.poll(20).unwrap();
    assert!(b
        .ctx
        .response_completion(handle, Completion::WouldBlock, at(20)));
    assert!(!b.ctx.may_send_response(handle, at(21)));
    assert_eq!(
        b.poll(21).unwrap_err(),
        Refusal::NothingQueued,
        "no second sealing"
    );
    assert!(b
        .ctx
        .response_completion(handle, Completion::Writable, at(22)));
    assert!(b.ctx.may_send_response(handle, at(22)));
    assert!(b.ctx.response_completion(
        handle,
        Completion::Sent {
            bytes: bytes.len() as u32,
            accepted_at: at(23)
        },
        at(23)
    ));
    assert!(!b.ctx.response_pending());
    let (_, report) = a.read(&bytes, 120_000);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::Unmatched)),
        "its request is long over"
    );
}

#[test]
fn bounded_response_slot_and_expiry() {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    // A's first CAP_REQ goes out at 0 and is delayed in the network; A's
    // second follows its first one's timeout at 16000.
    let first = a.send(&cap_request(1, 0, 1, 0), 0);
    let second = a.send(&cap_request(2, 0, 1, 16000), 16000);
    // B initiates its own capability toward A.
    let b_cap = ProbeRequest {
        binding: binding(1),
        ..cap_request(1, 0, 1, 15000)
    };
    let b_wire = b.send(&b_cap, 15000);
    // A's first CAP_REQ, arriving late, occupies B's one response slot ...
    b.entropy = Script::scripted(&[[0x31; 16], [0x32; 16]]);
    let (_, report) = b.read(&first, 15000);
    assert_eq!(report.control, Some(Disposition::Responded));
    // ... so the newer one still replaces the record but its response drops.
    let (_, report) = b.read(&second, 16000);
    assert_eq!(
        report.control,
        Some(Disposition::ResponseDropped(Dropped::Busy))
    );
    assert_eq!(b.ctx.diagnostics().response_busy, 1);
    // A answers B's request; B processes that ACK although its slot is busy,
    // and an ACK is never answered.
    let (_, report) = a.read(&b_wire, 16000);
    assert_eq!(report.control, Some(Disposition::Responded));
    let a_ack = a.respond(16000);
    let (_, report) = b.read(&a_ack, 16001);
    assert_eq!(report.control, Some(Disposition::Evidence));
    assert!(b.ctx.response_pending());
    let (handle, kind, queued) = b.poll(16002).unwrap();
    assert_eq!(kind, Kind::CapAck);
    assert_eq!(le32(&queued, 0), 4);
    b.ctx.response_completion(
        handle,
        Completion::Sent {
            bytes: queued.len() as u32,
            accepted_at: at(16002),
        },
        at(16002),
    );
    // That queued CAP_ACK answered the replaced request: A cannot match it.
    let (_, report) = a.read(&queued, 16003);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::Unmatched))
    );
    // An unmatched ACK at an idle responder queues nothing.
    let stray = a.tun.pmtu_seal_raw(&h(4, 104, 9, 1200, 1200, 0, 1, 0));
    let (_, report) = b.read(&stray, 16004);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::Unmatched))
    );
    assert!(!b.ctx.response_pending());

    // Expiry at T: queued at 0, dead at exactly 16000.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let wire = a.send(&cap_request(1, 0, 1, 0), 0);
    b.read(&wire, 0);
    assert!(b.ctx.response_pending());
    assert_eq!(b.poll(16000).unwrap_err(), Refusal::NothingQueued);
    assert_eq!(b.ctx.diagnostics().response_expired, 1);
    // A serialized response awaiting completion also dies at T.
    let wire = a.send(&cap_request(2, 0, 1, 17000), 17000);
    b.read(&wire, 17000);
    let (handle, _, _) = b.poll(17000).unwrap();
    assert!(b
        .ctx
        .response_completion(handle, Completion::WouldBlock, at(17001)));
    assert!(b
        .ctx
        .response_completion(handle, Completion::Writable, at(32999)));
    assert!(!b.ctx.may_send_response(handle, at(33000)));
    assert!(!b.ctx.response_pending());
}

#[test]
fn response_non_amplification_and_asymmetric_s4() {
    // The rule: never larger than the triggering full U nor the cap.
    assert!(response_fits(160, 136, 1472));
    assert!(
        response_fits(160, 160, 1472),
        "the CAP_REQ filler's 24-byte allowance"
    );
    assert!(!response_fits(160, 161, 1472), "reverse S4 25 bytes larger");
    assert!(!response_fits(160, 176, 1472), "asymmetric S4 0 -> 40");
    assert!(!response_fits(1200, 136, 135), "the responder's cap");
    // Every real response is no larger than its request.
    for s4 in [0u16, 64, 1000] {
        let (mut a, mut b) = ends(AmneziaConfig::new(0, 0, 0, s4));
        let wire = a.send(&cap_request(1, u32::from(s4), 1, 0), 0);
        b.read(&wire, 0);
        let ack = b.respond(0);
        assert!(ack.len() < wire.len(), "s4 {}", s4);
        assert_eq!(ack.len(), 136 + usize::from(s4), "mandatory S4 kept");
        let (_, report) = a.read(&ack, 0);
        let rx = b.entropy.last();
        assert_eq!(report.control, Some(Disposition::Evidence));
        let (probe, ack, _) = probe_exchange(&mut a, &mut b, 2, 1200, rx, 1000);
        assert!(ack.len() <= probe.len());
    }
    // A responder cap below the ACK suppresses it with a local reason.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    b.ctx = PmtuControl::new(ControlConfig {
        response_cap_u: 135,
        ..control(2, 3)
    })
    .unwrap();
    let wire = a.send(&cap_request(1, 0, 1, 0), 0);
    let (_, report) = b.read(&wire, 0);
    assert_eq!(
        report.control,
        Some(Disposition::ResponseDropped(Dropped::Oversize))
    );
    assert_eq!(b.ctx.diagnostics().response_oversize, 1);
    assert!(
        b.ctx.has_inbound_negotiation(),
        "the request itself was valid"
    );
    // A host per-call control cap below the ACK drops it at serialization.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let wire = a.send(&cap_request(1, 0, 1, 0), 0);
    b.read(&wire, 0);
    let small = Limits::new(1472, 135, 1472).unwrap();
    assert_eq!(
        b.poll_with(0, small, None).unwrap_err(),
        Refusal::ExceedsLimit {
            required: 136,
            allowed: 135
        }
    );
    assert!(!b.ctx.response_pending());
}

#[test]
fn control_rate_budgets_are_separate_and_shared() {
    // Shared initiation packets: ten peers, one process budget.
    let mut shared = SharedAdmission::new();
    let mut peers: Vec<End> = (0..11).map(|_| ends(AmneziaConfig::default()).0).collect();
    for (i, p) in peers.iter_mut().enumerate().take(10) {
        let r = cap_request(1, 0, 1, 0);
        assert!(
            p.encode_with(&r, 0, 0, limits(), 2048, Some(&mut shared))
                .is_ok(),
            "peer {}",
            i
        );
    }
    let r = cap_request(1, 0, 1, 0);
    let last = peers.last_mut().unwrap();
    assert_eq!(
        last.encode_with(&r, 0, 0, limits(), 2048, Some(&mut shared))
            .unwrap_err(),
        Refusal::Deferred { retry_at: at(100) }
    );
    assert_eq!(
        last.encode_with(&r, 0, 99, limits(), 2048, Some(&mut shared))
            .unwrap_err(),
        Refusal::Deferred { retry_at: at(100) },
        "no busy loop: the same future instant, nothing consumed"
    );
    assert!(
        last.encode_with(&r, 0, 100, limits(), 2048, Some(&mut shared))
            .is_ok(),
        "exact refill"
    );

    // Per-peer pacing: max(1000 ms, SRTT). The owner first cancels the unsent
    // request, freeing the initiated slot; pacing still runs from its emission.
    let p = &mut peers[0];
    assert!(p
        .ctx
        .initiated_completion(r.handle, Completion::Canceled, at(500)));
    let r2 = cap_request(2, 0, 1, 500);
    assert_eq!(
        p.encode_with(&r2, 500, 500, limits(), 2048, Some(&mut shared))
            .unwrap_err(),
        Refusal::Deferred { retry_at: at(1000) }
    );
    assert!(p
        .encode_with(&r2, 500, 1000, limits(), 2048, Some(&mut shared))
        .is_ok());
    assert!(p
        .ctx
        .initiated_completion(r2.handle, Completion::Canceled, at(1500)));
    let r3 = cap_request(3, 0, 1, 1500);
    let mut input_srtt = |now: u64| {
        let mut dst = vec![0u8; 2048];
        let input = EncodeInput {
            request: &r3,
            emitted_at: at(1500),
            srtt_ms: Some(1500),
            limits: limits(),
            now: at(now),
        };
        p.tun
            .pmtu_encode(&mut p.ctx, &mut shared, input, &mut dst)
            .map(|e| e.bytes.len())
    };
    assert_eq!(
        input_srtt(2000).unwrap_err(),
        Refusal::Deferred { retry_at: at(2500) }
    );
    assert!(input_srtt(2500).is_ok());

    // Shared initiation bytes, at full U: 16 KiB of 4000-byte CAP_REQs.
    let mut shared = SharedAdmission::new();
    let big = AmneziaConfig::new(0, 0, 0, 3840);
    let mut peers: Vec<End> = (0..5)
        .map(|_| {
            let mut e = ends(big.clone()).0;
            e.ctx = PmtuControl::new(ControlConfig {
                local_max_u: MAX_U,
                ..control(2, 3)
            })
            .unwrap();
            e
        })
        .collect();
    for p in peers.iter_mut().take(4) {
        assert!(p
            .encode_with(
                &cap_request(1, 3840, 1, 0),
                0,
                0,
                wide(),
                MAX_U as usize,
                Some(&mut shared)
            )
            .is_ok());
    }
    let p = peers.last_mut().unwrap();
    let r = cap_request(1, 3840, 1, 0);
    // 384 bytes left; 3616 more at 16384 B/s is 220.7 ms, rounded up.
    assert_eq!(
        p.encode_with(&r, 0, 220, wide(), MAX_U as usize, Some(&mut shared))
            .unwrap_err(),
        Refusal::Deferred { retry_at: at(221) }
    );
    assert!(p
        .encode_with(&r, 0, 221, wide(), MAX_U as usize, Some(&mut shared))
        .is_ok());

    // The response budget is separate: exhausted initiation does not stop it.
    let mut shared = SharedAdmission::new();
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let mut drain: Vec<End> = (0..10).map(|_| ends(AmneziaConfig::default()).0).collect();
    for p in drain.iter_mut() {
        p.encode_with(
            &cap_request(1, 0, 1, 0),
            0,
            0,
            limits(),
            2048,
            Some(&mut shared),
        )
        .unwrap();
    }
    let wire = a.send(&cap_request(1, 0, 1, 0), 0);
    b.read(&wire, 0);
    assert!(
        b.poll_with(0, limits(), Some(&mut shared)).is_ok(),
        "responses keep their own budget"
    );

    // Per-peer response: 2/s, burst 2. A's three requests each follow the
    // previous one's timeout; B receives them together.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let wires: Vec<Vec<u8>> = (0..3)
        .map(|i| a.send(&cap_request(i + 1, 0, 1, i * 16000), i * 16000))
        .collect();
    for (i, w) in wires.iter().enumerate() {
        let now = 2000 + i as u64;
        let (_, report) = b.read(w, now);
        assert_eq!(report.control, Some(Disposition::Responded));
        match i {
            0 | 1 => {
                b.respond(now);
            }
            _ => assert_eq!(
                b.poll(now).unwrap_err(),
                Refusal::Deferred { retry_at: at(2500) }
            ),
        }
    }
    assert!(b.poll(2500).is_ok());

    // Shared response packets: 100/s burst 100, across responders.
    let mut shared = SharedAdmission::new();
    let mut responders: Vec<End> = (0..101)
        .map(|_| {
            let (mut a, mut b) = ends(AmneziaConfig::default());
            let wire = a.send(&cap_request(1, 0, 1, 0), 0);
            b.read(&wire, 5000);
            b
        })
        .collect();
    for b in responders.iter_mut().take(100) {
        assert!(b.poll_with(5000, limits(), Some(&mut shared)).is_ok());
    }
    let last = responders.last_mut().unwrap();
    assert_eq!(
        last.poll_with(5000, limits(), Some(&mut shared))
            .unwrap_err(),
        Refusal::Deferred { retry_at: at(5010) }
    );

    // Shared response bytes: 64 KiB of 16136-byte ACKs.
    let mut shared = SharedAdmission::new();
    let mut responders: Vec<End> = (0..5)
        .map(|_| {
            // Every bound on a 16136-byte ACK raised: A's advertised receive
            // allowance, and B's response cap and local send bound.
            let (mut a, mut b) = ends(AmneziaConfig::new(0, 0, 0, 16000));
            a.ctx = PmtuControl::new(ControlConfig {
                local_max_u: MAX_U,
                receive_max_u: MAX_U,
                ..control(2, 3)
            })
            .unwrap();
            b.ctx = PmtuControl::new(ControlConfig {
                response_cap_u: MAX_U,
                local_max_u: MAX_U,
                ..control(2, 3)
            })
            .unwrap();
            let wire = a
                .encode_with(
                    &cap_request(1, 16000, 1, 0),
                    0,
                    0,
                    wide(),
                    MAX_U as usize,
                    None,
                )
                .unwrap()
                .0;
            b.read(&wire, 5000);
            b
        })
        .collect();
    for b in responders.iter_mut().take(4) {
        assert!(b.poll_with(5000, wide(), Some(&mut shared)).is_ok());
    }
    // 992 bytes left; 15144 more at 65536 B/s is 231.1 ms, rounded up.
    assert_eq!(
        responders[4]
            .poll_with(5000, wide(), Some(&mut shared))
            .unwrap_err(),
        Refusal::Deferred { retry_at: at(5232) }
    );
    assert!(responders[4]
        .poll_with(5232, wide(), Some(&mut shared))
        .is_ok());
}

#[test]
fn candidate_budget_is_one_call_only() {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    a.limits = Limits::new(1200, 300, 1400).unwrap();
    let rx = negotiate(&mut a, &mut b, 1, 0);
    let (probe, _, report) = probe_exchange(&mut a, &mut b, 2, 1400, rx, 1000);
    assert_eq!(probe.len(), 1400, "only the PROBE uses the candidate cap");
    assert_eq!(report.control, Some(Disposition::Evidence));
    let budget = a.limits.ordinary_budget();
    assert_eq!(
        budget,
        OutputBudget {
            transport: 1200,
            control: 300,
            ordinary_junk_only: false
        }
    );
    let mut dst = vec![0u8; 4096];
    // Data over the transport cap is refused before its nonce.
    let mut data = vec![0u8; 1300];
    data[0] = 0x45;
    let r = Res::from(a.tun.encapsulate_with_budget(&data, &mut dst, budget));
    assert_eq!(r.err(), "OutputBudgetExceeded");
    // A keepalive and fitting data stay within transport.
    let Res::Network(k) = Res::from(a.tun.encapsulate_with_budget(&[], &mut dst, budget)) else {
        panic!()
    };
    assert!(k.len() <= 1200);
    data.truncate(1100);
    let Res::Network(d) = Res::from(a.tun.encapsulate_with_budget(&data, &mut dst, budget)) else {
        panic!()
    };
    assert!(d.len() <= 1200);
    // A handshake within control; over it, refused -- the enabled budget
    // carries no ordinary_junk_only exception, while the legacy one still does.
    let Res::Network(i) = Res::from(
        a.tun
            .format_handshake_initiation_with_budget(&mut dst, true, budget),
    ) else {
        panic!()
    };
    assert!(i.len() <= 300);
    let tight = Limits::new(1200, 100, 1400).unwrap().ordinary_budget();
    let r = Res::from(
        a.tun
            .format_handshake_initiation_with_budget(&mut dst, true, tight),
    );
    assert_eq!(r.err(), "OutputBudgetExceeded");
    let legacy = OutputBudget {
        transport: 1200,
        control: 100,
        ordinary_junk_only: true,
    };
    assert!(matches!(
        Res::from(
            a.tun
                .format_handshake_initiation_with_budget(&mut dst, true, legacy)
        ),
        Res::Network(_)
    ));
    // CAP_REQ uses the control cap, not the candidate cap.
    let cap = cap_request(3, 0, 1, 2000);
    let narrow = Limits::new(1200, 150, 1400).unwrap();
    assert_eq!(
        a.encode_with(&cap, 2000, 2000, narrow, 2048, None)
            .unwrap_err(),
        Refusal::ExceedsLimit {
            required: 160,
            allowed: 150
        }
    );
    // The permission did not persist: the next call's own candidate cap rules.
    let next = probe_request(4, 1400, rx, 1, 3000);
    let lower = Limits::new(1200, 300, 1300).unwrap();
    assert_eq!(
        a.encode_with(&next, 3000, 3000, lower, 4096, None)
            .unwrap_err(),
        Refusal::ExceedsLimit {
            required: 1400,
            allowed: 1300
        }
    );
    // An ACK is bounded by the responder's control cap, never a candidate cap.
    let wire = a.send(&probe_request(5, 1300, rx, 1, 4000), 4000);
    b.read(&wire, 4000);
    let control_only = Limits::new(1472, 100, 1472).unwrap();
    assert_eq!(
        b.poll_with(4000, control_only, None).unwrap_err(),
        Refusal::ExceedsLimit {
            required: 136,
            allowed: 100
        }
    );
}

#[test]
fn mandatory_bootstrap_budget_boundaries() {
    let amnezia = AmneziaConfig::new(20, 24, 28, 32);
    let mut dst = vec![0u8; 4096];
    let lim = |c: u32| Limits::new(1472, c, 1472).unwrap();
    // Initiation, 148 + S1 = 168.
    let mut t = tunnel_with(amnezia.clone(), Default::default());
    let r = Res::from(t.format_handshake_initiation_with_budget(
        &mut dst,
        false,
        lim(167).ordinary_budget(),
    ));
    assert_eq!(r.err(), "OutputBudgetExceeded");
    assert!(
        !t.handshake.has_initiation_pending(),
        "refusal consumed nothing"
    );
    for cap in [168, 169] {
        let Res::Network(init) = Res::from(t.format_handshake_initiation_with_budget(
            &mut dst,
            true,
            lim(cap).ordinary_budget(),
        )) else {
            panic!("cap {}", cap)
        };
        assert_eq!(init.len(), 168);
    }
    // Response, 92 + S2 = 116, refused before authentication and retryable.
    let secret = x25519::StaticSecret::random_from_rng(OsRng);
    let public = x25519::PublicKey::from(&secret);
    let their_secret = x25519::StaticSecret::random_from_rng(OsRng);
    let their_public = x25519::PublicKey::from(&their_secret);
    let mut i = Tunn::new_with_obfuscation(
        secret,
        their_public,
        None,
        None,
        1,
        None,
        Default::default(),
        amnezia.clone(),
    )
    .unwrap();
    let r = Tunn::new_with_obfuscation(
        their_secret,
        public,
        None,
        None,
        2,
        None,
        Default::default(),
        amnezia.clone(),
    )
    .unwrap();
    let mut r = End::new(r, control(2, 3));
    let Res::Network(init) = Res::from(i.format_handshake_initiation(&mut dst, false)) else {
        panic!()
    };
    r.limits = lim(115);
    let (res, report) = r.read(&init, 0);
    assert_eq!(res.err(), "OutputBudgetExceeded");
    assert_eq!(report.accepted, None);
    r.limits = lim(116);
    let (res, _) = r.read(&init, 0);
    let Res::Network(resp) = res else {
        panic!("{:?}", res)
    };
    assert_eq!(resp.len(), 116);
    // CAP_REQ, 160 + S4 = 192.
    let (mut a, mut b) = ends(amnezia.clone());
    let cap = cap_request(1, 32, 1, 0);
    assert_eq!(
        a.encode_with(&cap, 0, 0, lim(191), 4096, None).unwrap_err(),
        Refusal::ExceedsLimit {
            required: 192,
            allowed: 191
        }
    );
    let (wire, _) = a.encode_with(&cap, 0, 0, lim(192), 4096, None).unwrap();
    assert_eq!(wire.len(), 192);
    assert_eq!(counter_of(&a.tun, &wire), 0);
    let sent = Completion::Sent {
        bytes: 192,
        accepted_at: at(0),
    };
    assert!(a.ctx.initiated_completion(cap.handle, sent, at(0)));
    // Its answer is lost below; the next request follows its timeout.
    let wire2 = a.send(&cap_request(2, 32, 1, 16000), 16000);
    assert_eq!(counter_of(&a.tun, &wire2), 1);
    // CAP_ACK, 136 + S4 = 168: over the cap it is suppressed, not retried.
    b.read(&wire, 0);
    assert!(b.poll_with(0, lim(167), None).is_err());
    assert!(!b.ctx.response_pending());
    b.read(&wire2, 1000);
    let (_, _, ack) = b.poll_with(1000, lim(168), None).unwrap();
    assert_eq!(ack.len(), 168);
    assert_eq!(
        counter_of(&b.tun, &ack),
        0,
        "the suppressed ACK took no nonce"
    );
    // A mandatory imitation datagram: refused under its size, kept pending.
    let dns = AmneziaConfig::new(20, 24, 28, 32)
        .with_protocol_imitation(P::Dns, Some("example.com".to_owned()));
    let mut probe_t = tunnel_with(dns.clone(), Default::default());
    let Res::Network(first) = Res::from(probe_t.format_handshake_initiation(&mut dst, false))
    else {
        panic!()
    };
    let size = first.len() as u32;
    let mut t = tunnel_with(dns, Default::default());
    let r = Res::from(t.format_handshake_initiation_with_budget(
        &mut dst,
        false,
        lim(size - 1).ordinary_budget(),
    ));
    assert_eq!(r.err(), "OutputBudgetExceeded");
    for cap in [size, size + 1] {
        let mut t2 = tunnel_with(t.amnezia.clone(), Default::default());
        let Res::Network(item) = Res::from(t2.format_handshake_initiation_with_budget(
            &mut dst,
            false,
            lim(cap).ordinary_budget(),
        )) else {
            panic!("cap {}", cap)
        };
        assert_eq!(item.len() as u32, size);
    }
    let Res::Network(item) = Res::from(t.format_handshake_initiation_with_budget(
        &mut dst,
        false,
        lim(size).ordinary_budget(),
    )) else {
        panic!("the refused item is still owed")
    };
    assert_eq!(item.len() as u32, size);
}

/// A real Noise handshake between two plain tunnels.
fn handshake_pair() -> (Tunn, Tunn) {
    let a_secret = x25519::StaticSecret::random_from_rng(OsRng);
    let a_public = x25519::PublicKey::from(&a_secret);
    let b_secret = x25519::StaticSecret::random_from_rng(OsRng);
    let b_public = x25519::PublicKey::from(&b_secret);
    let mut a = Tunn::new_with_obfuscation(
        a_secret,
        b_public,
        None,
        None,
        1,
        None,
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let mut b = Tunn::new_with_obfuscation(
        b_secret,
        a_public,
        None,
        None,
        2,
        None,
        Default::default(),
        Default::default(),
    )
    .unwrap();
    let mut dst = vec![0u8; 2048];
    let Res::Network(init) = Res::from(a.format_handshake_initiation(&mut dst, false)) else {
        panic!()
    };
    let Res::Network(resp) = Res::from(b.decapsulate(None, &init, &mut dst)) else {
        panic!()
    };
    let Res::Network(keepalive) = Res::from(a.decapsulate(None, &resp, &mut dst)) else {
        panic!()
    };
    assert!(matches!(
        Res::from(b.decapsulate(None, &keepalive, &mut dst)),
        Res::Done
    ));
    (a, b)
}

#[test]
fn control_never_counts_as_application_activity() {
    let (a, b) = handshake_pair();
    let mut a = End::new(a, control(1, 1));
    let mut b = End::new(b, control(1, 1));
    let five = a.tun.timers[TimerName::TimeSessionEstablished] + Duration::from_secs(5);
    a.tun.timers[TimerName::TimeCurrent] = five;
    b.tun.timers[TimerName::TimeCurrent] = five;
    a.tun.timers.rekey_after_current = Duration::ZERO;
    let before = |t: &Tunn| {
        (
            t.timers[TimerName::TimeLastDataPacketSent],
            t.timers[TimerName::TimeLastDataPacketReceived],
            t.stats().1,
            t.stats().2,
        )
    };
    let (a0, b0) = (before(&a.tun), before(&b.tun));
    let sa = a.tun.pmtu_current_session().unwrap();
    let mut rx = [0u8; 16];
    for round in 0..5u64 {
        let now = round * 2000;
        let cap = ProbeRequest {
            binding: Binding {
                peer: 1,
                path: 1,
                session: sa,
                profile: 1,
                evidence: 1,
            },
            ..cap_request(round * 2 + 1, 0, sa, now)
        };
        let wire = a.send(&cap, now);
        b.read(&wire, now);
        let ack = b.respond(now);
        a.read(&ack, now);
        rx = b.entropy.last();
        let p = ProbeRequest {
            binding: cap.binding,
            ..probe_request(round * 2 + 2, 1300, rx, sa, now + 1000)
        };
        let wire = a.send(&p, now + 1000);
        b.read(&wire, now + 1000);
        let ack = b.respond(now + 1000);
        let (_, report) = a.read(&ack, now + 1000);
        assert_eq!(report.control, Some(Disposition::Evidence));
    }
    let _ = rx;
    assert_eq!(before(&a.tun), a0, "no data timers or bytes at the sender");
    assert_eq!(before(&b.tun), b0, "none at the responder");
    assert_eq!(
        a.tun.timers[TimerName::TimeLastPacketSent],
        five,
        "packet-level timer moves"
    );
    assert_eq!(b.tun.timers[TimerName::TimeLastPacketReceived], five);
    let (handshake, keepalive, _) = b.tun.timer_demands();
    assert!(!handshake && !keepalive, "no data-driven demand armed");
    let (handshake, keepalive, _) = a.tun.timer_demands();
    assert!(!handshake && !keepalive);
    // Sustained E alone starts no handshake, even past rekey-after-time.
    let mut dst = vec![0u8; 2048];
    for _ in 0..3 {
        assert!(matches!(
            Res::from(a.tun.update_timers(&mut dst)),
            Res::Done
        ));
    }
    assert!(!a.tun.handshake.has_initiation_pending());
    // Real application data, by contrast, does.
    let mut data = vec![0u8; 100];
    data[0] = 0x45;
    a.tun.timers[TimerName::TimeCurrent] = five + Duration::from_secs(1);
    assert!(matches!(
        Res::from(a.tun.encapsulate(&data, &mut dst)),
        Res::Network(_)
    ));
    assert!(matches!(
        Res::from(a.tun.update_timers(&mut dst)),
        Res::Network(_)
    ));
    assert!(a.tun.handshake.has_initiation_pending());
}

#[test]
fn control_obeys_session_age_and_nonce_limits() {
    // Missing session.
    let mut lone = End::new(
        tunnel_with(AmneziaConfig::default(), Default::default()),
        control(2, 3),
    );
    assert_eq!(
        lone.encode(&cap_request(1, 0, 1, 0), 0, 0).unwrap_err(),
        Refusal::NoUsableSession
    );
    assert_eq!(lone.tun.pmtu_current_session(), None);

    // Transport counter exhaustion: the last nonce is used, then refusal, and
    // E never turns that into a handshake.
    let (mut a, _b) = ends(AmneziaConfig::default());
    let slot = IDX_A as usize % N_SESSIONS;
    a.tun.sessions[slot]
        .as_ref()
        .unwrap()
        .set_sending_counter(REJECT_AFTER_MESSAGES - 1);
    let (wire, _) = a.encode(&cap_request(1, 0, 1, 0), 0, 0).unwrap();
    assert_eq!(counter_of(&a.tun, &wire), REJECT_AFTER_MESSAGES - 1);
    // After that request's local deadline frees the slot:
    assert_eq!(
        a.encode(&cap_request(2, 0, 1, 16000), 16000, 16000)
            .unwrap_err(),
        Refusal::TransportCounterExhausted
    );
    assert!(!a.tun.handshake.has_initiation_pending());

    // Retired: a request on a session that is no longer current.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let wire = a.send(&cap_request(1, 0, 1, 0), 0);
    inject(&mut b.tun, IDX_B + 2, IDX_A + 2, K_AB, K_BA, true);
    let (_, report) = b.read(&wire, 0);
    assert_eq!(report.control, Some(Disposition::Ignored(Ignored::Session)));
    assert!(!b.ctx.response_pending());

    // Session-serial exhaustion: an ambiguous serial binds nothing.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    a.tun.meta.set_next_session_serial(u64::MAX);
    b.tun.meta.set_next_session_serial(u64::MAX);
    assert_eq!(
        inject(&mut a.tun, IDX_A + 2, IDX_B + 2, K_BA, K_AB, true),
        None
    );
    assert_eq!(
        inject(&mut b.tun, IDX_B + 2, IDX_A + 2, K_AB, K_BA, true),
        None
    );
    assert_eq!(
        a.encode(&cap_request(1, 0, u64::MAX, 0), 0, 0).unwrap_err(),
        Refusal::SessionIdentityExhausted
    );
    assert_eq!(a.tun.pmtu_current_session(), None);
    let raw = a.tun.pmtu_seal_raw(&h(1, 128, 1, 0, 0, 1, 0, 1472));
    let (_, report) = b.read(&raw, 0);
    assert_eq!(report.control, Some(Disposition::Ignored(Ignored::Session)));

    // Entropy failure: no record, no response, no reused challenge.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    b.entropy.fail = true;
    let wire = a.send(&cap_request(1, 0, 1, 0), 0);
    let (_, report) = b.read(&wire, 0);
    assert_eq!(
        report.control,
        Some(Disposition::ResponseDropped(Dropped::EntropyFailure))
    );
    assert!(!b.ctx.has_inbound_negotiation() && !b.ctx.response_pending());
    assert_eq!(b.ctx.diagnostics().entropy_failures, 1);
    let mut zero = Script::scripted(&[[0; 16]]);
    assert_eq!(
        fresh_nonce(&mut zero),
        Err(EntropyFailure),
        "an all-zero draw is refused"
    );
    assert!(fresh_nonce(&mut OsEntropy).is_ok());

    // Response handles never wrap.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    b.ctx.set_response_handle(u64::MAX);
    let wire = a.send(&cap_request(1, 0, 1, 0), 0);
    let (_, report) = b.read(&wire, 0);
    assert_eq!(
        report.control,
        Some(Disposition::ResponseDropped(Dropped::Busy))
    );
    assert!(!b.ctx.response_pending());
}

/// Drive A's outbound controller through a real handshake pair until its
/// capability and base settle; `respond` is false for an old/silent peer.
/// Returns the gate history and the time of the last evidence.
fn drive_owner(policy: Policy, respond: bool) -> (End, End, Controller, Vec<bool>, u64) {
    let (a, b) = handshake_pair();
    let mut a = End::new(a, control(1, 1));
    let mut b = End::new(b, control(1, 1));
    let mut c = Controller::new(ctl_config(policy, 0), [0x51; 16]).unwrap();
    let mut gate = Vec::new();
    let change = a.tun.pmtu_sync(&mut a.ctx).expect("first usable session");
    let mut probe = c
        .on_event(
            at(0),
            Event::SessionChanged {
                session: change.session,
                epoch_nonce: [0x52; 16],
            },
        )
        .probe;
    let mut now = 0;
    let mut done = 0;
    while now <= 200_000 {
        // The owner's required-mode gate: a valid write is refused, and
        // reported truthfully, until outbound confirmation.
        let ready = c.status().confirmed.is_some()
            || (policy == Policy::Preferred && c.status().state == State::LocalFallback);
        gate.push(ready);
        if !ready {
            c.on_event(at(now), Event::RealTraffic { accepted: false });
        }
        if let Some(r) = probe.take() {
            let wire = owner_send(&mut a, &mut c, &r, now);
            if respond {
                let (_, report) = b.read(&wire, now + 5);
                assert!(report.control.is_some());
                if let Ok((h, _, ack)) = b.poll(now + 5) {
                    b.ctx.response_completion(
                        h,
                        Completion::Sent {
                            bytes: ack.len() as u32,
                            accepted_at: at(now + 5),
                        },
                        at(now + 5),
                    );
                    let (_, report) = a.read(&ack, now + 10);
                    if report.evidence.is_some() {
                        probe = owner_evidence(&mut c, &report, now + 10).probe;
                        done = now + 10;
                    }
                }
            } else {
                let mut dst = vec![0u8; 2048];
                assert!(
                    matches!(
                        b.tun.decapsulate(None, &wire, &mut dst),
                        TunnResult::Err(super::errors::WireGuardError::InvalidPacket)
                    ),
                    "an old peer drops E as an invalid packet"
                );
            }
        }
        if c.status().confirmed.is_some()
            || matches!(c.status().state, State::Error | State::LocalFallback)
        {
            break;
        }
        now += 500;
        if probe.is_none() {
            probe = c.on_event(at(now), Event::Tick).probe;
        }
    }
    (a, b, c, gate, done)
}

#[test]
fn preferred_required_fake_owner_exchange() {
    // Required with a capable peer: writes blocked, then exactly ready.
    let (mut a, mut b, mut c, gate, done) = drive_owner(Policy::Required, true);
    let s = c.status();
    assert_eq!(s.capability, CapabilityOutcome::Confirmed);
    assert_eq!(s.confirmed, Some(u(1200)));
    assert!(
        !gate.is_empty() && gate.iter().all(|r| !r),
        "blocked until confirmation"
    );
    assert_eq!(a.tun.stats().1, 0, "no application byte before readiness");
    // The first write, at the confirming evidence's own time: the controller
    // is advanced there, the gate checked, and the readiness handoff consumed
    // while it is still valid (see the expiry test for the closed side).
    let deadline = s.readiness_deadline.expect("a bounded handoff").0;
    assert!(done < deadline);
    let wire = owner_write(&mut a, &mut c, &ip_packet(1000), done)
        .expect("the first application write is admitted");
    let (res, report) = b.read(&wire, done);
    assert!(
        matches!(res, Res::Tunnel(ref t) if t.len() == 1000),
        "{:?}",
        res
    );
    assert_eq!(report.control, None);
    // Directional readiness: B's inbound gate is open from A's probe alone;
    // B has no outbound negotiation of its own.
    assert!(b.ctx.inbound_ready());
    assert!(!a.ctx.inbound_ready());
    let s = b.tun.pmtu_current_session().unwrap();
    let b_probe = ProbeRequest {
        binding: Binding {
            peer: 1,
            path: 1,
            session: s,
            profile: 1,
            evidence: 1,
        },
        ..probe_request(1, 1200, RECEIVER, s, 60_000)
    };
    assert_eq!(
        b.encode(&b_probe, 60_000, 60_000).unwrap_err(),
        Refusal::NotNegotiated
    );

    // Preferred with an old peer: three silent attempts, visible bounded fallback.
    let (_, _, c, gate, _) = drive_owner(Policy::Preferred, false);
    let s = c.status();
    assert_eq!(s.capability, CapabilityOutcome::Unconfirmed);
    assert_eq!(s.reason, Reason::CapabilityUnconfirmed);
    assert_eq!((s.state, s.tier), (State::LocalFallback, Tier::L));
    assert_eq!(
        s.operational,
        Some(u(1200)),
        "bounded by the configured fallback"
    );
    assert_eq!(s.confirmed, None);
    assert!(*gate.last().unwrap());

    // Required with an old peer: no alternate tier, data stays blocked.
    let (_, _, c, gate, _) = drive_owner(Policy::Required, false);
    let s = c.status();
    assert_eq!(s.capability, CapabilityOutcome::Unconfirmed);
    assert_eq!(s.state, State::Error);
    assert_eq!(s.operational, None);
    assert!(gate.iter().all(|r| !r));
}

#[test]
fn control_debug_redacts_nonce_material() {
    const SECRET: [u8; 16] = [0xc5; 16];
    let (mut a, mut b) = ends(AmneziaConfig::default());
    b.entropy = Script::scripted(&[SECRET]);
    let cap = ProbeRequest {
        id: ProbeId {
            epoch_nonce: SECRET,
            sequence: 1,
        },
        ..cap_request(1, 0, 1, 0)
    };
    let (wire, serialized) = a.encode(&cap, 0, 0).unwrap();
    a.ctx.initiated_completion(
        cap.handle,
        Completion::Sent {
            bytes: 160,
            accepted_at: at(0),
        },
        at(0),
    );
    let (_, b_report) = b.read(&wire, 0);
    let header = parse(&oracle_open(&K_AB, 0, &wire[16..])).unwrap();
    let mut dst = vec![0u8; 2048];
    let out = b
        .tun
        .pmtu_poll(&mut b.ctx, &mut b.shared, limits(), at(0), &mut dst)
        .unwrap();
    let out_debug = format!("{:?}", out);
    let ack = out.bytes.to_vec();
    let (_, a_report) = a.read(&ack, 1);
    let rendered = [
        format!("{:?}", header),
        format!("{:?}", a.ctx),
        format!("{:?}", b.ctx),
        format!("{:?}", a_report),
        format!("{:?}", b_report),
        format!("{:?}", a_report.evidence.unwrap()),
        format!("{:?}", a_report.evidence.unwrap().event()),
        format!("{:?}", serialized),
        format!("{:?}", cap),
        out_debug,
        format!("{:?}", a.tun.sessions[IDX_A as usize % N_SESSIONS]),
    ];
    for text in &rendered {
        assert!(!text.contains("197"), "nonce bytes leaked: {}", text);
        assert!(!text.contains("65, 65"), "key bytes leaked: {}", text);
        assert!(!text.contains("249, 66, 84"), "plaintext leaked: {}", text);
    }
    assert!(rendered[0].contains("<redacted>"));
}

// ===========================================================================
// Corrections to 0368a06 (coordinator review F1-F5).

fn slot(idx: u32) -> usize {
    idx as usize % N_SESSIONS
}

/// A U = 1200 PROBE plaintext at S4 = 0 under the R3 fixture identity.
fn probe_plain(seq: u64, rx: [u8; 16]) -> Vec<u8> {
    mutate(&h(3, 1168, seq, 1200, 0, 0, 1, 0), |b| {
        b[32..48].copy_from_slice(&rx)
    })
}

/// The transport nonce `t` claims next, read off a keepalive it sends.
fn next_counter(t: &mut Tunn) -> u64 {
    let mut dst = vec![0u8; 4096];
    let Res::Network(k) = Res::from(t.encapsulate(&[], &mut dst)) else {
        panic!("keepalive")
    };
    counter_of(t, &k)
}

fn ip_packet(len: u16) -> Vec<u8> {
    let mut p = vec![0u8; usize::from(len)];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p
}

#[test]
fn retired_session_equal_stamp_cannot_reselect_for_e() {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    assert_eq!(
        b.tun.pmtu_sync(&mut b.ctx),
        Some(SessionChange { session: Some(1) })
    );
    let rx = negotiate(&mut a, &mut b, 1, 0);
    let p = probe_request(2, 1200, rx, 1, 1000);
    let wire = a.send(&p, 1000);
    b.read(&wire, 1000);
    let old_ack = b.respond(1000);
    // Old-pair traffic still in flight at the rekey: a CAP_REQ, a PROBE, data.
    let old_cap = a.tun.pmtu_seal_raw(&h(1, 128, 7, 0, 0, 1, 0, 1472));
    let old_probe = a.tun.pmtu_seal_raw(&probe_plain(8, rx));
    let mut dst = vec![0u8; 4096];
    let Res::Network(old_data) = Res::from(a.tun.encapsulate(&ip_packet(100), &mut dst)) else {
        panic!("data")
    };
    // The rekey lands between two timer polls: one cached stamp for both pairs.
    assert_eq!(
        inject(&mut a.tun, IDX_A + 2, IDX_B + 2, K_BA, K_AB, true),
        Some(2)
    );
    assert_eq!(
        inject(&mut b.tun, IDX_B + 2, IDX_A + 2, K_AB, K_BA, true),
        Some(2)
    );
    for (t, old, new) in [(&a.tun, IDX_A, IDX_A + 2), (&b.tun, IDX_B, IDX_B + 2)] {
        assert_eq!(
            t.timers.session_timers[slot(old)],
            t.timers.session_timers[slot(new)],
            "equal stamps"
        );
    }
    assert_eq!(
        a.tun.pmtu_sync(&mut a.ctx),
        Some(SessionChange { session: Some(2) })
    );
    assert_eq!(
        b.tun.pmtu_sync(&mut b.ctx),
        Some(SessionChange { session: Some(2) })
    );
    // Live discovery state on the newer pair.
    let wire = a.send(&cap_request(3, 0, 2, 2000), 2000);
    let (_, report) = b.read(&wire, 2000);
    assert_eq!(report.control, Some(Disposition::Responded));
    let ack = b.respond(2000);
    let (_, report) = a.read(&ack, 2000);
    assert_eq!(report.control, Some(Disposition::Evidence));
    let rx2 = b.entropy.last();

    // Each delayed old-pair message authenticates, but selects nothing,
    // invalidates nothing and answers nothing.
    for (name, wire, now) in [("CAP_REQ", &old_cap, 2100), ("PROBE", &old_probe, 2200)] {
        let (_, report) = b.read(wire, now);
        assert_eq!(
            report.accepted,
            Some(super::AuthenticatedPacketKind::Transport),
            "{}",
            name
        );
        assert_eq!(
            report.control,
            Some(Disposition::Ignored(Ignored::Session)),
            "{}",
            name
        );
        assert_eq!(b.tun.pmtu_current_session(), Some(2), "{}", name);
        assert_eq!(b.ctx.take_session_change(), None, "{}", name);
        assert!(b.ctx.has_inbound_negotiation(), "{}", name);
        assert!(
            !b.ctx.inbound_ready() && !b.ctx.response_pending(),
            "{}",
            name
        );
    }
    let (_, report) = a.read(&old_ack, 2300);
    assert_eq!(report.control, Some(Disposition::Ignored(Ignored::Session)));
    assert_eq!(report.evidence, None);
    assert_eq!(a.tun.pmtu_current_session(), Some(2));
    assert_eq!(a.ctx.take_session_change(), None);
    // Old-pair data is still delivered, but in enabled operation it does not
    // reselect the retired pair either.
    let (res, report) = b.read(&old_data, 2400);
    assert!(matches!(res, Res::Tunnel(_)), "{:?}", res);
    assert_eq!(report.control, None);
    assert_eq!(b.tun.pmtu_current_session(), Some(2));
    assert_eq!(b.ctx.take_session_change(), None);
    // The newer negotiation survived all of it.
    let probe = probe_request(4, 1200, rx2, 2, 3000);
    let wire = a.send(&probe, 3000);
    let (_, report) = b.read(&wire, 3000);
    assert_eq!(report.control, Some(Disposition::Responded));
    assert!(b.ctx.inbound_ready());
    let ack = b.respond(3000);
    let (_, report) = a.read(&ack, 3000);
    assert_eq!(report.evidence, Some(expected_ack(&probe, 3000, 1200)));

    // Disabled, and without a context, the legacy tie rule is unchanged.
    for disabled in [true, false] {
        let (mut a, mut b) = ends(AmneziaConfig::default());
        let Res::Network(old_data) = Res::from(a.tun.encapsulate(&ip_packet(100), &mut dst)) else {
            panic!("data")
        };
        inject(&mut b.tun, IDX_B + 2, IDX_A + 2, K_AB, K_BA, true);
        assert_eq!(b.tun.pmtu_current_session(), Some(2));
        let res = if disabled {
            b.ctx = PmtuControl::new(ControlConfig {
                enabled: false,
                ..control(2, 3)
            })
            .unwrap();
            b.read(&old_data, 0).0
        } else {
            Res::from(b.tun.decapsulate(None, &old_data, &mut dst))
        };
        assert!(matches!(res, Res::Tunnel(_)), "{:?}", res);
        assert_eq!(
            b.tun.pmtu_current_session(),
            Some(1),
            "legacy reselects on a tie"
        );
    }
}

#[test]
fn newer_session_still_becomes_current_through_e() {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    assert_eq!(
        b.tun.pmtu_sync(&mut b.ctx),
        Some(SessionChange { session: Some(1) })
    );
    negotiate(&mut a, &mut b, 1, 0);
    assert!(b.ctx.has_inbound_negotiation());
    // A completed a rekey; B stored the new pair as responder and has not yet
    // received on it. The stamps are equal, as in the retired case.
    inject(&mut a.tun, IDX_A + 2, IDX_B + 2, K_BA, K_AB, true);
    inject(&mut b.tun, IDX_B + 2, IDX_A + 2, K_AB, K_BA, false);
    assert_eq!(
        b.tun.timers.session_timers[slot(IDX_B)],
        b.tun.timers.session_timers[slot(IDX_B + 2)]
    );
    assert_eq!(
        a.tun.pmtu_sync(&mut a.ctx),
        Some(SessionChange { session: Some(2) })
    );
    assert_eq!(b.tun.pmtu_sync(&mut b.ctx), None);
    let wire = a.send(&cap_request(2, 0, 2, 1000), 1000);
    let (_, report) = b.read(&wire, 1000);
    assert_eq!(report.control, Some(Disposition::Responded));
    assert_eq!(b.tun.pmtu_current_session(), Some(2));
    assert_eq!(
        b.ctx.take_session_change(),
        Some(SessionChange { session: Some(2) }),
        "the forward change is reported once"
    );
    assert!(
        b.ctx.has_inbound_negotiation(),
        "the record now bound to the new pair"
    );
    let ack = b.respond(1000);
    assert_eq!(le32(&ack, 4), IDX_A + 2, "answered on the new pair");
    let (_, report) = a.read(&ack, 1000);
    assert_eq!(report.control, Some(Disposition::Evidence));
}

#[test]
#[cfg(feature = "mock-instant")]
fn real_rekey_cannot_reselect_retired_same_tick() {
    use mock_instant::thread_local::MockClock;
    let (a, b) = handshake_pair();
    let mut a = End::new(a, control(1, 1));
    let mut b = End::new(b, control(1, 1));
    let bind = |session: u64| Binding {
        peer: 1,
        path: 1,
        session,
        profile: 1,
        evidence: 1,
    };
    let old_a = a.tun.pmtu_current_session().unwrap();
    let old_b = b.tun.pmtu_current_session().unwrap();
    let old_slot = b.tun.current % N_SESSIONS;
    assert_eq!(
        b.tun.pmtu_sync(&mut b.ctx),
        Some(SessionChange {
            session: Some(old_b)
        })
    );
    let cap = ProbeRequest {
        binding: bind(old_a),
        ..cap_request(1, 0, old_a, 0)
    };
    let delayed = a.send(&cap, 0);
    // A real second handshake between two timer polls: time moves for the
    // handshake, but the cached Noise stamp does not.
    let stamp = b.tun.timers[TimerName::TimeCurrent];
    MockClock::advance(Duration::from_secs(1));
    let mut dst = vec![0u8; 2048];
    let Res::Network(init) = Res::from(a.tun.format_handshake_initiation(&mut dst, true)) else {
        panic!("initiation")
    };
    let Res::Network(reply) = Res::from(b.tun.decapsulate(None, &init, &mut dst)) else {
        panic!("response")
    };
    let Res::Network(keepalive) = Res::from(a.tun.decapsulate(None, &reply, &mut dst)) else {
        panic!("keepalive")
    };
    assert!(matches!(
        Res::from(b.tun.decapsulate(None, &keepalive, &mut dst)),
        Res::Done
    ));
    let new_b = b.tun.pmtu_current_session().unwrap();
    let new_slot = b.tun.current % N_SESSIONS;
    assert!(new_b > old_b);
    assert_eq!(b.tun.timers[TimerName::TimeCurrent], stamp);
    assert_eq!(
        b.tun.timers.session_timers[old_slot], b.tun.timers.session_timers[new_slot],
        "the equal-tick rekey"
    );
    assert_eq!(
        b.tun.pmtu_sync(&mut b.ctx),
        Some(SessionChange {
            session: Some(new_b)
        })
    );
    let (_, report) = b.read(&delayed, 100);
    assert_eq!(report.control, Some(Disposition::Ignored(Ignored::Session)));
    assert_eq!(b.tun.pmtu_current_session(), Some(new_b));
    assert_eq!(b.ctx.take_session_change(), None);
    assert!(!b.ctx.response_pending() && !b.ctx.has_inbound_negotiation());
    // The newer pair negotiates normally.
    let new_a = a.tun.pmtu_current_session().unwrap();
    assert_eq!(
        a.tun.pmtu_sync(&mut a.ctx),
        Some(SessionChange {
            session: Some(new_a)
        })
    );
    let cap = ProbeRequest {
        binding: bind(new_a),
        ..cap_request(2, 0, new_a, 1000)
    };
    let wire = a.send(&cap, 1000);
    let (_, report) = b.read(&wire, 1000);
    assert_eq!(report.control, Some(Disposition::Responded));
    let ack = b.respond(1000);
    let (_, report) = a.read(&ack, 1000);
    assert_eq!(report.control, Some(Disposition::Evidence));
}

/// The one response bound a case pins; every other bound stays wider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pinned {
    /// The responder's local send bound.
    Local,
    /// The requester's advertised receive allowance.
    Peer,
    /// The responder's conservative response cap.
    Cap,
    /// The host's per-call control cap at serialization.
    Call,
}

fn pinned_ends(amnezia: AmneziaConfig, pinned: Pinned, u: u32) -> (End, End) {
    let (mut a, mut b) = ends(amnezia);
    let pick = |p: Pinned| if pinned == p { u } else { MAX_U };
    let wide_config = ControlConfig {
        receive_max_u: MAX_U,
        local_max_u: MAX_U,
        response_cap_u: MAX_U,
        ..control(2, 3)
    };
    a.ctx = PmtuControl::new(ControlConfig {
        receive_max_u: pick(Pinned::Peer),
        ..wide_config
    })
    .unwrap();
    b.ctx = PmtuControl::new(ControlConfig {
        local_max_u: pick(Pinned::Local),
        response_cap_u: pick(Pinned::Cap),
        ..wide_config
    })
    .unwrap();
    a.limits = wide();
    b.limits = wide();
    (a, b)
}

#[test]
fn response_bounds_cap_ack_through_receive_and_poll() {
    for s4 in [0u32, 64] {
        let ack_u = 136 + s4;
        for pinned in [Pinned::Local, Pinned::Peer, Pinned::Cap, Pinned::Call] {
            for limit in [ack_u - 1, ack_u, ack_u + 1] {
                let case = format!("S4 {} {:?} {}", s4, pinned, limit);
                let (mut a, mut b) =
                    pinned_ends(AmneziaConfig::new(0, 0, 0, s4 as u16), pinned, limit);
                let call_u = if pinned == Pinned::Call { limit } else { MAX_U };
                let call = Limits::new(MAX_U, call_u, MAX_U).unwrap();
                let wire = a.send(&cap_request(1, s4, 1, 0), 0);
                let (_, report) = b.read(&wire, 0);
                if limit < ack_u {
                    if pinned == Pinned::Call {
                        assert_eq!(report.control, Some(Disposition::Responded), "{}", case);
                        assert_eq!(
                            b.poll_with(0, call, None).unwrap_err(),
                            Refusal::ExceedsLimit {
                                required: ack_u,
                                allowed: limit
                            },
                            "{}",
                            case
                        );
                    } else {
                        assert_eq!(
                            report.control,
                            Some(Disposition::ResponseDropped(Dropped::Oversize)),
                            "{}",
                            case
                        );
                    }
                    assert!(!b.ctx.response_pending(), "{}", case);
                    assert_eq!(b.ctx.diagnostics().response_oversize, 1, "{}", case);
                    assert_eq!(next_counter(&mut b.tun), 0, "{}: no nonce claimed", case);
                } else {
                    assert_eq!(report.control, Some(Disposition::Responded), "{}", case);
                    let (_, kind, ack) = b.poll_with(0, call, None).unwrap();
                    assert_eq!((kind, ack.len() as u32), (Kind::CapAck, ack_u), "{}", case);
                    assert_eq!(counter_of(&b.tun, &ack), 0, "{}", case);
                    let (_, report) = a.read(&ack, 1);
                    assert_eq!(report.control, Some(Disposition::Evidence), "{}", case);
                }
            }
        }
    }
    // Too small a destination stays a retryable refusal, distinct from a drop.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let wire = a.send(&cap_request(1, 0, 1, 0), 0);
    b.read(&wire, 0);
    let mut dst = vec![0u8; 135];
    assert_eq!(
        b.tun
            .pmtu_poll(&mut b.ctx, &mut b.shared, limits(), at(0), &mut dst)
            .unwrap_err(),
        Refusal::DestinationTooSmall {
            required: 136,
            allowed: 135
        }
    );
    assert!(b.ctx.response_pending());
    let (_, _, ack) = b.poll(0).unwrap();
    assert_eq!(counter_of(&b.tun, &ack), 0);
}

#[test]
fn response_bounds_probe_ack_and_retained_peer_allowance() {
    // The per-call control cap, through receive, queue and poll.
    for limit in [135u32, 136, 137] {
        let (mut a, mut b) = ends(AmneziaConfig::default());
        let rx = negotiate(&mut a, &mut b, 1, 0);
        let wire = a.send(&probe_request(2, 1200, rx, 1, 1000), 1000);
        let (_, report) = b.read(&wire, 1000);
        assert_eq!(report.control, Some(Disposition::Responded));
        let call = Limits::new(1472, limit, 1472).unwrap();
        if limit < 136 {
            assert_eq!(
                b.poll_with(1000, call, None).unwrap_err(),
                Refusal::ExceedsLimit {
                    required: 136,
                    allowed: limit
                }
            );
            assert!(!b.ctx.response_pending());
            assert_eq!(
                next_counter(&mut b.tun),
                1,
                "CAP_ACK took 0, the refusal none"
            );
        } else {
            let (_, kind, ack) = b.poll_with(1000, call, None).unwrap();
            assert_eq!((kind, ack.len()), (Kind::ProbeAck, 136), "{}", limit);
            assert_eq!(counter_of(&b.tun, &ack), 1);
            let (_, report) = a.read(&ack, 1000);
            assert_eq!(report.control, Some(Disposition::Evidence));
        }
    }
    // The configured bounds and the allowance the requester advertised in its
    // CAP_REQ still bound a later PROBE_ACK. So that one bound decides, both
    // ends grow S4 0 -> 8 (PROBE_ACK 144) after the 136-byte CAP_ACK, as an
    // owner that has not yet reported the profile change would leave them.
    for pinned in [Pinned::Local, Pinned::Peer, Pinned::Cap] {
        for limit in [143u32, 144, 145] {
            let case = format!("{:?} {}", pinned, limit);
            let (mut a, mut b) = pinned_ends(AmneziaConfig::default(), pinned, limit);
            let rx = negotiate(&mut a, &mut b, 1, 0);
            let grown = AmneziaConfig::new(0, 0, 0, 8);
            a.tun
                .apply_obfuscation(ObfuscationRanges::default(), grown.clone());
            b.tun.apply_obfuscation(ObfuscationRanges::default(), grown);
            let wire = a.send(&probe_request(2, 1200, rx, 1, 1000), 1000);
            let (_, report) = b.read(&wire, 1000);
            if limit < 144 {
                assert_eq!(
                    report.control,
                    Some(Disposition::ResponseDropped(Dropped::Oversize)),
                    "{}",
                    case
                );
                assert!(!b.ctx.response_pending(), "{}", case);
                assert_eq!(b.ctx.diagnostics().response_oversize, 1, "{}", case);
                assert_eq!(next_counter(&mut b.tun), 1, "{}: no nonce claimed", case);
            } else {
                assert_eq!(report.control, Some(Disposition::Responded), "{}", case);
                let (_, kind, ack) = b.poll(1000).unwrap();
                assert_eq!((kind, ack.len()), (Kind::ProbeAck, 144), "{}", case);
                assert_eq!(counter_of(&b.tun, &ack), 1, "{}", case);
                let (_, report) = a.read(&ack, 1000);
                assert_eq!(report.control, Some(Disposition::Evidence), "{}", case);
            }
        }
    }
}

/// Stage A's capability with the unchanged controller: CAP_REQ serialized at
/// 0 (no Sent yet), B's CAP_ACK read by A at 20 and handed to the controller.
fn early_cap_ack() -> (End, End, Controller, ProbeRequest) {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let (mut c, cap) = fixture_controller(Policy::Required, 0, 1);
    let (wire, serialized) = a.encode(&cap, 0, 0).unwrap();
    assert_eq!(c.on_event(at(0), serialized).error, None);
    b.read(&wire, 10);
    let ack = b.respond(10);
    let (_, report) = a.read(&ack, 20);
    assert_eq!(report.control, Some(Disposition::Evidence));
    assert_eq!(owner_evidence(&mut c, &report, 20).error, None);
    assert_eq!(c.status().capability, CapabilityOutcome::Pending);
    (a, b, c, cap)
}

/// After a full capability, stage the base probe the same way: serialized at
/// 1000, its PROBE_ACK read by A at 1010 before any Sent.
fn early_probe_ack() -> (End, End, Controller, ProbeRequest) {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let (mut c, cap) = fixture_controller(Policy::Required, 0, 1);
    let wire = owner_send(&mut a, &mut c, &cap, 0);
    b.read(&wire, 10);
    let ack = b.respond(10);
    let (_, report) = a.read(&ack, 20);
    owner_evidence(&mut c, &report, 20);
    let probe = c.on_event(at(1000), Event::Tick).probe.expect("base probe");
    let (wire, serialized) = a.encode(&probe, 1000, 1000).unwrap();
    assert_eq!(c.on_event(at(1000), serialized).error, None);
    b.read(&wire, 1005);
    let ack = b.respond(1005);
    let (_, report) = a.read(&ack, 1010);
    assert_eq!(report.evidence, Some(expected_ack(&probe, 1010, 1200)));
    assert_eq!(owner_evidence(&mut c, &report, 1010).error, None);
    assert_eq!(c.status().confirmed, None, "held until its Sent");
    (a, b, c, probe)
}

#[test]
fn early_acks_keep_initiated_completion_live() {
    // CAP_ACK before Sent.
    let (mut a, mut b, mut c, cap) = early_cap_ack();
    assert_eq!(
        a.ctx.initiated_handle(),
        Some(cap.handle),
        "the request still awaits its Sent"
    );
    // An authentic second copy of that CAP_ACK is no second evidence.
    let copy = b
        .tun
        .pmtu_seal_raw(&h(2, 104, cap.id.sequence, 0, 0, 1, 1, 1472));
    let (_, report) = a.read(&copy, 21);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::Duplicate))
    );
    assert_eq!(report.evidence, None);
    // The delayed full Sent: accepted at 5, reported at 25, to both owners.
    let sent = Completion::Sent {
        bytes: 160,
        accepted_at: at(5),
    };
    assert!(
        a.ctx.initiated_completion(cap.handle, sent, at(25)),
        "a valid delayed completion"
    );
    assert_eq!(c.on_event(at(25), sent_event(&cap, 5)).error, None);
    assert_eq!(c.status().capability, CapabilityOutcome::Confirmed);
    assert_eq!(a.ctx.initiated_handle(), None, "evidence and Sent: done");
    assert!(
        !a.ctx.initiated_completion(cap.handle, sent, at(26)),
        "once"
    );

    // PROBE_ACK before Sent, on the negotiation that Sent confirmed.
    let probe = c.on_event(at(1000), Event::Tick).probe.expect("base probe");
    let (wire, serialized) = a.encode(&probe, 1000, 1000).unwrap();
    assert_eq!(c.on_event(at(1000), serialized).error, None);
    b.read(&wire, 1005);
    let ack = b.respond(1005);
    let (_, report) = a.read(&ack, 1010);
    assert_eq!(report.evidence, Some(expected_ack(&probe, 1010, 1200)));
    assert_eq!(owner_evidence(&mut c, &report, 1010).error, None);
    assert_eq!(c.status().confirmed, None, "no promotion before Sent");
    assert_eq!(a.ctx.initiated_handle(), Some(probe.handle));
    let copy = b
        .tun
        .pmtu_seal_raw(&h(4, 104, probe.id.sequence, 1200, 1200, 0, 1, 0));
    let (_, report) = a.read(&copy, 1011);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::Duplicate))
    );
    assert_eq!(report.evidence, None);
    let sent = Completion::Sent {
        bytes: 1200,
        accepted_at: at(1002),
    };
    assert!(a.ctx.initiated_completion(probe.handle, sent, at(1020)));
    assert_eq!(c.on_event(at(1020), sent_event(&probe, 1002)).error, None);
    assert_eq!(c.status().confirmed, Some(u(1200)));
    assert_eq!(a.ctx.initiated_handle(), None);
    assert!(!a.ctx.initiated_completion(probe.handle, sent, at(1021)));
}

#[derive(Clone, Copy, Debug)]
enum Outcome {
    Refused,
    Unknown,
    Canceled,
    Short,
    Deadline,
    Invalidated,
    /// A Sent whose acceptance follows the early ACK's arrival.
    AcceptedAfterArrival,
}

/// Report `outcome` for the early-acknowledged `r` (emitted at `emitted`, its
/// ACK read at `arrival`) to both the context and the controller, checking the
/// context's return value. Returns the time from which the slot is free.
fn finish(
    a: &mut End,
    c: &mut Controller,
    r: &ProbeRequest,
    emitted: u64,
    arrival: u64,
    outcome: Outcome,
) -> u64 {
    let t = arrival + 5;
    let bytes = r.target.get();
    let sent = |bytes: u32, accepted: u64| Completion::Sent {
        bytes,
        accepted_at: at(accepted),
    };
    let fail = |c: &mut Controller, failure: LocalFailure| {
        let event = Event::LocalFailure {
            binding: r.binding,
            handle: r.handle,
            failure,
        };
        assert_eq!(c.on_event(at(t), event).error, None);
    };
    match outcome {
        Outcome::Refused => {
            assert!(a
                .ctx
                .initiated_completion(r.handle, Completion::Refused, at(t)));
            fail(c, LocalFailure::Refused);
            t
        }
        Outcome::Unknown => {
            assert!(a
                .ctx
                .initiated_completion(r.handle, Completion::OutcomeUnknown, at(t)));
            fail(c, LocalFailure::OutcomeUnknown);
            t
        }
        Outcome::Canceled => {
            assert!(a
                .ctx
                .initiated_completion(r.handle, Completion::Canceled, at(t)));
            t
        }
        Outcome::Short => {
            assert!(a
                .ctx
                .initiated_completion(r.handle, sent(bytes - 1, emitted), at(t)));
            let event = Event::Sent {
                binding: r.binding,
                handle: r.handle,
                bytes: bytes - 1,
                accepted_at: at(emitted),
            };
            assert_eq!(c.on_event(at(t), event).error, None);
            t
        }
        Outcome::Deadline => {
            let d = r.local_deadline.0;
            assert!(
                !a.ctx
                    .initiated_completion(r.handle, sent(bytes, emitted), at(d)),
                "dead exactly at its deadline"
            );
            c.on_event(at(d), sent_event(r, emitted));
            c.on_event(at(d), Event::Tick);
            d
        }
        Outcome::Invalidated => {
            assert!(a.ctx.path_changed(5));
            assert!(!a
                .ctx
                .initiated_completion(r.handle, sent(bytes, emitted), at(t)));
            let event = Event::PathChanged {
                path: 5,
                config: ctl_config(Policy::Required, 0),
                epoch_nonce: [0x77; 16],
            };
            assert_eq!(c.on_event(at(t), event).error, None);
            t
        }
        Outcome::AcceptedAfterArrival => {
            assert!(a
                .ctx
                .initiated_completion(r.handle, sent(bytes, arrival + 1), at(t)));
            c.on_event(at(t), sent_event(r, arrival + 1));
            assert_eq!(
                a.ctx.initiated_handle(),
                Some(r.handle),
                "the attempt stays live to its network deadline"
            );
            arrival + 1 + (r.local_deadline.0 - emitted)
        }
    }
}

#[test]
fn early_acks_then_terminal_outcomes_revive_nothing() {
    use Outcome::*;
    for outcome in [
        Refused,
        Unknown,
        Canceled,
        Short,
        Deadline,
        Invalidated,
        AcceptedAfterArrival,
    ] {
        // Early CAP_ACK: its tentative negotiation dies with its send.
        let (mut a, _b, mut c, cap) = early_cap_ack();
        let free = finish(&mut a, &mut c, &cap, 0, 20, outcome);
        assert_ne!(
            c.status().capability,
            CapabilityOutcome::Confirmed,
            "{:?}",
            outcome
        );
        let later = free + 1000;
        assert!(
            !a.ctx.initiated_completion(
                cap.handle,
                Completion::Sent {
                    bytes: 160,
                    accepted_at: at(5)
                },
                at(later)
            ),
            "{:?}: no late revival",
            outcome
        );
        assert_eq!(a.ctx.initiated_handle(), None, "{:?}", outcome);
        let mut p = probe_request(50, 1200, RECEIVER, 1, later);
        p.binding.path = a.ctx.path();
        assert_eq!(
            a.encode(&p, later, later).unwrap_err(),
            Refusal::NotNegotiated,
            "{:?}: the early receipt left nothing usable",
            outcome
        );

        // Early PROBE_ACK: never promoted.
        let (mut a, _b, mut c, probe) = early_probe_ack();
        let free = finish(&mut a, &mut c, &probe, 1000, 1010, outcome);
        let later = free + 1000;
        c.on_event(at(later), Event::Tick);
        assert_eq!(c.status().confirmed, None, "{:?}", outcome);
        assert!(
            !a.ctx.initiated_completion(
                probe.handle,
                Completion::Sent {
                    bytes: 1200,
                    accepted_at: at(1002)
                },
                at(later)
            ),
            "{:?}",
            outcome
        );
        assert_eq!(a.ctx.initiated_handle(), None, "{:?}", outcome);
    }
}

#[test]
fn occupied_initiated_slot_refuses_other_handles() {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let first = cap_request(1, 0, 1, 0);
    let (wire, _) = a.encode(&first, 0, 0).unwrap();
    let shared = a.shared.clone();
    let second = cap_request(2, 0, 1, 1000);
    assert_eq!(
        a.encode(&second, 1000, 1000).unwrap_err(),
        Refusal::InitiationBusy
    );
    assert_eq!(a.shared, shared, "no shared rate accounting");
    assert_eq!(a.ctx.initiated_handle(), Some(first.handle));
    assert_eq!(
        a.encode(&first, 0, 1000).unwrap_err(),
        Refusal::AlreadySerialized
    );
    // Sent but unacknowledged is still occupied.
    assert!(a.ctx.initiated_completion(
        first.handle,
        Completion::Sent {
            bytes: 160,
            accepted_at: at(1000)
        },
        at(1000)
    ));
    assert_eq!(
        a.encode(&second, 1000, 1000).unwrap_err(),
        Refusal::InitiationBusy
    );
    // The original bytes still complete the original request.
    b.read(&wire, 1000);
    let ack = b.respond(1000);
    let (_, report) = a.read(&ack, 1001);
    assert_eq!(report.control, Some(Disposition::Evidence));
    let (next, _) = a.encode(&second, 1000, 1001).unwrap();
    assert_eq!(
        counter_of(&a.tun, &next),
        1,
        "the refusals claimed no nonce"
    );
    // A released handle is never re-encrypted.
    assert!(a
        .ctx
        .initiated_completion(second.handle, Completion::Canceled, at(1001)));
    assert_eq!(
        a.encode(&first, 1000, 1001).unwrap_err(),
        Refusal::AlreadySerialized
    );

    // Each legitimate end of a request frees the slot for the next one.
    let mut now = 10_000;
    for (seq, end) in [
        (3u64, Some(Completion::Canceled)),
        (4, Some(Completion::Refused)),
        (5, Some(Completion::OutcomeUnknown)),
        (
            6,
            Some(Completion::Sent {
                bytes: 159,
                accepted_at: at(0),
            }),
        ),
        (7, None),
    ] {
        let r = cap_request(seq, 0, 1, now);
        a.encode(&r, now, now).unwrap();
        let blocked = cap_request(seq + 100, 0, 1, now);
        assert_eq!(
            a.encode(&blocked, now, now).unwrap_err(),
            Refusal::InitiationBusy,
            "seq {}",
            seq
        );
        now = match end {
            Some(Completion::Sent { bytes, .. }) => {
                let short = Completion::Sent {
                    bytes,
                    accepted_at: at(now),
                };
                assert!(a.ctx.initiated_completion(r.handle, short, at(now)));
                now
            }
            Some(end) => {
                assert!(a.ctx.initiated_completion(r.handle, end, at(now)));
                now
            }
            None => r.local_deadline.0,
        };
        assert!(!a.ctx.may_send_initiated(r.handle, at(now)), "seq {}", seq);
        assert_eq!(a.ctx.initiated_handle(), None, "seq {}", seq);
        now += 1000;
    }
}

#[test]
fn unimplemented_versions_are_never_offered_or_activated() {
    for mask in [0u32, 2, 3, 0x8000_0000, u32::MAX] {
        let config = ControlConfig {
            supported_versions: mask,
            ..control(2, 3)
        };
        assert!(PmtuControl::new(config).is_none(), "mask {:#x}", mask);
    }
    assert!(PmtuControl::new(control(2, 3)).is_some());

    // An external peer offering only protocol 2: authenticated
    // no-common-version, and its challenge opens no protocol-1 gate.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let offer = a.tun.pmtu_seal_raw(&h(1, 128, 1, 0, 0, 2, 0, 1472));
    let (_, report) = b.read(&offer, 0);
    assert_eq!(report.control, Some(Disposition::Responded));
    assert!(!b.ctx.has_inbound_negotiation());
    let ack = b.respond(0);
    let reply = parse(&oracle_open(&K_BA, le64(&ack, 8), &ack[16..])).unwrap();
    assert_eq!((reply.supported_versions, reply.selected_version), (1, 0));
    let wire = a.tun.pmtu_seal_raw(&probe_plain(2, b.entropy.last()));
    let (_, report) = b.read(&wire, 1000);
    assert_eq!(
        report.control,
        Some(Disposition::Ignored(Ignored::NotNegotiated))
    );
    assert!(!b.ctx.inbound_ready() && !b.ctx.response_pending());

    // An external peer offering {1, 2}: the only implemented one is selected.
    let offer = a.tun.pmtu_seal_raw(&h(1, 128, 3, 0, 0, 3, 0, 1472));
    let (_, report) = b.read(&offer, 2000);
    assert_eq!(report.control, Some(Disposition::Responded));
    let ack = b.respond(2000);
    let reply = parse(&oracle_open(&K_BA, le64(&ack, 8), &ack[16..])).unwrap();
    assert_eq!(reply.selected_version, 1);
    let wire = a.tun.pmtu_seal_raw(&probe_plain(4, b.entropy.last()));
    let (_, report) = b.read(&wire, 3000);
    assert_eq!(report.control, Some(Disposition::Responded));
    assert!(b.ctx.inbound_ready());

    // An external responder claiming to select protocol 2 activates nothing.
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let _ = a.send(&cap_request(1, 0, 1, 0), 0);
    for (now, lie) in [
        (1, h(2, 104, 1, 0, 0, 3, 2, 1472)),
        (2, h(2, 104, 1, 0, 0, 2, 2, 1472)),
    ] {
        let wire = b.tun.pmtu_seal_raw(&lie);
        let (_, report) = a.read(&wire, now);
        assert_eq!(
            report.control,
            Some(Disposition::Ignored(Ignored::InconsistentVersion))
        );
        assert_eq!(report.evidence, None);
    }
    let p = probe_request(2, 1200, RECEIVER, 1, 16000);
    assert_eq!(
        a.encode(&p, 16000, 16000).unwrap_err(),
        Refusal::NotNegotiated
    );
}

/// The required-mode owner's application write at `now`: advance the
/// controller first, then encrypt only while the current gate is open, and
/// report the write truthfully either way.
fn owner_write(a: &mut End, c: &mut Controller, data: &[u8], now: u64) -> Option<Vec<u8>> {
    assert_eq!(c.on_event(at(now), Event::Tick).error, None);
    let s = c.status();
    let Some(cap) = s.confirmed.and(s.operational) else {
        c.on_event(at(now), Event::RealTraffic { accepted: false });
        return None;
    };
    let budget = Limits::new(cap.get(), 1472, 1472)
        .unwrap()
        .ordinary_budget();
    let mut dst = vec![0u8; 4096];
    let Res::Network(wire) = Res::from(a.tun.encapsulate_with_budget(data, &mut dst, budget))
    else {
        panic!("an admitted write")
    };
    c.on_event(at(now), Event::RealTraffic { accepted: true });
    Some(wire)
}

#[test]
fn required_write_at_or_after_readiness_expiry_is_blocked() {
    let data = ip_packet(1000);
    for (offset, open) in [(-1i64, true), (0, false), (1, false)] {
        let (mut a, mut b, mut c, _, _) = drive_owner(Policy::Required, true);
        let deadline = c.status().readiness_deadline.expect("a bounded handoff").0;
        let now = (deadline as i64 + offset) as u64;
        // Bracket the write with two keepalives: their counters show whether
        // anything was encrypted in between.
        let before = next_counter(&mut a.tun);
        let bytes = a.tun.stats().1;
        let data_sent = a.tun.timers[TimerName::TimeLastDataPacketSent];
        let wire = owner_write(&mut a, &mut c, &data, now);
        let s = c.status();
        if open {
            let wire = wire.expect("one millisecond inside the handoff");
            let (res, _) = b.read(&wire, now);
            assert!(matches!(res, Res::Tunnel(ref t) if t.len() == 1000));
            assert_eq!(s.confirmed, Some(u(1200)));
            assert_eq!(next_counter(&mut a.tun), before + 2);
        } else {
            assert!(wire.is_none(), "offset {}", offset);
            assert_eq!(s.confirmed, None, "offset {}", offset);
            assert_eq!(s.effective_inner, None);
            assert_eq!(s.reason, Reason::ReadinessHandoffExpired);
            // A retained operational cap is recovery input, not permission.
            assert_eq!(a.tun.stats().1, bytes, "no application byte counted");
            assert_eq!(a.tun.timers[TimerName::TimeLastDataPacketSent], data_sent);
            assert_eq!(next_counter(&mut a.tun), before + 1, "nothing encrypted");
        }
    }
}

#[test]
#[cfg(feature = "mock-instant")]
fn noise_timer_path_retires_aged_sessions_before_e() {
    use mock_instant::thread_local::MockClock;
    let (a, b) = handshake_pair();
    let mut a = End::new(a, control(1, 1));
    let mut b = End::new(b, control(1, 1));
    let s = a.tun.pmtu_current_session().unwrap();
    let bind = Binding {
        peer: 1,
        path: 1,
        session: s,
        profile: 1,
        evidence: 1,
    };
    let delayed = a.send(
        &ProbeRequest {
            binding: bind,
            ..cap_request(1, 0, s, 0)
        },
        0,
    );
    MockClock::advance(Duration::from_secs(181));
    // A later control time is not Noise's key-age clock: E reads the cached
    // TimeCurrent, which only the timer path refreshes. The owner's
    // prerequisite is to drive that path, under its finite budget.
    let mut dst = vec![0u8; 2048];
    for t in [&mut a.tun, &mut b.tun] {
        let _ = t.update_timers_with_budget(&mut dst, limits().ordinary_budget());
    }
    assert_eq!(a.tun.pmtu_current_session(), None, "aged out");
    assert_eq!(
        a.encode(
            &ProbeRequest {
                binding: bind,
                ..cap_request(2, 0, s, 181_000)
            },
            181_000,
            181_000
        )
        .unwrap_err(),
        Refusal::NoUsableSession
    );
    assert_eq!(
        a.tun.pmtu_sync(&mut a.ctx),
        Some(SessionChange { session: None }),
        "the owner learns the loss once"
    );
    assert_eq!(a.tun.pmtu_sync(&mut a.ctx), None);
    let (_, report) = b.read(&delayed, 181_000);
    assert_eq!((report.accepted, report.control), (None, None));
    assert!(!b.ctx.response_pending() && !b.ctx.has_inbound_negotiation());
}

/// The owner's size reconfiguration: invalid sizes change nothing, unchanged
/// sizes keep discovery, and changed sizes end every negotiation, inbound
/// observation and queued response made under the old ones while handles
/// carry on. The next CAP_ACK advertises the new receive allowance and the
/// next inbound observation uses the new family floor.
#[test]
fn control_reconfigure_ends_discovery_and_keeps_handles() {
    let (mut a, mut b) = ends(AmneziaConfig::default());
    let old = b.ctx.sizes();
    assert_eq!(old, control(2, 3).sizes());
    negotiate(&mut a, &mut b, 1, 1000);
    assert!(b.ctx.has_inbound_negotiation());

    // Invalid: nothing changes.
    let bad = ControlSizes {
        receive_max_u: 0,
        ..old
    };
    assert!(!b.ctx.reconfigure(bad));
    assert_eq!(b.ctx.sizes(), old);
    assert!(b.ctx.has_inbound_negotiation());
    // Unchanged: discovery kept.
    assert!(b.ctx.reconfigure(old));
    assert!(b.ctx.has_inbound_negotiation());

    // A queued response under the old sizes dies with them.
    let s4 = s4_of(&a.tun);
    let r = cap_request(2, s4, 1, 2000);
    let wire = a.send(&r, 2000);
    let (_, report) = b.read(&wire, 2000);
    assert_eq!(report.control, Some(Disposition::Responded));
    assert!(b.ctx.response_pending());
    let (old_handle, _, _) = b.poll(2000).expect("queued response");
    assert!(b
        .ctx
        .response_completion(old_handle, Completion::WouldBlock, at(2000)));
    let new = ControlSizes {
        receive_max_u: 1300,
        local_max_u: 1400,
        response_cap_u: 1300,
        family_floor_u: 1232,
    };
    assert!(b.ctx.reconfigure(new));
    assert_eq!(b.ctx.sizes(), new);
    assert!(!b.ctx.has_inbound_negotiation());
    assert!(!b.ctx.response_pending());
    assert!(!b.ctx.may_send_response(old_handle, at(2001)));

    // A's unanswered request ends with its own reconfiguration.
    assert!(a.ctx.initiated_handle().is_some());
    let a_sizes = ControlSizes {
        local_max_u: 1471,
        ..a.ctx.sizes()
    };
    assert!(a.ctx.reconfigure(a_sizes));
    assert_eq!(a.ctx.initiated_handle(), None);

    // A fresh negotiation advertises the new allowance, under a new handle.
    let r = cap_request(3, s4, 1, 3000);
    let wire = a.send(&r, 3000);
    let (_, report) = b.read(&wire, 3000);
    assert_eq!(report.control, Some(Disposition::Responded));
    let (handle, _, ack) = b.poll(3000).expect("fresh response");
    assert!(
        handle.0 > old_handle.0,
        "{:?} after {:?}",
        handle,
        old_handle
    );
    assert!(b.ctx.response_completion(
        handle,
        Completion::Sent {
            bytes: ack.len() as u32,
            accepted_at: at(3000)
        },
        at(3000)
    ));
    let (_, report) = a.read(&ack, 3000);
    let evidence = format!("{:?}", report.evidence);
    assert!(
        evidence.contains("receive_max: UdpPayloadBytes(1300)"),
        "{}",
        evidence
    );
    let rx = b.entropy.last();

    // Inbound observation uses the new floor: 1000 is below it, 1232 is not.
    probe_exchange(&mut a, &mut b, 4, 1000, rx, 4000);
    assert!(!b.ctx.inbound_ready(), "old IPv4 floor still applied");
    probe_exchange(&mut a, &mut b, 5, 1232, rx, 5000);
    assert!(b.ctx.inbound_ready());
}

/// The mandatory sizes are a deterministic bound: the same profile always
/// gets the same answer; DNS imitation with a configured name is exact for
/// every draw (adversarial maximum names included); randomized shapes with
/// no provable bound are refused; protocol-shaped Jc junk contributes its
/// protocol minimum and ordinary junk, optional padding and Auto nothing.
#[test]
fn mandatory_sizes_are_deterministic_bounds() {
    use rand_core::SeedableRng;
    let key = [0x5a; 32];
    let label = "a".repeat(63);
    let longest = format!("{l}.{l}.{l}.{}", "b".repeat(61), l = label);
    assert_eq!(longest.len(), 253);
    for domain in ["example.com", "a.b", longest.as_str()] {
        for base in [
            AmneziaConfig::new(16, 20, 24, 64),
            AmneziaConfig::new(16, 20, 24, 28).with_header_protection(key),
        ] {
            let amnezia = base.with_protocol_imitation(P::Dns, Some(domain.to_owned()));
            assert_eq!(amnezia.imitation.domain(), Some(domain));
            let m = mandatory_sizes(&amnezia).unwrap();
            for _ in 0..8 {
                assert_eq!(mandatory_sizes(&amnezia).unwrap(), m, "repeatable");
            }
            let mut seen = 0;
            for seed in 0..256u64 {
                let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
                for (_, d) in amnezia.pre_handshake_imitation_datagrams(&mut rng) {
                    assert!(
                        d.len() as u32 <= m.imitation,
                        "{} > {}",
                        d.len(),
                        m.imitation
                    );
                    seen = seen.max(d.len() as u32);
                }
            }
            assert_eq!(seen, m.imitation, "exact for {}", domain);
            assert_eq!(m.junk, 0, "no Jc configured");
        }
    }
    // No provable bound: refused, not estimated.
    for amnezia in [
        AmneziaConfig::new(16, 20, 24, 64).with_protocol_imitation(P::Dns, None),
        AmneziaConfig::new(16, 20, 24, 64)
            .with_protocol_imitation(P::Quic, Some("example.com".to_owned())),
        AmneziaConfig::new(16, 20, 24, 64)
            .with_protocol_imitation(P::Sip, Some("example.com".to_owned())),
        AmneziaConfig::new(16, 20, 24, 64).with_protocol_imitation(P::Stun, None),
    ] {
        assert_eq!(
            mandatory_sizes(&amnezia),
            Err(MandatoryRefusal::ImitationUnbounded),
            "{:?}",
            amnezia.imitation.protocol
        );
        // A responder emits no burst: nothing to bound.
        let responder = amnezia.as_responder();
        assert_eq!(mandatory_sizes(&responder).unwrap().imitation, 0);
    }
    // Auto selects a shape later and emits no pre-handshake burst.
    let auto = AmneziaConfig::new(16, 20, 24, 64).with_protocol_imitation(P::Auto, None);
    let m = mandatory_sizes(&auto).unwrap();
    assert_eq!((m.imitation, m.junk), (0, 0));
    // Jc: ordinary junk is optional; protocol-shaped junk keeps its minimum.
    let ordinary = AmneziaConfig::new(16, 20, 24, 64).with_pre_handshake_junk(3, 40, 1400, 0);
    assert_eq!(mandatory_sizes(&ordinary).unwrap().junk, 0);
    let shaped = AmneziaConfig::new(16, 20, 24, 64)
        .with_pre_handshake_junk(3, 40, 1400, 0)
        .with_protocol_imitation(P::Dns, Some("example.com".to_owned()));
    let m = mandatory_sizes(&shaped).unwrap();
    let (lo, _) = shaped
        .pre_handshake_junk_range_within(OutputBudget::UNBOUNDED)
        .unwrap();
    assert_eq!(m.junk, lo as u32);
    assert!(m.junk > 0);
    assert!(shaped
        .pre_handshake_junk_range_within(OutputBudget {
            transport: 0,
            control: m.junk - 1,
            ordinary_junk_only: false,
        })
        .is_err());
    assert_eq!(m.max(), m.max().max(m.junk));
    // Optional padding and trailers never change a mandatory size.
    let plain = AmneziaConfig::new(16, 20, 24, 28).with_header_protection(key);
    let padded = plain
        .clone()
        .with_random_trailers(true)
        .with_content_padding_addition(8, 64, 0);
    assert_eq!(mandatory_sizes(&plain), mandatory_sizes(&padded));
}

/// Authenticate `wire` with room for any answer, then commit it through
/// the authenticated commit under `limits`, as the Device's anonymous
/// ingress does after its owner's entry.
fn commit_authenticated(end: &mut End, wire: &[u8], limits: Limits, now: u64) -> (Res, ReadReport) {
    let packet = Tunn::parse_incoming_packet(end.tun.handshake.obf, wire).unwrap();
    let mut dst = vec![0u8; MAX_U as usize];
    let auth = end
        .tun
        .authenticate_with_budget(packet, &mut dst, wide().ordinary_budget())
        .unwrap();
    let mut ingress = end.ingress(wire.len(), now);
    ingress.limits = limits;
    let (r, report) = end.tun.pmtu_commit_authenticated(
        &mut end.ctx,
        &mut end.entropy,
        ingress,
        auth,
        wire,
        None,
        &mut dst,
    );
    (r.into(), report)
}

/// The authenticated commit admits a mandatory answer again under its own
/// limits: the Device authenticates an anonymous reading before its owner's
/// entry, which can lower them. An initiation, or a handshake response,
/// authenticated with room for its answer and committed under limits that
/// cannot hold that answer is refused before anything is consumed or the
/// peer counted as authenticated; the identical datagram is answered once
/// the limits allow it.
#[test]
fn control_commit_readmits_mandatory_answers() {
    let keys = || {
        let s = x25519::StaticSecret::random_from_rng(OsRng);
        let p = x25519::PublicKey::from(&s);
        (s, p)
    };
    let ((sa, pa), (sb, pb)) = (keys(), keys());
    let tunnel = |s: x25519::StaticSecret, p: x25519::PublicKey, index: u32| {
        Tunn::new_with_obfuscation(
            s,
            p,
            None,
            None,
            index,
            None,
            ObfuscationRanges::default(),
            AmneziaConfig::default(),
        )
        .unwrap()
    };
    let mut a = End::new(tunnel(sa, pb, 1), control(1, 1));
    let mut b = End::new(tunnel(sb, pa, 2), control(1, 1));
    let initiation = |t: &mut Tunn| {
        let mut buf = vec![0u8; 2048];
        match t.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("{:?}", other),
        }
    };
    // B's initiation at A: no room for the response under control 1.
    let init = initiation(&mut b.tun);
    let (r, report) = commit_authenticated(&mut a, &init, Limits::new(1472, 1, 1472).unwrap(), 1);
    assert_eq!(r.err(), "OutputBudgetExceeded");
    assert!(!report.peer_authenticated && !report.path_adopted);
    let (r, _) = commit_authenticated(&mut a, &init, limits(), 2);
    let Res::Network(response) = r else {
        panic!("the identical initiation is answered: {:?}", r);
    };
    // A's initiation at B, B's response back at A: no room for the
    // completing keepalive under transport 1.
    let init = initiation(&mut a.tun);
    let (r, _) = commit_authenticated(&mut b, &init, limits(), 3);
    let Res::Network(answer) = r else {
        panic!("B answers: {:?}", r);
    };
    let (r, report) = commit_authenticated(&mut a, &answer, Limits::new(1, 1472, 1472).unwrap(), 4);
    assert_eq!(r.err(), "OutputBudgetExceeded");
    assert!(!report.peer_authenticated);
    assert_eq!(a.tun.pmtu_current_session(), None, "no session installed");
    let (r, _) = commit_authenticated(&mut a, &answer, limits(), 5);
    assert!(matches!(r, Res::Network(_)), "the keepalive: {:?}", r);
    assert!(a.tun.pmtu_current_session().is_some());
    assert!(!response.is_empty());
}

/// PR126 R8: the shared buckets keep their earned credit across an owner
/// whose clock started much later than the accounting clock. Depleted at
/// accounting time 5000 ms; at 10000 ms a direct refill holds the full
/// burst. A call from a host clock at 0 must see the same credit, its retry
/// instant must be on the host clock, polling one class must not erase the
/// other's credit, the moved-back state must agree with the direct refill,
/// and a large host-clock jump alone earns nothing.
#[cfg(feature = "ffi-bindings")]
#[test]
fn pr126_r8_refill_survives_a_young_host_clock() {
    let acct = |ms| MonotonicMillis(ms);
    let mut shared = SharedAdmission::new();
    shared.exhaust_initiation(acct(5_000));
    shared.exhaust_response(acct(5_000));
    assert_eq!(shared.packets_at(acct(5_000)), (0, 0));
    // The direct refill on the accounting clock: full bursts again.
    assert_eq!(shared.packets_at(acct(10_000)), (10, 100));
    // A call at host time 0 (accounting 10000) sees the same credit, on
    // either class, and its own clock carries no extra.
    let host = shared.rebased(acct(10_000), MonotonicMillis(0));
    assert_eq!(host.packets_at(MonotonicMillis(0)), (10, 100));
    assert_eq!(host.initiation_check(MonotonicMillis(0), 160), Ok(()));
    // Moved back without spending: exactly the direct refill.
    let back = host.rebased(MonotonicMillis(0), acct(10_000));
    assert_eq!(back.packets_at(acct(10_000)), (10, 100));
    // Polling only the response class from the young host clock keeps the
    // initiation class's credit for the next owner.
    let mut poll = shared.rebased(acct(10_000), MonotonicMillis(0));
    poll.exhaust_response(MonotonicMillis(0));
    let after = poll.rebased(MonotonicMillis(0), acct(10_000));
    assert_eq!(
        after.packets_at(acct(10_000)),
        (10, 0),
        "initiation credit kept"
    );
    // A later independent owner (host clock 7) sees the shared balance, and
    // a deferral it meets names an instant on its own clock.
    let mut spent = after.rebased(acct(10_000), MonotonicMillis(7));
    spent.exhaust_initiation(MonotonicMillis(7));
    assert_eq!(
        spent.initiation_check(MonotonicMillis(7), 160),
        Err(Some(107))
    );
    let stored = spent.rebased(MonotonicMillis(7), acct(10_000));
    // A host clock jumping 1 000 000 ms while the accounting clock stands
    // still earns nothing.
    let jumped = stored.rebased(acct(10_000), MonotonicMillis(1_000_000));
    assert_eq!(jumped.packets_at(MonotonicMillis(1_000_000)).0, 0);
    assert_eq!(
        jumped.initiation_check(MonotonicMillis(1_000_000), 160),
        Err(Some(1_000_100)),
        "the retry is on the host clock"
    );
    // Accounting time is what refills it.
    assert_eq!(stored.packets_at(acct(10_100)).0, 1);
}
