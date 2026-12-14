// Copyright (c) 2026 Vadim Smirnov (doing business as WireSock). All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! DPLPMTUD E control, envelope version 1 (R3 sections 4-6): the codec, the
//! bounded per-peer context and its exact-size Noise integration.
//!
//! Crate-private and opt-in. Nothing here is reachable from an existing public
//! or C entry point: a [`PmtuControl`] is supplied by a trusted owner -- the
//! later Device and FFI adapters, today only the tests -- to the `pmtu_*`
//! methods on [`Tunn`]. A tunnel driven without one keeps today's plaintext
//! rules exactly; an E plaintext then fails IP validation as it always did.
//!
//! The trust boundary is the authenticated receive. [`parse`] decodes fields
//! and is never evidence. Only [`Tunn::pmtu_read`], after AEAD and replay
//! acceptance, the endpoint-adoption decision and a match against the one
//! live request this context initiated, constructs `CapabilityConfirmed` or
//! `VerifiedAck` -- with the receipt's handle, binding and identity taken from
//! that local request, never from remote bytes.
//!
//! Size is U, the complete UDP payload: `L + 32 + S4`. Every E frame is sealed
//! with no content padding, no 16-byte rounding, no UDP-window padding and no
//! trailer; the mandatory S4 prefix, header protection and imitation shaping
//! stay. Everything is checked before a transport nonce is claimed or a framing
//! draw is made; after the seal nothing is rolled back.
//!
//! The context owns copies of small metadata only: one initiated request, one
//! outbound negotiation, one inbound negotiation with its highest accepted
//! CAP_REQ counter, and one response slot. Time is always the caller's.
//!
//! Two clocks meet here. `Ingress::now` and `EncodeInput::now` are the control
//! clock: deadlines, budgets and receipts. Session key age is Noise's cached
//! `TimeCurrent`, which only the timer path (`update_timers_with_budget`)
//! refreshes and which also retires aged sessions; passing a later control
//! time does not refresh it. The owner must drive that finite-budget timer
//! path as any WireGuard owner does, before E work, for reject-after-time to
//! hold.
//!
//! Sessions are told apart by their never-reused serials, not by ring index
//! or timer stamp. An enabled receive never moves the current session to an
//! older serial, so a delayed message on a retired pair -- E or data -- cannot
//! reselect it when the cached timer stamps tie.
// No production caller until the owning Device/FFI adapters (later tasks).
#![cfg_attr(not(test), allow(dead_code))]

use std::convert::TryFrom;
use std::fmt;

use rand_core::{OsRng, RngCore};

use super::budget::OutputBudget;
use super::errors::WireGuardError;
use super::header_protection::NONCE_SIZE;
use super::op_report::PacketKind as ReportKind;
use super::rate_limiter::Source;
use super::timers::TimerName;
use super::{
    Authenticated, AuthenticatedPacketKind, Tunn, TunnResult, DATA_OVERHEAD_SZ, N_SESSIONS,
};
use crate::pmtu::{
    Binding, CapabilityConfirmed, Event, MonotonicMillis, ProbeId, ProbeRequest, Receipt,
    RequestKind, SendHandle, UdpPayloadBytes, VerifiedAck,
};

/// The eight-byte non-IP discriminator: `0xf9` then `BTPMTUD`.
pub(crate) const MAGIC: [u8; 8] = [0xf9, 0x42, 0x54, 0x50, 0x4d, 0x54, 0x55, 0x44];
pub(crate) const ENVELOPE_V1: u8 = 1;
pub(crate) const HEADER_LEN: usize = 104;
pub(crate) const CAP_REQ_LEN: usize = 128;
pub(crate) const ACK_LEN: usize = 104;
/// Bit 0 is protocol 1, the only one implemented.
pub(crate) const SUPPORTED_V1: u32 = 1;
/// Every protocol this build implements: a context offers a subset only.
const IMPLEMENTED_VERSIONS: u32 = SUPPORTED_V1;
/// The absolute U ceiling, and the serializer's (`MAX_SENDABLE_DATAGRAM`).
pub(crate) const MAX_U: u32 = 65507;
/// Transport header (16) plus AEAD tag (16).
const OVERHEAD: u32 = DATA_OVERHEAD_SZ as u32;
/// T for queued responses: the initial profile timeout.
pub(crate) const RESPONSE_TIMEOUT_MS: u64 = 16000;

// Field offsets, R3 section 4.
const OFF_VERSION: usize = 8;
const OFF_KIND: usize = 9;
const OFF_HEADER_LEN: usize = 10;
const OFF_PLAINTEXT_LEN: usize = 12;
const OFF_ORIGIN_NONCE: usize = 16;
const OFF_RECEIVER_NONCE: usize = 32;
const OFF_SEQUENCE: usize = 48;
const OFF_ORIGIN_SESSION: usize = 56;
const OFF_ORIGIN_PATH: usize = 64;
const OFF_ORIGIN_PROFILE: usize = 72;
const OFF_REQUESTED_U: usize = 80;
const OFF_OBSERVED_U: usize = 84;
const OFF_SUPPORTED: usize = 88;
const OFF_SELECTED: usize = 92;
const OFF_FLAGS: usize = 94;
const OFF_RECEIVE_MAX: usize = 96;
const OFF_RESERVED: usize = 100;

/// Debug stand-in for nonce bytes, which never reach formatted output.
struct Redacted;
impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Kind {
    CapReq = 1,
    CapAck = 2,
    Probe = 3,
    ProbeAck = 4,
}

impl Kind {
    fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::CapReq),
            2 => Some(Self::CapAck),
            3 => Some(Self::Probe),
            4 => Some(Self::ProbeAck),
            _ => None,
        }
    }
}

/// The decoded fixed header. Decoding is not authentication: a `Header` is
/// data until [`Tunn::pmtu_read`] has matched it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) kind: Kind,
    pub(crate) plaintext_len: u32,
    pub(crate) origin_nonce: [u8; 16],
    pub(crate) receiver_nonce: [u8; 16],
    pub(crate) sequence: u64,
    pub(crate) origin_session: u64,
    pub(crate) origin_path: u64,
    pub(crate) origin_profile: u64,
    pub(crate) requested_u: u32,
    pub(crate) observed_u: u32,
    pub(crate) supported_versions: u32,
    pub(crate) selected_version: u16,
    pub(crate) receive_max_u: u32,
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("kind", &self.kind)
            .field("plaintext_len", &self.plaintext_len)
            .field("origin_nonce", &Redacted)
            .field("receiver_nonce", &Redacted)
            .field("sequence", &self.sequence)
            .field("origin_session", &self.origin_session)
            .field("origin_path", &self.origin_path)
            .field("origin_profile", &self.origin_profile)
            .field("requested_u", &self.requested_u)
            .field("observed_u", &self.observed_u)
            .field("supported_versions", &self.supported_versions)
            .field("selected_version", &self.selected_version)
            .field("receive_max_u", &self.receive_max_u)
            .finish()
    }
}

/// Why a version-1 plaintext is not a valid E message. Authenticated or not,
/// it yields no response and no discovery state change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Malformed {
    /// Shorter than the header, or not the declared or kind-required length.
    Length,
    Kind,
    HeaderLen,
    Flags,
    Reserved,
    /// A nonzero byte after the header.
    Filler,
    /// A required nonce is zero, or a forbidden one is not.
    Nonce,
    /// A zero sequence or origin session/path/profile.
    Identity,
    /// requested/observed/receive-max U out of range or inconsistent.
    Size,
    /// Version bitmap or selection out of rule.
    Version,
}

/// What [`parse`] makes of a plaintext that starts with [`MAGIC`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParseError {
    /// Any envelope version but 1: silently dropped, never diagnosed remotely.
    UnknownEnvelope,
    Malformed(Malformed),
}

fn nonzero(n: &[u8; 16]) -> bool {
    n != &[0u8; 16]
}

impl Header {
    /// Every kind-specific rule of R3 section 4. The encoder and decoder share
    /// it, so nothing this crate emits is something it would refuse.
    pub(crate) fn validate(&self) -> Result<(), Malformed> {
        if !nonzero(&self.origin_nonce) {
            return Err(Malformed::Nonce);
        }
        if self.sequence == 0
            || self.origin_session == 0
            || self.origin_path == 0
            || self.origin_profile == 0
        {
            return Err(Malformed::Identity);
        }
        let len = self.plaintext_len as usize;
        let u_ok = |u: u32| (1..=MAX_U).contains(&u);
        match self.kind {
            Kind::CapReq => {
                if len != CAP_REQ_LEN {
                    return Err(Malformed::Length);
                }
                if nonzero(&self.receiver_nonce) {
                    return Err(Malformed::Nonce);
                }
                if self.requested_u != 0 || self.observed_u != 0 || !u_ok(self.receive_max_u) {
                    return Err(Malformed::Size);
                }
                if self.supported_versions == 0 || self.selected_version != 0 {
                    return Err(Malformed::Version);
                }
            }
            Kind::CapAck => {
                if len != ACK_LEN {
                    return Err(Malformed::Length);
                }
                if !nonzero(&self.receiver_nonce) {
                    return Err(Malformed::Nonce);
                }
                if self.requested_u != 0 || self.observed_u != 0 || !u_ok(self.receive_max_u) {
                    return Err(Malformed::Size);
                }
                let selected_offered = self.selected_version == 0
                    || (self.selected_version <= 32
                        && self.supported_versions & (1 << (self.selected_version - 1)) != 0);
                if self.supported_versions == 0 || !selected_offered {
                    return Err(Malformed::Version);
                }
            }
            Kind::Probe => {
                if len < HEADER_LEN || len > (MAX_U - OVERHEAD) as usize {
                    return Err(Malformed::Length);
                }
                if !nonzero(&self.receiver_nonce) {
                    return Err(Malformed::Nonce);
                }
                if !u_ok(self.requested_u) || self.observed_u != 0 || self.receive_max_u != 0 {
                    return Err(Malformed::Size);
                }
                if self.supported_versions != 0 || self.selected_version != 1 {
                    return Err(Malformed::Version);
                }
            }
            Kind::ProbeAck => {
                if len != ACK_LEN {
                    return Err(Malformed::Length);
                }
                if !nonzero(&self.receiver_nonce) {
                    return Err(Malformed::Nonce);
                }
                if !u_ok(self.requested_u)
                    || self.observed_u != self.requested_u
                    || self.receive_max_u != 0
                {
                    return Err(Malformed::Size);
                }
                if self.supported_versions != 0 || self.selected_version != 1 {
                    return Err(Malformed::Version);
                }
            }
        }
        Ok(())
    }
}

/// Write `header` and its zero filler into `dst[..plaintext_len]`, little-endian
/// field by field. Refuses a header [`Header::validate`] refuses, or a short `dst`.
pub(crate) fn encode_plaintext(header: &Header, dst: &mut [u8]) -> Result<usize, Malformed> {
    header.validate()?;
    let len = header.plaintext_len as usize;
    let b = dst.get_mut(..len).ok_or(Malformed::Length)?;
    b.fill(0);
    b[..8].copy_from_slice(&MAGIC);
    b[OFF_VERSION] = ENVELOPE_V1;
    b[OFF_KIND] = header.kind as u8;
    b[OFF_HEADER_LEN..OFF_HEADER_LEN + 2].copy_from_slice(&(HEADER_LEN as u16).to_le_bytes());
    b[OFF_PLAINTEXT_LEN..OFF_PLAINTEXT_LEN + 4]
        .copy_from_slice(&header.plaintext_len.to_le_bytes());
    b[OFF_ORIGIN_NONCE..OFF_ORIGIN_NONCE + 16].copy_from_slice(&header.origin_nonce);
    b[OFF_RECEIVER_NONCE..OFF_RECEIVER_NONCE + 16].copy_from_slice(&header.receiver_nonce);
    b[OFF_SEQUENCE..OFF_SEQUENCE + 8].copy_from_slice(&header.sequence.to_le_bytes());
    b[OFF_ORIGIN_SESSION..OFF_ORIGIN_SESSION + 8]
        .copy_from_slice(&header.origin_session.to_le_bytes());
    b[OFF_ORIGIN_PATH..OFF_ORIGIN_PATH + 8].copy_from_slice(&header.origin_path.to_le_bytes());
    b[OFF_ORIGIN_PROFILE..OFF_ORIGIN_PROFILE + 8]
        .copy_from_slice(&header.origin_profile.to_le_bytes());
    b[OFF_REQUESTED_U..OFF_REQUESTED_U + 4].copy_from_slice(&header.requested_u.to_le_bytes());
    b[OFF_OBSERVED_U..OFF_OBSERVED_U + 4].copy_from_slice(&header.observed_u.to_le_bytes());
    b[OFF_SUPPORTED..OFF_SUPPORTED + 4].copy_from_slice(&header.supported_versions.to_le_bytes());
    b[OFF_SELECTED..OFF_SELECTED + 2].copy_from_slice(&header.selected_version.to_le_bytes());
    b[OFF_RECEIVE_MAX..OFF_RECEIVE_MAX + 4].copy_from_slice(&header.receive_max_u.to_le_bytes());
    Ok(len)
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn le64(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}
fn nonce_at(b: &[u8], at: usize) -> [u8; 16] {
    let mut n = [0u8; 16];
    n.copy_from_slice(&b[at..at + 16]);
    n
}

/// Whether a decrypted transport plaintext is E control: all eight magic bytes.
pub(crate) fn is_control(plaintext: &[u8]) -> bool {
    plaintext.starts_with(&MAGIC)
}

/// Decode and validate a plaintext that [`is_control`]. Pure: the result is
/// fields, never evidence.
pub(crate) fn parse(plaintext: &[u8]) -> Result<Header, ParseError> {
    let bad = ParseError::Malformed;
    if !is_control(plaintext) {
        return Err(bad(Malformed::Length));
    }
    match plaintext.get(OFF_VERSION) {
        Some(&ENVELOPE_V1) => {}
        Some(_) => return Err(ParseError::UnknownEnvelope),
        None => return Err(bad(Malformed::Length)),
    }
    if plaintext.len() < HEADER_LEN {
        return Err(bad(Malformed::Length));
    }
    let b = plaintext;
    let kind = Kind::from_wire(b[OFF_KIND]).ok_or(bad(Malformed::Kind))?;
    if usize::from(le16(b, OFF_HEADER_LEN)) != HEADER_LEN {
        return Err(bad(Malformed::HeaderLen));
    }
    let plaintext_len = le32(b, OFF_PLAINTEXT_LEN);
    if plaintext_len as usize != b.len() {
        return Err(bad(Malformed::Length));
    }
    if le16(b, OFF_FLAGS) != 0 {
        return Err(bad(Malformed::Flags));
    }
    if le32(b, OFF_RESERVED) != 0 {
        return Err(bad(Malformed::Reserved));
    }
    if b[HEADER_LEN..].iter().any(|&x| x != 0) {
        return Err(bad(Malformed::Filler));
    }
    let header = Header {
        kind,
        plaintext_len,
        origin_nonce: nonce_at(b, OFF_ORIGIN_NONCE),
        receiver_nonce: nonce_at(b, OFF_RECEIVER_NONCE),
        sequence: le64(b, OFF_SEQUENCE),
        origin_session: le64(b, OFF_ORIGIN_SESSION),
        origin_path: le64(b, OFF_ORIGIN_PATH),
        origin_profile: le64(b, OFF_ORIGIN_PROFILE),
        requested_u: le32(b, OFF_REQUESTED_U),
        observed_u: le32(b, OFF_OBSERVED_U),
        supported_versions: le32(b, OFF_SUPPORTED),
        selected_version: le16(b, OFF_SELECTED),
        receive_max_u: le32(b, OFF_RECEIVE_MAX),
    };
    header.validate().map_err(bad)?;
    Ok(header)
}

/// The highest protocol both bitmaps carry (bit n is protocol n+1), or 0.
pub(crate) fn select_version(ours: u32, theirs: u32) -> u16 {
    let common = ours & theirs;
    if common == 0 {
        0
    } else {
        (32 - common.leading_zeros()) as u16
    }
}

/// `L` for a target U under a fixed S4: checked, so an unrepresentable size is
/// `None` rather than a wrapped length.
pub(crate) fn probe_plaintext_len(target_u: u32, s4: u32) -> Option<u32> {
    let len = target_u.checked_sub(OVERHEAD)?.checked_sub(s4)?;
    let max = MAX_U.checked_sub(OVERHEAD)?.checked_sub(s4)?;
    if (HEADER_LEN as u32..=max).contains(&len) {
        Some(len)
    } else {
        None
    }
}

/// Full U of an `len`-byte control plaintext under S4, checked.
pub(crate) fn control_u(len: u32, s4: u32) -> Option<u32> {
    len.checked_add(OVERHEAD)?
        .checked_add(s4)
        .filter(|&u| u <= MAX_U)
}

/// Fallible, nonzero security entropy for nonces. Never the controller's
/// jitter PRNG.
pub(crate) trait ControlEntropy {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), EntropyFailure>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EntropyFailure;

/// The operating system's generator, through the existing `rand_core` facility.
pub(crate) struct OsEntropy;
impl ControlEntropy for OsEntropy {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), EntropyFailure> {
        OsRng.try_fill_bytes(dest).map_err(|_| EntropyFailure)
    }
}

/// A fresh nonzero 128-bit nonce. An all-zero draw is refused, not redrawn.
pub(crate) fn fresh_nonce(entropy: &mut dyn ControlEntropy) -> Result<[u8; 16], EntropyFailure> {
    let mut n = [0u8; 16];
    entropy.fill(&mut n)?;
    if nonzero(&n) {
        Ok(n)
    } else {
        Err(EntropyFailure)
    }
}

/// The three per-call ceilings of an enabled operation, each a finite U.
///
/// Only a PROBE reads `candidate_u`. Every other output -- data, keepalive,
/// handshake, imitation, junk, CAP_REQ and both ACKs -- goes through
/// [`Self::ordinary_budget`] or `control_u`, so the candidate permission
/// cannot reach them, nor outlive the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    transport_u: u32,
    control_u: u32,
    candidate_u: u32,
}

impl Limits {
    /// All three nonzero and at most [`MAX_U`]: zero is never "unbounded" here.
    pub(crate) fn new(transport_u: u32, control_u: u32, candidate_u: u32) -> Option<Self> {
        let ok = |u: u32| (1..=MAX_U).contains(&u);
        if ok(transport_u) && ok(control_u) && ok(candidate_u) {
            Some(Self {
                transport_u,
                control_u,
                candidate_u,
            })
        } else {
            None
        }
    }

    /// The three ceilings: transport, control, candidate.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn parts(self) -> (u32, u32, u32) {
        (self.transport_u, self.control_u, self.candidate_u)
    }

    /// The budget for every non-PROBE output of an enabled operation. Finite in
    /// both classes, and never `ordinary_junk_only`: the legacy junk-only
    /// exception is not carried into enabled operation.
    pub(crate) fn ordinary_budget(self) -> OutputBudget {
        OutputBudget {
            transport: self.transport_u,
            control: self.control_u,
            ordinary_junk_only: false,
        }
    }
}

/// A token bucket in integer milli-units: `rate_per_s` units per second refill
/// exactly one unit per `1000 / rate_per_s` ms. No floats, no clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Bucket {
    burst: u64,
    rate_per_s: u64,
    scaled: u64,
    last: Option<u64>,
}

impl Bucket {
    const SCALE: u64 = 1000;

    const fn new(burst: u64, rate_per_s: u64) -> Self {
        Self {
            burst,
            rate_per_s,
            scaled: burst * Self::SCALE,
            last: None,
        }
    }

    /// Refill to `now`; a time earlier than the last refill adds nothing.
    fn refill(&mut self, now: u64) {
        if let Some(last) = self.last {
            let added = now.saturating_sub(last).saturating_mul(self.rate_per_s);
            self.scaled = self
                .scaled
                .saturating_add(added)
                .min(self.burst * Self::SCALE);
        }
        self.last = Some(self.last.map_or(now, |last| last.max(now)));
    }

    /// `Ok` when `cost` units are available now; else the first instant they
    /// will be, or `None` when the burst can never hold them.
    fn check(&self, now: u64, cost: u64) -> Result<(), Option<u64>> {
        if cost > self.burst {
            return Err(None);
        }
        let need = cost * Self::SCALE;
        if self.scaled >= need {
            return Ok(());
        }
        let wait = (need - self.scaled).div_ceil(self.rate_per_s);
        Err(now.checked_add(wait))
    }

    fn take(&mut self, cost: u64) {
        self.scaled -= cost * Self::SCALE;
    }

    /// The same bucket with its refill reference moved from the `from` clock
    /// domain to `to` (both read at the same instant). Saturation at either
    /// end only delays refill: never more tokens than the source domain earned.
    #[cfg(feature = "ffi-bindings")]
    fn rebase(&mut self, from: u64, to: u64) {
        self.last = self.last.map(|last| {
            if to >= from {
                last.saturating_add(to - from)
            } else {
                last.saturating_sub(from - to)
            }
        });
    }
}

/// The process-wide admission budgets, shared by every peer's context and
/// passed explicitly to each emitting call. Initiation (CAP_REQ/PROBE) and
/// response (CAP_ACK/PROBE_ACK) budgets are separate; all cost full U.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SharedAdmission {
    init_packets: Bucket,
    init_bytes: Bucket,
    resp_packets: Bucket,
    resp_bytes: Bucket,
}

impl Default for SharedAdmission {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedAdmission {
    /// R3: initiation 10 packets/s and 16 KiB/s, bursts 10 and 16 KiB; response
    /// 100 packets/s and 64 KiB/s, bursts 100 and 64 KiB.
    pub(crate) const fn new() -> Self {
        Self {
            init_packets: Bucket::new(10, 10),
            init_bytes: Bucket::new(16 * 1024, 16 * 1024),
            resp_packets: Bucket::new(100, 100),
            resp_bytes: Bucket::new(64 * 1024, 64 * 1024),
        }
    }

    /// These budgets as seen from another clock domain, for an owner whose
    /// call clock is not the accounting clock (`pmtu::shared`): `from` is the
    /// accounting clock's reading and `to` the owner's, taken together. Every
    /// bucket -- both classes, whichever the call uses -- is first refilled
    /// to `from` on its own clock, so the credit it earned there is settled
    /// before the move; then every refill reference moves by `to - from`
    /// (now exactly `from` to `to`, nothing saturates however young the
    /// owner's clock is), a refill at `to` earns nothing more, and a retry
    /// instant comes back in the owner's domain. `rebased(to, from)` moves
    /// them back the same way. A jump of the owner's clock alone earns
    /// nothing: only accounting-clock time does.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn rebased(&self, from: MonotonicMillis, to: MonotonicMillis) -> Self {
        let mut s = self.clone();
        for b in [
            &mut s.init_packets,
            &mut s.init_bytes,
            &mut s.resp_packets,
            &mut s.resp_bytes,
        ] {
            b.refill(from.0);
            b.rebase(from.0, to.0);
        }
        s
    }

    /// Spend every initiation packet token at `now`, as other peers'
    /// initiations would: the next one is admitted only after the refill.
    #[cfg(all(test, any(feature = "device", feature = "ffi-bindings")))]
    pub(crate) fn exhaust_initiation(&mut self, now: MonotonicMillis) {
        self.init_packets.refill(now.0);
        self.init_packets.scaled = 0;
    }

    /// Spend every response packet token at `now`.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn exhaust_response(&mut self, now: MonotonicMillis) {
        self.resp_packets.refill(now.0);
        self.resp_packets.scaled = 0;
    }

    /// Whole initiation and response packet tokens available at `now` on
    /// this value's clock (a refill of a copy; nothing is changed).
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn packets_at(&self, now: MonotonicMillis) -> (u64, u64) {
        let (mut i, mut r) = (self.init_packets, self.resp_packets);
        i.refill(now.0);
        r.refill(now.0);
        (i.scaled / Bucket::SCALE, r.scaled / Bucket::SCALE)
    }

    /// Whether an initiation of `u` bytes is admitted at `now`, and else
    /// the instant it will be (this value's clock).
    #[cfg(all(test, any(feature = "device", feature = "ffi-bindings")))]
    pub(crate) fn initiation_check(&self, now: MonotonicMillis, u: u64) -> Result<(), Option<u64>> {
        let (mut p, mut b) = (self.init_packets, self.init_bytes);
        p.refill(now.0);
        b.refill(now.0);
        later(p.check(now.0, 1), b.check(now.0, u))
    }
}

/// Merge two bucket verdicts: the later readiness, or never.
fn later(a: Result<(), Option<u64>>, b: Result<(), Option<u64>>) -> Result<(), Option<u64>> {
    match (a, b) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(None), _) | (_, Err(None)) => Err(None),
        (Err(Some(x)), Err(Some(y))) => Err(Some(x.max(y))),
        (Err(Some(x)), Ok(())) | (Ok(()), Err(Some(x))) => Err(Some(x)),
    }
}

/// A local refusal: nothing was serialized, no nonce claimed and no framing
/// drawn, except [`Refusal::PostSeal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Disabled,
    TimeRegression,
    /// The request is malformed, foreign to this context or already expired.
    InvalidRequest,
    /// Its path/profile/peer/session binding is not the current one.
    StaleBinding,
    NoUsableSession,
    /// The session is past reject-after-time.
    SessionExpired,
    /// The session can claim no further transport nonce.
    TransportCounterExhausted,
    /// The session's serial is ambiguous (saturated) and cannot bind evidence.
    SessionIdentityExhausted,
    /// A PROBE before this direction's matched CAP_ACK, or before the full
    /// Sent of a CAP_REQ whose CAP_ACK arrived first.
    NotNegotiated,
    /// The target is not the U this kind and profile serialize to.
    SizeMismatch,
    /// Over the applicable call/peer/local/serializer ceiling.
    ExceedsLimit {
        required: u32,
        allowed: u32,
    },
    DestinationTooSmall {
        required: u32,
        allowed: u32,
    },
    /// The profile cannot carry its mandatory framing (header protection
    /// without a nonce-sized S4, or a refused imitation layout).
    UnrepresentableProfile,
    /// The rate budget has no grant until `retry_at`.
    Deferred {
        retry_at: MonotonicMillis,
    },
    /// The cost exceeds a burst and can never be admitted.
    NeverAdmissible,
    /// This handle, or a later one, was already serialized; a retry resends
    /// its bytes, never a re-encryption.
    AlreadySerialized,
    /// Another initiated request still occupies the one initiated slot.
    InitiationBusy,
    /// The response slot holds nothing serializable.
    NothingQueued,
    /// Input on a retired socket, or a stale candidate path token.
    RetiredInput,
    /// The frame was sealed (nonce consumed) but could not be framed.
    PostSeal,
}

/// Context configuration, with every size already in U.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ControlConfig {
    /// Explicit opt-in; disabled keeps legacy plaintext handling.
    pub(crate) enabled: bool,
    pub(crate) peer: u64,
    /// Initial adopted path and wire-profile generations; never zero.
    pub(crate) path: u64,
    pub(crate) profile: u64,
    /// Versions offered in CAP_REQ and CAP_ACK: a nonzero subset of those
    /// this build implements, so today exactly protocol 1.
    pub(crate) supported_versions: u32,
    /// This endpoint's advertised receive allowance.
    pub(crate) receive_max_u: u32,
    /// This endpoint's local bound on its own E sends (interface/serializer),
    /// requests and responses alike.
    pub(crate) local_max_u: u32,
    /// The responder's conservative control cap for ACKs.
    pub(crate) response_cap_u: u32,
    /// The receiving family floor for inbound base observation.
    pub(crate) family_floor_u: u32,
}

/// The owner-held sizes of a context's configuration: what changes with the
/// owner's settings, profile, path family and route, as opposed to its
/// identity (peer, versions) and generations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ControlSizes {
    pub(crate) receive_max_u: u32,
    pub(crate) local_max_u: u32,
    pub(crate) response_cap_u: u32,
    pub(crate) family_floor_u: u32,
}

impl ControlConfig {
    pub(crate) fn sizes(&self) -> ControlSizes {
        ControlSizes {
            receive_max_u: self.receive_max_u,
            local_max_u: self.local_max_u,
            response_cap_u: self.response_cap_u,
            family_floor_u: self.family_floor_u,
        }
    }

    fn with_sizes(mut self, sizes: ControlSizes) -> Self {
        self.receive_max_u = sizes.receive_max_u;
        self.local_max_u = sizes.local_max_u;
        self.response_cap_u = sizes.response_cap_u;
        self.family_floor_u = sizes.family_floor_u;
        self
    }

    fn valid(&self) -> bool {
        let u_ok = |u: u32| (1..=MAX_U).contains(&u);
        self.peer != 0
            && self.path != 0
            && self.profile != 0
            && self.supported_versions != 0
            && self.supported_versions & !IMPLEMENTED_VERSIONS == 0
            && u_ok(self.receive_max_u)
            && u_ok(self.local_max_u)
            && u_ok(self.response_cap_u)
            && u_ok(self.family_floor_u)
    }
}

/// How the owner reports a send attempt of a handle this context issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Completion {
    Sent {
        bytes: u32,
        accepted_at: MonotonicMillis,
    },
    WouldBlock,
    Writable,
    Refused,
    OutcomeUnknown,
    Canceled,
}

/// The current usable session changed; the owner relays it to the controllers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionChange {
    pub(crate) session: Option<u64>,
}

/// Library-verified evidence, constructed only by [`Tunn::pmtu_read`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ControlEvidence {
    Capability(CapabilityConfirmed),
    Ack(VerifiedAck),
}

impl ControlEvidence {
    pub(crate) fn event(self) -> Event {
        match self {
            Self::Capability(c) => Event::Capability(c),
            Self::Ack(a) => Event::Ack(a),
        }
    }
}

/// Why an authenticated, well-formed control message changed nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ignored {
    /// Truncated, or its original U does not match the bytes and the equation.
    NotExact,
    /// The decrypting session is not current/usable, or has no unique serial.
    Session,
    /// No live initiated request matches its identity, size or binding.
    Unmatched,
    /// It matches a request whose evidence was already produced.
    Duplicate,
    /// A PROBE outside a live inbound negotiation.
    NotNegotiated,
    /// A CAP_REQ whose WG counter does not exceed the accepted one.
    Reordered,
    /// A CAP_ACK selection outside both offers' intersection.
    InconsistentVersion,
    /// A CAP_ACK selecting a version this endpoint offered but does not run.
    UnimplementedVersion,
}

/// Why an otherwise valid response was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dropped {
    /// The one response slot is occupied.
    Busy,
    /// Its U would exceed the request U, the responder's control cap or local
    /// send bound, or the requester's advertised receive allowance.
    Oversize,
    EntropyFailure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Disposition {
    Evidence,
    Responded,
    /// Accepted as control, its optional response dropped.
    ResponseDropped(Dropped),
    Ignored(Ignored),
    Malformed(Malformed),
    UnknownEnvelope,
}

/// What one [`Tunn::pmtu_read`] did. Its `Debug` never prints the prepared
/// nonces' bytes (see the impl below).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ReadReport {
    pub(crate) refused: Option<Refusal>,
    pub(crate) accepted: Option<AuthenticatedPacketKind>,
    pub(crate) peer_authenticated: bool,
    pub(crate) path_adopted: bool,
    pub(crate) control: Option<Disposition>,
    pub(crate) evidence: Option<ControlEvidence>,
    /// Why an authenticated handshake message was not committed: its
    /// mandatory answer could not be owned ([`AnswerHold`]). Its adoption, if
    /// any, stands only for [`AnswerRefusal::Held`].
    pub(crate) answer_refused: Option<AnswerRefusal>,
    /// Fresh epoch nonces drawn for the owner before a mandatory-answer
    /// commit, in the order it uses them: the adoption's, then a handshake
    /// response's new session's. Never reused: what the owner does not use
    /// is discarded.
    pub(crate) nonces: [Option<[u8; 16]>; 2],
}

/// Every field, but the prepared epoch nonces only as present or absent
/// (`Redacted`, as the header's nonces): their bytes are never formatted.
/// Destructured, so a new field cannot reach a diagnostic without being
/// looked at here.
impl fmt::Debug for ReadReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ReadReport {
            refused,
            accepted,
            peer_authenticated,
            path_adopted,
            control,
            evidence,
            answer_refused,
            nonces,
        } = self;
        f.debug_struct("ReadReport")
            .field("refused", refused)
            .field("accepted", accepted)
            .field("peer_authenticated", peer_authenticated)
            .field("path_adopted", path_adopted)
            .field("control", control)
            .field("evidence", evidence)
            .field("answer_refused", answer_refused)
            .field("nonces", &nonces.map(|n| n.map(|_| Redacted)))
            .finish()
    }
}

/// Why [`Tunn::pmtu_read_holding`] refused to commit an authenticated
/// handshake message whose mandatory answer could not be owned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnswerRefusal {
    /// This receive's own invalidations would bar the answer's handle.
    Held,
    /// A fresh epoch nonce the owner needs once this commits was unavailable.
    Entropy,
    /// The owner cannot adopt the candidate path this message would move to.
    Unadoptable,
}

/// What would keep a mandatory WG answer -- the response to an initiation,
/// the keepalive completing a response -- from being owned once this
/// receive's own effects are applied, beyond the call's caps (which
/// `authenticate_with_budget` checks before authentication). The DPLPMTUD
/// owner allocates no output handle while a cancellation record awaits its
/// host, and adopting a candidate cancels the old path's unsent outputs; a
/// new current session cancels an unsent initiated request. Either is known
/// only after authentication, so it is decided there, before the commit.
///
/// The owner's own effects after such a commit must not be able to fail
/// either: with `prepare` set, the epoch nonces they need are drawn here,
/// and a candidate the owner cannot adopt is refused, all before anything
/// moves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AnswerHold {
    /// Adopting the candidate path would leave the answer unownable.
    pub(crate) on_adoption: bool,
    /// A handshake response's new current session would.
    pub(crate) on_session_change: bool,
    /// The owner cannot adopt the candidate (its configuration fails there).
    pub(crate) adoption_unusable: bool,
    /// Settle the owner's fallible effects before a mandatory-answer commit.
    pub(crate) prepare: bool,
}

/// Bounded, saturating local diagnostics. Counts only; no bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Diagnostics {
    /// Authenticated control received on an unqualified path.
    pub(crate) unqualified: u64,
    pub(crate) malformed: u64,
    pub(crate) unknown_envelope: u64,
    pub(crate) ignored: u64,
    pub(crate) response_busy: u64,
    pub(crate) response_oversize: u64,
    pub(crate) response_expired: u64,
    pub(crate) response_canceled: u64,
    pub(crate) entropy_failures: u64,
    pub(crate) deferred: u64,
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

/// One encoded initiation, as the owner must retain and report it.
pub(crate) struct Encoded<'a> {
    pub(crate) bytes: &'a mut [u8],
    pub(crate) handle: SendHandle,
    pub(crate) binding: Binding,
    pub(crate) actual: UdpPayloadBytes,
    pub(crate) kind: RequestKind,
}

impl Encoded<'_> {
    /// The controller's `Serialized` event for this output. Serialization is
    /// not `Sent` and never delivery evidence.
    pub(crate) fn serialized(&self) -> Event {
        Event::Serialized {
            binding: self.binding,
            handle: self.handle,
            actual: self.actual,
        }
    }
}

/// One serialized response.
pub(crate) struct ResponseOutput<'a> {
    pub(crate) bytes: &'a mut [u8],
    pub(crate) handle: SendHandle,
    pub(crate) kind: Kind,
}

// Lengths only: the bytes are the owner's to retain, not diagnostics.
impl fmt::Debug for Encoded<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoded")
            .field("len", &self.bytes.len())
            .field("handle", &self.handle)
            .field("binding", &self.binding)
            .field("actual", &self.actual)
            .field("kind", &self.kind)
            .finish()
    }
}
impl fmt::Debug for ResponseOutput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseOutput")
            .field("len", &self.bytes.len())
            .field("handle", &self.handle)
            .field("kind", &self.kind)
            .finish()
    }
}

/// The input of one initiation encode.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EncodeInput<'r> {
    pub(crate) request: &'r ProbeRequest,
    /// When the controller emitted the request; fixes its captured T.
    pub(crate) emitted_at: MonotonicMillis,
    pub(crate) srtt_ms: Option<u64>,
    pub(crate) limits: Limits,
    pub(crate) now: MonotonicMillis,
}

/// The receive-side facts of one datagram, captured before any candidate
/// parsing, prefix removal or trailer trimming, with the call's bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ingress {
    /// The full UDP payload length the socket reported.
    pub(crate) original_u: u32,
    pub(crate) truncated: bool,
    pub(crate) retired: bool,
    /// The host's tentative path token for the observed source/socket.
    pub(crate) candidate_path: u64,
    pub(crate) source: Option<std::net::SocketAddr>,
    pub(crate) limits: Limits,
    pub(crate) now: MonotonicMillis,
    /// The candidate path's sizes and qualification, applied when this read
    /// adopts it, before its own dispatch (`None`: keep the current ones).
    pub(crate) candidate: Option<PathCodec>,
}

/// The one initiated request. It occupies the slot until its lifecycle ends:
/// evidence after its full Sent, a terminal completion, expiry or
/// invalidation. Evidence that arrives first is produced once and remembered
/// here, so the delayed Sent still completes the same request.
#[derive(Clone, Copy)]
struct Initiated {
    request: ProbeRequest,
    sent_u: u32,
    emitted_at: u64,
    timeout: u64,
    accepted_at: Option<u64>,
    blocked: bool,
    /// The arrival of the evidence already produced, before any Sent.
    evidence_at: Option<u64>,
}

/// This direction's matched CAP_ACK: what a PROBE must carry.
#[derive(Clone, Copy)]
struct Outbound {
    epoch_nonce: [u8; 16],
    session: u64,
    path: u64,
    profile: u64,
    receiver_nonce: [u8; 16],
    peer_receive_max: u32,
    /// Matched before its CAP_REQ's full Sent: unusable until that Sent
    /// confirms it, and gone with the request otherwise.
    tentative: bool,
}

/// The one inbound negotiation, bound to our actual receiving session and the
/// current adopted path/profile. The origin fields are the remote's opaque values.
#[derive(Clone, Copy)]
struct Inbound {
    session: u64,
    path: u64,
    profile: u64,
    /// The negotiated protocol; only protocol 1 ever creates a record.
    version: u16,
    origin_nonce: [u8; 16],
    origin_session: u64,
    origin_path: u64,
    origin_profile: u64,
    receiver_nonce: [u8; 16],
    /// The requester's advertised receive allowance, bounding every response.
    peer_max: u32,
    base_seen: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseState {
    Queued,
    Serialized {
        u: u32,
    },
    Blocked {
        u: u32,
    },
    /// Blocked, then writable: the same bytes may be resent once.
    Writable {
        u: u32,
    },
}

#[derive(Clone, Copy)]
struct Response {
    handle: u64,
    header: Header,
    session: u64,
    path: u64,
    profile: u64,
    request_u: u32,
    /// The requester's advertised receive allowance.
    peer_max: u32,
    expires_at: u64,
    state: ResponseState,
}

/// One peer's E control state. See the module documentation.
pub(crate) struct PmtuControl {
    config: ControlConfig,
    path: u64,
    profile: u64,
    now: Option<u64>,
    session: Option<u64>,
    /// The newest session serial ever current: an older one is retired.
    session_floor: u64,
    session_change: Option<SessionChange>,
    initiated: Option<Initiated>,
    /// The latest handle serialized; handles are never re-encrypted.
    last_handle: u64,
    outbound: Option<Outbound>,
    inbound: Option<Inbound>,
    /// (receiving session serial, highest accepted CAP_REQ transport counter).
    cap_counter: Option<(u64, u64)>,
    response: Option<Response>,
    response_handle: u64,
    last_initiation: Option<u64>,
    response_bucket: Bucket,
    diagnostics: Diagnostics,
    /// Whether the current path carries every transport qualification E
    /// needs. On an unqualified path discovery is off: authenticated
    /// control is consumed without an answer or an observation, and nothing
    /// is emitted, so the peer never gets size evidence from it.
    qualified: bool,
}

/// What a path change brings to the codec: that path's sizes and whether
/// it is qualified for E. Applied with the path itself, before anything
/// received on it is dispatched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PathCodec {
    pub(crate) sizes: ControlSizes,
    pub(crate) qualified: bool,
}

impl fmt::Debug for PmtuControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PmtuControl")
            .field("config", &self.config)
            .field("path", &self.path)
            .field("profile", &self.profile)
            .field("session", &self.session)
            .field("initiated", &self.initiated.map(|i| i.request.handle))
            .field("outbound", &self.outbound.is_some())
            .field("inbound", &self.inbound.map(|i| (i.session, i.base_seen)))
            .field(
                "response",
                &self.response.map(|r| (r.handle, r.header.kind)),
            )
            .field("diagnostics", &self.diagnostics)
            .field("qualified", &self.qualified)
            .finish()
    }
}

impl PmtuControl {
    pub(crate) fn new(config: ControlConfig) -> Option<Self> {
        if !config.valid() {
            return None;
        }
        Some(Self {
            config,
            path: config.path,
            profile: config.profile,
            now: None,
            session: None,
            session_floor: 0,
            session_change: None,
            initiated: None,
            last_handle: 0,
            outbound: None,
            inbound: None,
            cap_counter: None,
            response: None,
            response_handle: 0,
            last_initiation: None,
            response_bucket: Bucket::new(2, 2),
            diagnostics: Diagnostics::default(),
            qualified: true,
        })
    }

    pub(crate) fn path(&self) -> u64 {
        self.path
    }
    pub(crate) fn profile(&self) -> u64 {
        self.profile
    }
    pub(crate) fn diagnostics(&self) -> Diagnostics {
        self.diagnostics
    }
    /// The required-mode inbound gate: a live inbound negotiation and at least
    /// one fully validated PROBE at or above the family floor. Inbound base
    /// observation only; it never confirms an outbound size.
    pub(crate) fn inbound_ready(&self) -> bool {
        self.inbound.is_some_and(|i| i.base_seen)
    }
    pub(crate) fn has_inbound_negotiation(&self) -> bool {
        self.inbound.is_some()
    }
    pub(crate) fn response_pending(&self) -> bool {
        self.response.is_some()
    }
    pub(crate) fn initiated_handle(&self) -> Option<SendHandle> {
        self.initiated.map(|i| i.request.handle)
    }

    /// A pending current-session change for the owner's controllers, once.
    pub(crate) fn take_session_change(&mut self) -> Option<SessionChange> {
        self.session_change.take()
    }

    fn advance(&mut self, now: u64) -> Result<(), Refusal> {
        if self.now.is_some_and(|last| now < last) {
            return Err(Refusal::TimeRegression);
        }
        self.now = Some(now);
        self.expire(now);
        Ok(())
    }

    /// Deadlines first: expired means `now >= deadline`.
    fn expire(&mut self, now: u64) {
        if let Some(i) = self.initiated {
            let deadline = match i.accepted_at {
                Some(at) => at.saturating_add(i.timeout),
                None => i.request.local_deadline.0,
            };
            if now >= deadline {
                self.release_initiated();
            }
        }
        if self.response.is_some_and(|r| now >= r.expires_at) {
            self.response = None;
            bump(&mut self.diagnostics.response_expired);
        }
    }

    /// End the initiated request's lifecycle without a confirming Sent: a
    /// negotiation its early CAP_ACK left tentative dies with it.
    fn release_initiated(&mut self) {
        self.initiated = None;
        if self.outbound.is_some_and(|o| o.tentative) {
            self.outbound = None;
        }
    }

    fn clear_discovery(&mut self) {
        self.initiated = None;
        self.outbound = None;
        self.inbound = None;
        self.cap_counter = None;
        if self.response.take().is_some() {
            bump(&mut self.diagnostics.response_canceled);
        }
    }

    /// A trusted host route/socket change, or an adopted authenticated source:
    /// the old path's identities, negotiations and response die first.
    pub(crate) fn path_changed(&mut self, path: u64) -> bool {
        self.path_changed_to(path, None)
    }

    /// [`Self::path_changed`], also taking the new path's sizes and
    /// qualification (`None`: unchanged) with it, so whatever is received
    /// on the new path -- the adopting packet first -- is dispatched under
    /// them, and a later reconfiguration to the same sizes keeps what it
    /// started. Sizes this context cannot hold are left as they were (the
    /// owner's own reconfiguration then fails closed).
    pub(crate) fn path_changed_to(&mut self, path: u64, codec: Option<PathCodec>) -> bool {
        if path <= self.path {
            return false;
        }
        self.clear_discovery();
        self.path = path;
        if let Some(c) = codec {
            let next = self.config.with_sizes(c.sizes);
            if next.valid() {
                self.config = next;
            }
            self.qualified = c.qualified;
        }
        true
    }

    /// Whether the current path is qualified for E.
    #[cfg(all(test, any(feature = "device", feature = "ffi-bindings")))]
    pub(crate) fn qualified(&self) -> bool {
        self.qualified
    }

    pub(crate) fn profile_changed(&mut self, profile: u64) -> bool {
        if profile <= self.profile {
            return false;
        }
        self.clear_discovery();
        self.profile = profile;
        true
    }

    pub(crate) fn disable(&mut self) {
        self.clear_discovery();
        self.config.enabled = false;
    }

    /// The earliest instant this context's own lifecycle moves without
    /// input: the initiated request's local or network deadline, or the
    /// queued response's expiry. The owner arranges a wakeup for it; the
    /// context applies it at its next call with that time.
    #[cfg_attr(not(feature = "device"), allow(dead_code))]
    pub(crate) fn next_deadline(&self) -> Option<MonotonicMillis> {
        let initiated = self.initiated.map(|i| match i.accepted_at {
            Some(at) => at.saturating_add(i.timeout),
            None => i.request.local_deadline.0,
        });
        let response = self.response.map(|r| r.expires_at);
        initiated
            .into_iter()
            .chain(response)
            .min()
            .map(MonotonicMillis)
    }

    /// The sizes the context negotiates and observes with now.
    pub(crate) fn sizes(&self) -> ControlSizes {
        self.config.sizes()
    }

    /// Whether [`Self::reconfigure`] would adopt `sizes`, changing nothing.
    #[cfg_attr(not(feature = "device"), allow(dead_code))]
    pub(crate) fn accepts(&self, sizes: ControlSizes) -> bool {
        self.config.with_sizes(sizes).valid()
    }

    /// Adopt the owner's current sizes: receive allowance, local bound,
    /// response cap and family floor. Invalid sizes change nothing and
    /// return `false`. Changed sizes end every negotiation, inbound
    /// observation and queued response made under the old ones first --
    /// none of them may be published again -- while the handle counters
    /// carry on, so no internal identity is ever reused. Unchanged sizes
    /// keep the discovery state.
    pub(crate) fn reconfigure(&mut self, sizes: ControlSizes) -> bool {
        let next = self.config.with_sizes(sizes);
        if !next.valid() {
            return false;
        }
        if next != self.config {
            self.clear_discovery();
            self.config = next;
        }
        true
    }

    /// Track the current usable session. A change -- rekey, expiry, exhaustion
    /// -- discards every identity and record bound to another session, and is
    /// queued once for the owner. Serials only move forward: a session older
    /// than the newest one ever current is retired, never current again, so
    /// discovery state is never rolled back to it.
    fn sync_session(&mut self, current: Option<u64>) {
        let current = current.filter(|&s| s >= self.session_floor);
        if current == self.session {
            return;
        }
        if let Some(s) = current {
            self.session_floor = s;
        }
        self.session = current;
        self.session_change = Some(SessionChange { session: current });
        let keep = |s: u64| Some(s) == current;
        if self
            .initiated
            .is_some_and(|i| !keep(i.request.binding.session))
        {
            self.release_initiated();
        }
        if self.outbound.is_some_and(|o| !keep(o.session)) {
            self.outbound = None;
        }
        if self.inbound.is_some_and(|i| !keep(i.session)) {
            self.inbound = None;
        }
        if self.cap_counter.is_some_and(|(s, _)| !keep(s)) {
            self.cap_counter = None;
        }
        if self.response.is_some_and(|r| !keep(r.session)) {
            self.response = None;
            bump(&mut self.diagnostics.response_canceled);
        }
    }

    /// Report a send attempt of the initiated handle; `true` when it was this
    /// live request's to report. A stale or unknown handle changes nothing.
    ///
    /// The evidence policy stays the controller's: this only keeps the
    /// context's own lifecycle in step with it. A full Sent after early
    /// evidence ends the request; it confirms an early CAP_ACK's negotiation
    /// only when that ACK arrived at or after the acceptance, as the
    /// controller will apply it, and otherwise drops that negotiation while
    /// the request stays live to its network deadline.
    pub(crate) fn initiated_completion(
        &mut self,
        handle: SendHandle,
        completion: Completion,
        now: MonotonicMillis,
    ) -> bool {
        if self.advance(now.0).is_err() {
            return false;
        }
        let Some(mut i) = self.initiated.filter(|i| i.request.handle == handle) else {
            return false;
        };
        match completion {
            Completion::Sent { bytes, accepted_at } if i.accepted_at.is_none() => {
                if bytes != i.sent_u || accepted_at.0 < i.emitted_at || accepted_at.0 > now.0 {
                    // A short or impossible send is unknown, and terminal.
                    self.release_initiated();
                    return true;
                }
                i.accepted_at = Some(accepted_at.0);
                i.blocked = false;
                if let Some(arrival) = i.evidence_at {
                    if arrival >= accepted_at.0 {
                        if let Some(o) = self.outbound.as_mut() {
                            o.tentative = false;
                        }
                        self.initiated = None;
                        return true;
                    }
                    // Evidence older than the send itself confirms nothing.
                    if self.outbound.is_some_and(|o| o.tentative) {
                        self.outbound = None;
                    }
                }
            }
            Completion::WouldBlock if i.accepted_at.is_none() => i.blocked = true,
            Completion::Writable => i.blocked = false,
            Completion::Refused | Completion::OutcomeUnknown | Completion::Canceled => {
                self.release_initiated();
                return true;
            }
            _ => return false,
        }
        self.initiated = Some(i);
        true
    }

    /// Whether the retained initiated bytes may be sent (again) now: live,
    /// unaccepted, not blocked, not already answered, before its local
    /// deadline.
    pub(crate) fn may_send_initiated(&mut self, handle: SendHandle, now: MonotonicMillis) -> bool {
        if self.advance(now.0).is_err() {
            return false;
        }
        self.initiated.is_some_and(|i| {
            i.request.handle == handle
                && i.accepted_at.is_none()
                && i.evidence_at.is_none()
                && !i.blocked
        })
    }

    pub(crate) fn response_completion(
        &mut self,
        handle: SendHandle,
        completion: Completion,
        now: MonotonicMillis,
    ) -> bool {
        if self.advance(now.0).is_err() {
            return false;
        }
        let Some(mut r) = self.response.filter(|r| r.handle == handle.0) else {
            return false;
        };
        let u = match r.state {
            ResponseState::Queued => return false,
            ResponseState::Serialized { u }
            | ResponseState::Blocked { u }
            | ResponseState::Writable { u } => u,
        };
        match completion {
            Completion::Sent { .. }
            | Completion::Refused
            | Completion::OutcomeUnknown
            | Completion::Canceled => {
                // Terminal either way; a full Sent establishes no evidence.
                self.response = None;
                return true;
            }
            Completion::WouldBlock => r.state = ResponseState::Blocked { u },
            Completion::Writable if matches!(r.state, ResponseState::Blocked { .. }) => {
                r.state = ResponseState::Writable { u }
            }
            Completion::Writable => return false,
        }
        self.response = Some(r);
        true
    }

    pub(crate) fn may_send_response(&mut self, handle: SendHandle, now: MonotonicMillis) -> bool {
        if self.advance(now.0).is_err() {
            return false;
        }
        self.response.is_some_and(|r| {
            r.handle == handle.0
                && matches!(
                    r.state,
                    ResponseState::Serialized { .. } | ResponseState::Writable { .. }
                )
        })
    }

    /// All-or-nothing initiation admission: per-peer `max(1000 ms, SRTT)`
    /// pacing and the shared packet and full-U byte budgets.
    fn admit_initiation(
        &mut self,
        shared: &mut SharedAdmission,
        now: u64,
        u: u32,
        srtt: Option<u64>,
    ) -> Result<(), Refusal> {
        let pace = srtt.unwrap_or(0).max(1000);
        let peer = match self.last_initiation {
            Some(last) => match last.checked_add(pace) {
                Some(next) if now < next => Err(Some(next)),
                Some(_) => Ok(()),
                None => Err(None),
            },
            None => Ok(()),
        };
        shared.init_packets.refill(now);
        shared.init_bytes.refill(now);
        let verdict = later(
            peer,
            later(
                shared.init_packets.check(now, 1),
                shared.init_bytes.check(now, u64::from(u)),
            ),
        );
        match verdict {
            Ok(()) => {
                shared.init_packets.take(1);
                shared.init_bytes.take(u64::from(u));
                self.last_initiation = Some(now);
                Ok(())
            }
            Err(Some(at)) => {
                bump(&mut self.diagnostics.deferred);
                Err(Refusal::Deferred {
                    retry_at: MonotonicMillis(at),
                })
            }
            Err(None) => Err(Refusal::NeverAdmissible),
        }
    }

    fn admit_response(
        &mut self,
        shared: &mut SharedAdmission,
        now: u64,
        u: u32,
    ) -> Result<(), Refusal> {
        self.response_bucket.refill(now);
        shared.resp_packets.refill(now);
        shared.resp_bytes.refill(now);
        let verdict = later(
            self.response_bucket.check(now, 1),
            later(
                shared.resp_packets.check(now, 1),
                shared.resp_bytes.check(now, u64::from(u)),
            ),
        );
        match verdict {
            Ok(()) => {
                self.response_bucket.take(1);
                shared.resp_packets.take(1);
                shared.resp_bytes.take(u64::from(u));
                Ok(())
            }
            Err(Some(at)) => {
                bump(&mut self.diagnostics.deferred);
                Err(Refusal::Deferred {
                    retry_at: MonotonicMillis(at),
                })
            }
            Err(None) => Err(Refusal::NeverAdmissible),
        }
    }
}

/// Whether a response of `response_u` may answer a request of `request_u`:
/// never larger than the request, nor the responder's conservative cap.
pub(crate) fn response_fits(request_u: u32, response_u: u32, response_cap_u: u32) -> bool {
    response_u <= request_u && response_u <= response_cap_u
}

/// Every finite bound a response must also fit besides its request: the
/// responder's conservative cap and local send bound, the requester's
/// advertised receive allowance and the absolute ceiling.
fn response_cap(config: &ControlConfig, peer_max: u32) -> u32 {
    config
        .response_cap_u
        .min(config.local_max_u)
        .min(peer_max)
        .min(MAX_U)
}

/// The authenticated facts one receive hands to control dispatch.
struct Authentic {
    session: Option<u64>,
    counter: u64,
    exact: bool,
    original_u: u32,
    s4: u32,
    now: u64,
}

/// The receive-side half the generic receive path calls back into, once a
/// candidate has authenticated. Owned by [`Tunn::pmtu_read`] for one call.
pub(crate) struct ReadHook<'c> {
    ctx: &'c mut PmtuControl,
    entropy: &'c mut dyn ControlEntropy,
    report: ReadReport,
    wire_len: usize,
    exact: bool,
    candidate_path: u64,
    candidate: Option<PathCodec>,
    now: u64,
    hold: AnswerHold,
}

impl Tunn {
    /// The serial of the session in `slot` if E may use it: present, with
    /// nonces left, within reject-after-time, and with a never-reused serial.
    fn pmtu_session(&self, slot: usize) -> Result<u64, Refusal> {
        let session = self.sessions[slot]
            .as_ref()
            .ok_or(Refusal::NoUsableSession)?;
        if session.sending_exhausted() {
            return Err(Refusal::TransportCounterExhausted);
        }
        let age =
            self.timers[TimerName::TimeCurrent].saturating_sub(self.timers.session_timers[slot]);
        if age > self.amnezia.timers.keychain_expire() {
            return Err(Refusal::SessionExpired);
        }
        self.meta
            .unique_slot_serial(slot)
            .ok_or(Refusal::SessionIdentityExhausted)
    }

    /// The current usable session's slot and serial.
    fn pmtu_current(&self) -> Result<(usize, u64), Refusal> {
        let slot = self.current % N_SESSIONS;
        self.pmtu_session(slot).map(|serial| (slot, serial))
    }

    /// [`Self::pmtu_current`], unless `ctx` has seen a newer session: a
    /// retired pair is never E's current one.
    fn pmtu_live(&self, ctx: &PmtuControl) -> Result<(usize, u64), Refusal> {
        let (slot, serial) = self.pmtu_current()?;
        if serial < ctx.session_floor {
            return Err(Refusal::NoUsableSession);
        }
        Ok((slot, serial))
    }

    /// Undo a reselection that an enabled receive made of an older session
    /// than the one current at `before`. The legacy selector reselects on a
    /// timer-stamp tie; serials are never reused and only grow, so a lower
    /// one is a retired pair. A newer serial, or a `before` slot that has
    /// since emptied, stands. A saturated serial has no unique value: it is
    /// the newest allocation, so it is older than nothing.
    fn pmtu_keep_newer(&mut self, before: usize) {
        let after = self.current;
        if after == before || self.sessions[before % N_SESSIONS].is_none() {
            return;
        }
        let serial = |slot: usize| self.meta.unique_slot_serial(slot % N_SESSIONS);
        let older = match (serial(before), serial(after)) {
            (Some(b), Some(a)) => a < b,
            (None, Some(_)) => true,
            (_, None) => false,
        };
        if older {
            self.current = before;
        }
    }

    /// The current usable session's serial, for the owner and for invalidation.
    pub(crate) fn pmtu_current_session(&self) -> Option<u64> {
        self.pmtu_current().ok().map(|(_, s)| s)
    }

    /// Synchronize `ctx` with the current session, returning a change once.
    pub(crate) fn pmtu_sync(&self, ctx: &mut PmtuControl) -> Option<SessionChange> {
        ctx.sync_session(self.pmtu_current_session());
        ctx.take_session_change()
    }

    fn pmtu_s4(&self) -> u32 {
        // S is a u16 on the wire configuration, so this cannot truncate.
        self.amnezia.transport_junk_size() as u32
    }

    /// Whether this profile can frame an E message with every mandatory byte:
    /// header protection needs a nonce-sized S4, and the effective imitation
    /// must pass the existing header-protection policy.
    fn pmtu_representable(&self) -> Result<(), Refusal> {
        let resolved = self.amnezia.resolve_imitation(self.imitation_protocol());
        if resolved.header_protection_enabled()
            && (resolved.transport_junk_size() < NONCE_SIZE
                || resolved.check_header_protection_nonce().is_err())
        {
            return Err(Refusal::UnrepresentableProfile);
        }
        Ok(())
    }

    /// Seal `plaintext` on the session in `slot` as one exact E frame: no
    /// padding, no trailer, the mandatory S4 prefix and header protection
    /// kept. The caller has checked the session, sizes and admission; this
    /// re-checks the frame against `dst` before the nonce. Ticks only the
    /// packet-level sent timer: never data timers, bytes or the UDP window.
    fn seal_pmtu<'a>(
        &mut self,
        slot: usize,
        plaintext: &[u8],
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], Refusal> {
        let u = control_u(plaintext.len() as u32, self.pmtu_s4()).ok_or(Refusal::SizeMismatch)?;
        if dst.len() < u as usize {
            return Err(Refusal::DestinationTooSmall {
                required: u,
                allowed: dst.len().min(MAX_U as usize) as u32,
            });
        }
        self.pmtu_representable()?;
        let protocol = self.imitation_protocol();
        let Some(session) = self.sessions[slot].as_ref() else {
            return Err(Refusal::NoUsableSession);
        };
        let size = session
            .format_packet_data(
                self.handshake.obf,
                &mut self.handshake.rng,
                plaintext,
                0,
                dst,
            )
            .map_err(|_| Refusal::TransportCounterExhausted)?
            .len();
        let framed = self
            .amnezia
            .resolve_imitation(protocol)
            .prepend_outbound_with_trailer(
                self.handshake.obf,
                dst,
                size,
                None,
                &mut self.handshake.rng,
            )
            .map_err(|_| Refusal::PostSeal)?;
        if framed.len() != u as usize {
            return Err(Refusal::PostSeal);
        }
        self.timer_tick(TimerName::TimeLastPacketSent);
        Ok(framed)
    }

    /// Serialize the controller's `request` as CAP_REQ or PROBE, exactly at its
    /// target U, on the current session it is bound to.
    ///
    /// Every refusal precedes the nonce, the framing draws, the rate budgets
    /// and any context mutation except the time -- among them a different
    /// request while the one initiated slot is occupied. On success the
    /// context owns the request's metadata; the caller owns the bytes until a
    /// terminal completion and reports them with [`Encoded::serialized`].
    pub(crate) fn pmtu_encode<'a>(
        &mut self,
        ctx: &mut PmtuControl,
        shared: &mut SharedAdmission,
        input: EncodeInput<'_>,
        dst: &'a mut [u8],
    ) -> Result<Encoded<'a>, Refusal> {
        let now = input.now.0;
        let r = *input.request;
        if !ctx.config.enabled || !ctx.qualified {
            return Err(Refusal::Disabled);
        }
        ctx.advance(now)?;
        ctx.sync_session(self.pmtu_current_session());
        if r.handle.0 == 0
            || r.id.sequence == 0
            || !nonzero(&r.id.epoch_nonce)
            || input.emitted_at.0 > now
            || r.local_deadline.0 <= input.emitted_at.0
            || now >= r.local_deadline.0
        {
            return Err(Refusal::InvalidRequest);
        }
        // Handles only grow: a retry of a serialized one resends its bytes.
        if r.handle.0 <= ctx.last_handle {
            return Err(Refusal::AlreadySerialized);
        }
        // One initiated slot: a different request waits for this one to end.
        if ctx.initiated.is_some() {
            return Err(Refusal::InitiationBusy);
        }
        if r.binding.peer != ctx.config.peer
            || r.binding.path != ctx.path
            || r.binding.profile != ctx.profile
        {
            return Err(Refusal::StaleBinding);
        }
        let (slot, serial) = self.pmtu_live(ctx)?;
        if r.binding.session != serial {
            return Err(Refusal::StaleBinding);
        }
        let s4 = self.pmtu_s4();
        let target = r.target.get();
        let (header, len, ceiling) = match r.kind {
            RequestKind::Capability => {
                if nonzero(&r.receiver_nonce) {
                    return Err(Refusal::InvalidRequest);
                }
                if control_u(CAP_REQ_LEN as u32, s4) != Some(target) {
                    return Err(Refusal::SizeMismatch);
                }
                let header = Header {
                    kind: Kind::CapReq,
                    plaintext_len: CAP_REQ_LEN as u32,
                    origin_nonce: r.id.epoch_nonce,
                    receiver_nonce: [0; 16],
                    sequence: r.id.sequence,
                    origin_session: r.binding.session,
                    origin_path: r.binding.path,
                    origin_profile: r.binding.profile,
                    requested_u: 0,
                    observed_u: 0,
                    supported_versions: ctx.config.supported_versions,
                    selected_version: 0,
                    receive_max_u: ctx.config.receive_max_u,
                };
                let ceiling = input.limits.control_u.min(ctx.config.local_max_u);
                (header, CAP_REQ_LEN as u32, ceiling)
            }
            RequestKind::SecondaryReadiness | RequestKind::SecondaryProbe => {
                return Err(Refusal::InvalidRequest);
            }
            RequestKind::Probe => {
                let Some(o) = ctx.outbound.filter(|o| {
                    !o.tentative
                        && o.epoch_nonce == r.id.epoch_nonce
                        && o.session == serial
                        && o.path == ctx.path
                        && o.profile == ctx.profile
                        && o.receiver_nonce == r.receiver_nonce
                }) else {
                    return Err(Refusal::NotNegotiated);
                };
                let len = probe_plaintext_len(target, s4).ok_or(Refusal::SizeMismatch)?;
                let header = Header {
                    kind: Kind::Probe,
                    plaintext_len: len,
                    origin_nonce: r.id.epoch_nonce,
                    receiver_nonce: r.receiver_nonce,
                    sequence: r.id.sequence,
                    origin_session: r.binding.session,
                    origin_path: r.binding.path,
                    origin_profile: r.binding.profile,
                    requested_u: target,
                    observed_u: 0,
                    supported_versions: 0,
                    selected_version: 1,
                    receive_max_u: 0,
                };
                // The one-call candidate cap, intersected with every bound.
                let ceiling = input
                    .limits
                    .candidate_u
                    .min(o.peer_receive_max)
                    .min(ctx.config.local_max_u)
                    .min(MAX_U);
                (header, len, ceiling)
            }
        };
        if target > ceiling {
            return Err(Refusal::ExceedsLimit {
                required: target,
                allowed: ceiling,
            });
        }
        if dst.len() < target as usize {
            return Err(Refusal::DestinationTooSmall {
                required: target,
                allowed: dst.len().min(MAX_U as usize) as u32,
            });
        }
        self.pmtu_representable()?;
        let mut plaintext = vec![0u8; len as usize];
        encode_plaintext(&header, &mut plaintext).map_err(|_| Refusal::InvalidRequest)?;
        ctx.admit_initiation(shared, now, target, input.srtt_ms)?;
        let bytes = self.seal_pmtu(slot, &plaintext, dst)?;
        ctx.last_handle = r.handle.0;
        ctx.initiated = Some(Initiated {
            request: r,
            sent_u: target,
            emitted_at: input.emitted_at.0,
            timeout: r.local_deadline.0 - input.emitted_at.0,
            accepted_at: None,
            blocked: false,
            evidence_at: None,
        });
        Ok(Encoded {
            bytes,
            handle: r.handle,
            binding: r.binding,
            actual: r.target,
            kind: r.kind,
        })
    }

    /// Receive one datagram with E dispatch: authenticate, adopt an eligible
    /// new source (invalidating the old path first), then either dispatch
    /// authenticated control -- before IP validation, never to the TUN -- or
    /// commit as today. `TunnResult` is the legacy result; control returns
    /// `Done`. Responses are queued, never emitted here (see [`Self::pmtu_poll`]).
    pub(crate) fn pmtu_read<'a>(
        &mut self,
        ctx: &mut PmtuControl,
        entropy: &mut dyn ControlEntropy,
        ingress: Ingress,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> (TunnResult<'a>, ReadReport) {
        self.pmtu_read_holding(ctx, entropy, ingress, AnswerHold::default(), datagram, dst)
    }

    /// [`Self::pmtu_read`], refusing to commit an authenticated handshake
    /// message whose mandatory answer `hold` says could not be owned once
    /// this receive's adoption or session change is applied. Such a refusal
    /// is `OutputBudgetExceeded` with nothing accepted: the handshake state
    /// and its replay timestamp are untouched, and an eligible adoption --
    /// authenticated and replay-checked first -- still happens, so the
    /// invalidations it causes reach the owner before the identical datagram
    /// is retried.
    pub(crate) fn pmtu_read_holding<'a>(
        &mut self,
        ctx: &mut PmtuControl,
        entropy: &mut dyn ControlEntropy,
        ingress: Ingress,
        hold: AnswerHold,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> (TunnResult<'a>, ReadReport) {
        let now = ingress.now;
        let mut report = ReadReport::default();
        if datagram.is_empty() {
            return (TunnResult::Done, report);
        }
        if let Err(refusal) = ctx.advance(now.0) {
            report.refused = Some(refusal);
            return (TunnResult::Done, report);
        }
        // Retired-socket input and stale path tokens die before authentication.
        if ingress.retired || ingress.candidate_path < ctx.path {
            report.refused = Some(Refusal::RetiredInput);
            return (TunnResult::Done, report);
        }
        ctx.sync_session(self.pmtu_current_session());
        let exact = !ingress.truncated && ingress.original_u as usize == datagram.len();
        let mut hook = ReadHook {
            ctx,
            entropy,
            report,
            wire_len: datagram.len(),
            exact,
            candidate_path: ingress.candidate_path,
            candidate: ingress.candidate,
            now: now.0,
            hold,
        };
        self.meta.begin_receive();
        let result = self.decapsulate_source_with(
            ingress.source.map(Source::from),
            datagram,
            dst,
            ingress.limits.ordinary_budget(),
            Some(&mut hook),
        );
        let mut report = hook.report;
        report.accepted = self.meta.take_receive_input();
        let current = self.pmtu_current_session();
        hook.ctx.sync_session(current);
        (result, report)
    }

    /// The accepted half of [`Self::pmtu_read`], from the generic receive path.
    pub(super) fn commit_pmtu<'a>(
        &mut self,
        hook: &mut ReadHook<'_>,
        packet: Authenticated,
        datagram: &[u8],
        hint: Option<super::amnezia::AmneziaImitationProtocol>,
        dst: &'a mut [u8],
        budget: OutputBudget,
    ) -> TunnResult<'a> {
        let moves = packet.kind().moves_endpoint();
        hook.report.peer_authenticated = moves;
        let adopting = moves && hook.candidate_path > hook.ctx.path;
        let (answers, response) = match packet {
            Authenticated::HandshakeInit(_) => (true, false),
            Authenticated::HandshakeResponse(_) => (true, true),
            Authenticated::CookieReply(_) | Authenticated::Data { .. } => (false, false),
        };
        let held = answers
            && ((adopting && hook.hold.on_adoption) || (response && hook.hold.on_session_change));
        if answers && hook.hold.prepare {
            // Everything the owner does once this commits must not fail: a
            // candidate it cannot adopt, or a fresh epoch nonce it cannot
            // get -- the adoption's, a response's new session's -- refuses
            // the commit now, before any adoption, handshake or replay state
            // moves, as a capacity refusal before authentication would.
            if adopting && hook.hold.adoption_unusable {
                hook.report.answer_refused = Some(AnswerRefusal::Unadoptable);
                return TunnResult::Err(WireGuardError::OutputBudgetExceeded);
            }
            for (slot, needed) in [(0, adopting), (1, response && !held)] {
                if !needed {
                    continue;
                }
                match fresh_nonce(&mut *hook.entropy) {
                    Ok(n) => hook.report.nonces[slot] = Some(n),
                    Err(_) => {
                        hook.report.nonces = [None, None];
                        hook.report.answer_refused = Some(AnswerRefusal::Entropy);
                        return TunnResult::Err(WireGuardError::OutputBudgetExceeded);
                    }
                }
            }
        }
        if adopting {
            // The candidate's sizes and qualification are the new path's
            // from here on: this packet is dispatched under them.
            hook.ctx
                .path_changed_to(hook.candidate_path, hook.candidate);
            hook.report.path_adopted = true;
        }
        if held {
            // The answer could not be owned: refuse the response-producing
            // commit, as a capacity refusal before authentication would.
            hook.report.answer_refused = Some(AnswerRefusal::Held);
            return TunnResult::Err(WireGuardError::OutputBudgetExceeded);
        }
        if !hook.ctx.config.enabled {
            return self.commit_with_imitation_and_budget(packet, datagram, hint, dst, budget);
        }
        if let Authenticated::Data {
            receiver_idx,
            len,
            counter,
        } = packet
        {
            if dst.get(..len).is_some_and(is_control) {
                self.commit_control(hook, receiver_idx, len, counter, dst);
                return TunnResult::Done;
            }
        }
        // Data on a retired pair is still delivered, but does not reselect it.
        let before = self.current;
        let result = self.commit_with_imitation_and_budget(packet, datagram, hint, dst, budget);
        self.pmtu_keep_newer(before);
        result
    }

    /// Authenticated control: the packet-level side of `commit_data` (session
    /// selection, the received-packet timer, the accepted-input record), but
    /// no data timer, byte count, UDP-window observation or TUN output. The
    /// replay state the AEAD consumed is final whatever the dispatch finds.
    /// Selection is by serial: a newer pair becomes current as it would for
    /// data, a retired one never does, whatever the timer stamps say.
    fn commit_control(
        &mut self,
        hook: &mut ReadHook<'_>,
        receiver_idx: u32,
        len: usize,
        counter: u64,
        dst: &[u8],
    ) {
        let before = self.current;
        self.set_current_session(receiver_idx as usize);
        self.pmtu_keep_newer(before);
        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.meta.note_input(
            ReportKind::TransportData,
            AuthenticatedPacketKind::Transport,
        );
        hook.ctx.sync_session(self.pmtu_current_session());
        let current = hook.ctx.session;
        let slot = receiver_idx as usize % N_SESSIONS;
        // Responses go back on the session pair that authenticated the request,
        // only while it is the current usable one.
        let session = self.pmtu_session(slot).ok().filter(|&s| Some(s) == current);
        let s4 = self.pmtu_s4();
        let original_u = hook.wire_len as u32;
        let exact = hook.exact && control_u(len as u32, s4) == Some(original_u);
        let facts = Authentic {
            session,
            counter,
            exact,
            original_u,
            s4,
            now: hook.now,
        };
        if !hook.ctx.qualified {
            // An unqualified path takes no part in discovery: the frame's
            // replay and session effects above stand, but it is neither
            // answered nor observed.
            bump(&mut hook.ctx.diagnostics.unqualified);
            return;
        }
        let disposition = match parse(&dst[..len]) {
            Err(ParseError::UnknownEnvelope) => {
                bump(&mut hook.ctx.diagnostics.unknown_envelope);
                Disposition::UnknownEnvelope
            }
            Err(ParseError::Malformed(m)) => {
                bump(&mut hook.ctx.diagnostics.malformed);
                Disposition::Malformed(m)
            }
            Ok(header) => dispatch(hook, header, &facts),
        };
        if matches!(disposition, Disposition::Ignored(_)) {
            bump(&mut hook.ctx.diagnostics.ignored);
        }
        hook.report.control = Some(disposition);
    }

    /// Serialize the queued response, if it may go now: its session still
    /// current, its U within the request, the responder cap and local send
    /// bound, the requester's receive allowance, this call's control cap and
    /// `dst`, and the response budgets granting it. An unfittable response is
    /// dropped with a local reason; a short `dst` or a rate refusal keeps it
    /// queued until its deadline. Each refusal precedes the nonce.
    pub(crate) fn pmtu_poll<'a>(
        &mut self,
        ctx: &mut PmtuControl,
        shared: &mut SharedAdmission,
        limits: Limits,
        now: MonotonicMillis,
        dst: &'a mut [u8],
    ) -> Result<ResponseOutput<'a>, Refusal> {
        if !ctx.config.enabled || !ctx.qualified {
            return Err(Refusal::Disabled);
        }
        ctx.advance(now.0)?;
        ctx.sync_session(self.pmtu_current_session());
        let Some(mut r) = ctx.response.filter(|r| r.state == ResponseState::Queued) else {
            return Err(Refusal::NothingQueued);
        };
        let (slot, serial) = self.pmtu_live(ctx)?;
        if serial != r.session || r.path != ctx.path || r.profile != ctx.profile {
            ctx.response = None;
            bump(&mut ctx.diagnostics.response_canceled);
            return Err(Refusal::StaleBinding);
        }
        let u = control_u(ACK_LEN as u32, self.pmtu_s4()).ok_or(Refusal::SizeMismatch)?;
        let allowed = r
            .request_u
            .min(response_cap(&ctx.config, r.peer_max))
            .min(limits.control_u);
        if u > allowed {
            ctx.response = None;
            bump(&mut ctx.diagnostics.response_oversize);
            return Err(Refusal::ExceedsLimit {
                required: u,
                allowed,
            });
        }
        if dst.len() < u as usize {
            return Err(Refusal::DestinationTooSmall {
                required: u,
                allowed: dst.len().min(MAX_U as usize) as u32,
            });
        }
        self.pmtu_representable()?;
        let mut plaintext = [0u8; ACK_LEN];
        encode_plaintext(&r.header, &mut plaintext).map_err(|_| Refusal::InvalidRequest)?;
        ctx.admit_response(shared, now.0, u)?;
        let bytes = self.seal_pmtu(slot, &plaintext, dst)?;
        r.state = ResponseState::Serialized { u };
        ctx.response = Some(r);
        Ok(ResponseOutput {
            bytes,
            handle: SendHandle(r.handle),
            kind: r.header.kind,
        })
    }
}

/// Validate one authenticated, well-formed header against the context.
fn dispatch(hook: &mut ReadHook<'_>, h: Header, facts: &Authentic) -> Disposition {
    if !facts.exact {
        return Disposition::Ignored(Ignored::NotExact);
    }
    let Some(session) = facts.session else {
        return Disposition::Ignored(Ignored::Session);
    };
    match h.kind {
        Kind::CapReq => cap_req(hook, h, session, facts),
        Kind::Probe => probe(hook, h, session, facts),
        Kind::CapAck | Kind::ProbeAck => ack(hook, h, session, facts),
    }
}

fn next_handle(ctx: &mut PmtuControl) -> Option<u64> {
    let h = ctx.response_handle.checked_add(1)?;
    ctx.response_handle = h;
    Some(h)
}

fn cap_req(hook: &mut ReadHook<'_>, h: Header, session: u64, facts: &Authentic) -> Disposition {
    let ctx = &mut *hook.ctx;
    if ctx
        .cap_counter
        .is_some_and(|(s, c)| s == session && facts.counter <= c)
    {
        return Disposition::Ignored(Ignored::Reordered);
    }
    ctx.cap_counter = Some((session, facts.counter));
    let selected = select_version(ctx.config.supported_versions, h.supported_versions);
    // A newer accepted request supersedes the old record, whatever it selects;
    // even the no-common-version diagnostic carries a fresh challenge.
    ctx.inbound = None;
    let Ok(receiver_nonce) = fresh_nonce(hook.entropy) else {
        bump(&mut ctx.diagnostics.entropy_failures);
        return Disposition::ResponseDropped(Dropped::EntropyFailure);
    };
    // Only a protocol this build runs opens a record for its probes. The
    // offer is validated as a subset of those, so this is protocol 1.
    if selected != 0 && IMPLEMENTED_VERSIONS & (1 << (selected - 1)) != 0 {
        ctx.inbound = Some(Inbound {
            session,
            path: ctx.path,
            profile: ctx.profile,
            version: selected,
            origin_nonce: h.origin_nonce,
            origin_session: h.origin_session,
            origin_path: h.origin_path,
            origin_profile: h.origin_profile,
            receiver_nonce,
            peer_max: h.receive_max_u,
            base_seen: false,
        });
    }
    let reply = Header {
        kind: Kind::CapAck,
        plaintext_len: ACK_LEN as u32,
        receiver_nonce,
        requested_u: 0,
        observed_u: 0,
        supported_versions: ctx.config.supported_versions,
        selected_version: selected,
        receive_max_u: ctx.config.receive_max_u,
        ..h
    };
    respond(ctx, reply, session, h.receive_max_u, facts)
}

fn probe(hook: &mut ReadHook<'_>, h: Header, session: u64, facts: &Authentic) -> Disposition {
    let ctx = &mut *hook.ctx;
    // A version-1 PROBE is answered only inside a version-1 negotiation.
    let Some(mut record) = ctx.inbound.filter(|i| {
        i.version == h.selected_version
            && i.session == session
            && i.path == ctx.path
            && i.profile == ctx.profile
            && i.origin_nonce == h.origin_nonce
            && i.origin_session == h.origin_session
            && i.origin_path == h.origin_path
            && i.origin_profile == h.origin_profile
            && i.receiver_nonce == h.receiver_nonce
    }) else {
        return Disposition::Ignored(Ignored::NotNegotiated);
    };
    if h.requested_u != facts.original_u {
        return Disposition::Ignored(Ignored::NotExact);
    }
    if facts.original_u >= ctx.config.family_floor_u {
        record.base_seen = true;
        ctx.inbound = Some(record);
    }
    let reply = Header {
        kind: Kind::ProbeAck,
        plaintext_len: ACK_LEN as u32,
        requested_u: facts.original_u,
        observed_u: facts.original_u,
        ..h
    };
    respond(ctx, reply, session, record.peer_max, facts)
}

/// Queue `reply` if it fits its request and every bound known now, the
/// requester's allowance `peer_max` included; the per-call cap and `dst` are
/// checked again at [`Tunn::pmtu_poll`]. Nothing here claims a nonce.
fn respond(
    ctx: &mut PmtuControl,
    reply: Header,
    session: u64,
    peer_max: u32,
    facts: &Authentic,
) -> Disposition {
    let Some(u) = control_u(ACK_LEN as u32, facts.s4) else {
        bump(&mut ctx.diagnostics.response_oversize);
        return Disposition::ResponseDropped(Dropped::Oversize);
    };
    if !response_fits(facts.original_u, u, response_cap(&ctx.config, peer_max)) {
        bump(&mut ctx.diagnostics.response_oversize);
        return Disposition::ResponseDropped(Dropped::Oversize);
    }
    if ctx.response.is_some() {
        bump(&mut ctx.diagnostics.response_busy);
        return Disposition::ResponseDropped(Dropped::Busy);
    }
    // Handles never wrap: an exhausted context answers nothing more.
    let (Some(expires_at), Some(handle)) =
        (facts.now.checked_add(RESPONSE_TIMEOUT_MS), next_handle(ctx))
    else {
        bump(&mut ctx.diagnostics.response_busy);
        return Disposition::ResponseDropped(Dropped::Busy);
    };
    ctx.response = Some(Response {
        handle,
        header: reply,
        session,
        path: ctx.path,
        profile: ctx.profile,
        request_u: facts.original_u,
        peer_max,
        expires_at,
        state: ResponseState::Queued,
    });
    Disposition::Responded
}

fn ack(hook: &mut ReadHook<'_>, h: Header, session: u64, facts: &Authentic) -> Disposition {
    let ctx = &mut *hook.ctx;
    let Some(mut i) = ctx.initiated.filter(|i| {
        let r = &i.request;
        let kind = match r.kind {
            RequestKind::Capability => Kind::CapAck,
            RequestKind::Probe => Kind::ProbeAck,
            RequestKind::SecondaryReadiness | RequestKind::SecondaryProbe => return false,
        };
        h.kind == kind
            && h.origin_nonce == r.id.epoch_nonce
            && h.sequence == r.id.sequence
            && h.origin_session == r.binding.session
            && h.origin_path == r.binding.path
            && h.origin_profile == r.binding.profile
            && session == r.binding.session
            && ctx.path == r.binding.path
            && ctx.profile == r.binding.profile
    }) else {
        return Disposition::Ignored(Ignored::Unmatched);
    };
    // One live request yields evidence once, however many copies arrive.
    if i.evidence_at.is_some() {
        return Disposition::Ignored(Ignored::Duplicate);
    }
    let early = i.accepted_at.is_none();
    let r = i.request;
    let receipt = Receipt {
        id: ProbeId {
            epoch_nonce: r.id.epoch_nonce,
            sequence: r.id.sequence,
        },
        binding: r.binding,
        handle: r.handle,
        arrived_at: MonotonicMillis(facts.now),
    };
    let evidence = match h.kind {
        Kind::CapAck => {
            if h.selected_version
                != select_version(ctx.config.supported_versions, h.supported_versions)
            {
                return Disposition::Ignored(Ignored::InconsistentVersion);
            }
            if h.selected_version > 1 {
                return Disposition::Ignored(Ignored::UnimplementedVersion);
            }
            let Ok(receive_max) = UdpPayloadBytes::new(h.receive_max_u) else {
                return Disposition::Ignored(Ignored::Unmatched);
            };
            if h.selected_version == 1 {
                ctx.outbound = Some(Outbound {
                    epoch_nonce: r.id.epoch_nonce,
                    session,
                    path: ctx.path,
                    profile: ctx.profile,
                    receiver_nonce: h.receiver_nonce,
                    peer_receive_max: h.receive_max_u,
                    tentative: early,
                });
            } else {
                ctx.outbound = None;
            }
            ControlEvidence::Capability(CapabilityConfirmed::new(
                receipt,
                h.receiver_nonce,
                h.selected_version,
                receive_max,
            ))
        }
        _ => {
            if h.receiver_nonce != r.receiver_nonce
                || h.requested_u != i.sent_u
                || h.observed_u != i.sent_u
                || !ctx.outbound.is_some_and(|o| {
                    o.epoch_nonce == r.id.epoch_nonce
                        && o.session == session
                        && o.receiver_nonce == h.receiver_nonce
                })
            {
                return Disposition::Ignored(Ignored::Unmatched);
            }
            let Ok(observed) = UdpPayloadBytes::new(h.observed_u) else {
                return Disposition::Ignored(Ignored::Unmatched);
            };
            ControlEvidence::Ack(VerifiedAck::new(receipt, observed, h.receiver_nonce))
        }
    };
    if early {
        // Before its full Sent the request is not over: the delayed Sent
        // still completes it, and the controller decides the evidence then.
        i.evidence_at = Some(facts.now);
        ctx.initiated = Some(i);
    } else {
        ctx.initiated = None;
    }
    hook.report.evidence = Some(evidence);
    Disposition::Evidence
}

/// The mandatory complete U of every datagram an enabled owner must be able
/// to emit under its bootstrap and current caps, from this tunnel's actual
/// profile. Optional padding, trailers and ordinary Jc junk shrink to a
/// budget and are not here.
#[cfg_attr(not(feature = "device"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MandatorySizes {
    pub(crate) initiation: u32,
    pub(crate) response: u32,
    pub(crate) keepalive: u32,
    pub(crate) cap_req: u32,
    pub(crate) ack: u32,
    /// The largest pre-handshake imitation datagram the profile can emit, or 0.
    pub(crate) imitation: u32,
    /// The smallest protocol-shaped Jc junk datagram the profile must emit
    /// whole (its protocol minimum), or 0: ordinary junk is clamped to the
    /// budget at both ends and is optional.
    pub(crate) junk: u32,
}

#[cfg_attr(not(feature = "device"), allow(dead_code))]
impl MandatorySizes {
    /// The largest of them: what activation needs to fit.
    pub(crate) fn max(&self) -> u32 {
        self.initiation
            .max(self.response)
            .max(self.keepalive)
            .max(self.cap_req)
            .max(self.ack)
            .max(self.imitation)
            .max(self.junk)
    }
}

/// Why a profile has no mandatory-size bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MandatoryRefusal {
    /// E cannot carry its mandatory framing (header protection without a
    /// nonce-sized S4, a refused layout, a size outside the U domain).
    Unrepresentable,
    /// The pre-handshake imitation sequence has no upper bound provable from
    /// the serializers' exposed facts: QUIC (its ClientHello length varies
    /// with the draw), SIP and STUN (private shape tables), and DNS with no
    /// configured domain (a generated host). Refused rather than estimated.
    ImitationUnbounded,
}

/// The exact largest datagram of the DNS imitation sequence for `domain`:
/// the real serializer run once on a fixed seed. Its lengths do not depend
/// on the draw -- `build_query` draws only the two-byte transaction id; the
/// question is the configured name, its type and class -- so this one run
/// is the bound for every run (checked across seeds and adversarial names
/// by the tests).
#[cfg_attr(not(feature = "device"), allow(dead_code))]
fn dns_imitation_bound(domain: &str) -> Option<u32> {
    let mut rng = <rand_chacha::ChaCha8Rng as rand_core::SeedableRng>::seed_from_u64(0);
    super::imitation::dns::generate(domain, &mut rng)
        .iter()
        .map(|d| u32::try_from(d.len()).ok())
        .try_fold(0u32, |max, len| Some(max.max(len?)))
}

/// The mandatory sizes of a profile, for an owner's bootstrap preflight
/// before any peer state changes. Every value is a deterministic upper
/// bound from the serializers' own constants and the configured prefixes --
/// the same profile always gets the same answer, and no draw can exceed it
/// -- or the profile is refused. Optional bytes (content padding, random
/// trailers, ordinary Jc junk) are clamped to the budget when produced and
/// are not mandatory; Auto imitation emits no pre-handshake datagrams.
#[cfg_attr(not(feature = "device"), allow(dead_code))]
pub(crate) fn mandatory_sizes(
    amnezia: &super::amnezia::AmneziaConfig,
) -> Result<MandatorySizes, MandatoryRefusal> {
    use super::amnezia::AmneziaImitationProtocol as P;
    use super::{HANDSHAKE_INIT_SZ, HANDSHAKE_RESP_SZ};
    use MandatoryRefusal::{ImitationUnbounded, Unrepresentable};
    let s4 = u32::try_from(amnezia.transport_junk_size()).map_err(|_| Unrepresentable)?;
    if amnezia.header_protection_enabled()
        && (amnezia.transport_junk_size() < NONCE_SIZE
            || amnezia.check_header_protection_nonce().is_err())
    {
        return Err(Unrepresentable);
    }
    let to_u = |n: Option<usize>| {
        n.and_then(|n| u32::try_from(n).ok())
            .filter(|&u| u <= MAX_U)
            .ok_or(Unrepresentable)
    };
    let initiation = to_u(HANDSHAKE_INIT_SZ.checked_add(amnezia.handshake_init_junk_size()))?;
    let response = to_u(HANDSHAKE_RESP_SZ.checked_add(amnezia.handshake_response_junk_size()))?;
    // An empty transport frame: the keepalive a response is answered with.
    let keepalive = to_u(OVERHEAD.checked_add(s4).map(|u| u as usize))?;
    let cap_req = control_u(CAP_REQ_LEN as u32, s4).ok_or(Unrepresentable)?;
    let ack = control_u(ACK_LEN as u32, s4).ok_or(Unrepresentable)?;
    let burst = amnezia.emits_pre_handshake();
    let protocol = amnezia.imitation.protocol;
    let imitation = if burst && amnezia.has_imitation_sequence() {
        match protocol {
            P::Dns => {
                let domain = amnezia.imitation.domain().ok_or(ImitationUnbounded)?;
                let bound = dns_imitation_bound(domain).ok_or(Unrepresentable)?;
                to_u(Some(bound as usize))?
            }
            P::Quic | P::Sip | P::Stun => return Err(ImitationUnbounded),
            P::None | P::Auto => 0,
        }
    } else {
        0
    };
    // Protocol-shaped Jc junk keeps its protocol minimum under any budget
    // (`budget::junk_range`); the unbounded range's low end is that minimum.
    let junk = if burst && protocol != P::None && amnezia.pre_handshake_junk.is_enabled() {
        let (lo, _) = amnezia
            .pre_handshake_junk_range_within(OutputBudget::UNBOUNDED)
            .map_err(|_| Unrepresentable)?;
        to_u(Some(lo))?
    } else {
        0
    };
    Ok(MandatorySizes {
        initiation,
        response,
        keepalive,
        cap_req,
        ack,
        imitation,
        junk,
    })
}

// The owner seams; their only callers are the Device owner and its tests.
#[cfg_attr(not(feature = "device"), allow(dead_code))]
impl Tunn {
    /// The bytes a transport frame adds to its plaintext under this profile:
    /// the 32-byte header and tag plus the fixed S4 prefix.
    pub(crate) fn pmtu_transport_overhead(&self) -> u32 {
        OVERHEAD + self.pmtu_s4()
    }

    /// The current usable session's serial, or none, without changing
    /// anything: the owner's readiness check before an application write.
    pub(crate) fn pmtu_has_usable_session(&self) -> bool {
        self.pmtu_current().is_ok()
    }

    /// Whether the session with this never-reused serial is still held and
    /// usable for sending (present, nonces left, within reject-after-time):
    /// what an owned transport frame sealed by it needs before a retry.
    pub(crate) fn pmtu_serial_usable(&self, serial: u64) -> bool {
        (0..N_SESSIONS).any(|slot| self.pmtu_session(slot) == Ok(serial))
    }

    /// Commit a packet the owner already authenticated, through the same
    /// E-aware commit [`Self::pmtu_read`] uses: one authentication and replay
    /// operation per datagram, then adoption before dispatch, control before
    /// IP validation and the legacy commit otherwise.
    ///
    /// For the Device's anonymous ingress, which must authenticate under the
    /// candidate peer's lock before it knows which tunnel owns a reading.
    /// The owner must have authenticated `packet` with
    /// `authenticate_with_budget(.., ingress.limits.ordinary_budget())`, so
    /// mandatory response storage was preflighted before any state moved;
    /// the owner's limits may have changed since (its own entry runs in
    /// between), so the mandatory answer is admitted again here, under
    /// `ingress.limits`, before anything is adopted or consumed.
    /// Retired input and stale path tokens must be refused by the owner
    /// before authenticating; here they are refused again, after the replay
    /// state the authentication consumed, which is never rolled back.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn pmtu_commit_authenticated<'a>(
        &mut self,
        ctx: &mut PmtuControl,
        entropy: &mut dyn ControlEntropy,
        ingress: Ingress,
        packet: Authenticated,
        datagram: &[u8],
        hint: Option<super::amnezia::AmneziaImitationProtocol>,
        dst: &'a mut [u8],
    ) -> (TunnResult<'a>, ReadReport) {
        let now = ingress.now;
        let mut report = ReadReport::default();
        if let Err(refusal) = ctx.advance(now.0) {
            report.refused = Some(refusal);
            return (TunnResult::Done, report);
        }
        if ingress.retired || ingress.candidate_path < ctx.path {
            report.refused = Some(Refusal::RetiredInput);
            return (TunnResult::Done, report);
        }
        // A refused answer leaves the authenticated handshake unconsumed: the
        // same datagram can be retried once the answer can be owned.
        if let Err(e) =
            self.admit_answer(packet.kind(), dst.len(), ingress.limits.ordinary_budget())
        {
            return (TunnResult::Err(e), report);
        }
        ctx.sync_session(self.pmtu_current_session());
        let exact = !ingress.truncated && ingress.original_u as usize == datagram.len();
        let mut hook = ReadHook {
            ctx,
            entropy,
            report,
            wire_len: datagram.len(),
            exact,
            candidate_path: ingress.candidate_path,
            candidate: ingress.candidate,
            now: now.0,
            hold: AnswerHold::default(),
        };
        self.meta.begin_receive();
        let result = self.commit_pmtu(
            &mut hook,
            packet,
            datagram,
            hint,
            dst,
            ingress.limits.ordinary_budget(),
        );
        let mut report = hook.report;
        report.accepted = self.meta.take_receive_input();
        let current = self.pmtu_current_session();
        hook.ctx.sync_session(current);
        (result, report)
    }

    /// Drain one packet the tunnel already owns (accepted before the owner
    /// was attached) under a finite budget. A queued packet over the
    /// transport budget is dropped by the existing queue rule, never sent;
    /// the returned count says how many the call removed without sending.
    pub(crate) fn pmtu_drain_queued<'a>(
        &mut self,
        dst: &'a mut [u8],
        limits: Limits,
    ) -> (TunnResult<'a>, usize) {
        let before = self.packet_queue.len();
        let result = self.send_queued_packet(dst, limits.ordinary_budget());
        let sent = usize::from(matches!(result, TunnResult::WriteToNetwork(_)));
        let dropped = before.saturating_sub(self.packet_queue.len() + sent);
        (result, dropped)
    }

    /// Packets the tunnel's legacy handshake queue holds.
    pub(crate) fn pmtu_queued_packets(&self) -> usize {
        self.packet_queue.len()
    }

    /// The mandatory sizes of this tunnel's own profile, for an owner's
    /// bootstrap preflight before it attaches.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn pmtu_mandatory_sizes(&self) -> Result<MandatorySizes, MandatoryRefusal> {
        mandatory_sizes(&self.amnezia)
    }
}

#[cfg(test)]
impl Tunn {
    /// Seal any plaintext -- malformed ones included -- through the production
    /// exact-size path on the current session, bypassing the encoder's rules.
    pub(super) fn pmtu_seal_raw(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let slot = self.current % N_SESSIONS;
        self.pmtu_seal_raw_on(slot, plaintext)
    }

    pub(super) fn pmtu_seal_raw_on(&mut self, slot: usize, plaintext: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; MAX_U as usize];
        self.seal_pmtu(slot, plaintext, &mut dst)
            .expect("test seal")
            .to_vec()
    }
}

#[cfg(test)]
impl PmtuControl {
    /// Test seam: put the response handle allocator at `last`.
    pub(super) fn set_response_handle(&mut self, last: u64) {
        self.response_handle = last;
    }

    /// Test seam: whether E dispatch is enabled.
    #[cfg(feature = "ffi-bindings")]
    pub(crate) fn is_enabled(&self) -> bool {
        self.config.enabled
    }
}
