//! Portable, pre-encryption handling of inner packets larger than a peer's
//! effective inner MPS: size classification, ICMP/ICMPv6 source feedback and
//! bounded IPv4 fragmentation (R3 section 9).
//!
//! The caller supplies the original plaintext, the complete effective inner
//! IP MPS it already derived from the serializer/profile arithmetic, explicit
//! local-source and host facts, a monotonic time and the rate limiters. This
//! module returns a classification, at most one feedback packet or at most
//! one IPv4 fragment per call. It owns no socket, TUN, clock, thread,
//! address enumeration or process-wide state, does not depend on Device, and
//! is not installed on any existing path. Nothing it returns is delivery,
//! readiness or path evidence. See `docs/DPLPMTUD_INNER.md`.

#![cfg_attr(not(test), allow(dead_code))]

use super::{Family, InnerIpBytes, MonotonicMillis};
use std::convert::TryFrom;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Largest accepted effective inner MPS: what an IPv4 total length and the
/// ICMP next-hop MTU field can carry. Larger limits are refused, never
/// truncated into a 16-bit field.
pub(crate) const MAX_INNER_LIMIT: u32 = 65535;
/// Smallest IPv4 MPS that always leaves room for a maximal header plus eight
/// payload bytes (RFC 791).
pub(crate) const IPV4_MIN_MPS: u32 = 68;
/// IPv6 minimum link MTU (RFC 8200 section 5). Below it the path is reported
/// unsupported for inner IPv6 (R3 owner decision).
pub(crate) const IPV6_MIN_MPS: u32 = 1280;
/// RFC 1812 4.3.2.3: the whole ICMP datagram stays within 576 bytes.
pub(crate) const IPV4_FEEDBACK_MAX: usize = 576;
/// RFC 4443 2.4(c): the error stays within the IPv6 minimum MTU.
pub(crate) const IPV6_FEEDBACK_MAX: usize = 1280;
/// R3 retained-quote bound; both feedback quotes stay below it.
pub(crate) const MAX_QUOTE: usize = 1280;
/// R3 fragment ceiling per original packet.
pub(crate) const MAX_FRAGMENTS: u32 = 8192;
/// Per-peer feedback budget: 10 packets/s, burst 10.
pub(crate) const PEER_FEEDBACK_BURST: u32 = 10;
pub(crate) const PEER_FEEDBACK_INTERVAL_MS: u64 = 100;
/// Process-wide feedback budget: 100 packets/s, burst 100.
pub(crate) const SHARED_FEEDBACK_BURST: u32 = 100;
pub(crate) const SHARED_FEEDBACK_INTERVAL_MS: u64 = 10;

/// Extension headers walked before eligibility is declared unknown.
const IPV6_MAX_EXTENSION_HEADERS: usize = 8;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const ICMP_HEADER: usize = 8;
const FEEDBACK_HOP_LIMIT: u8 = 64;
/// Precedence 6 (internetwork control) with normal TOS: RFC 1812 4.3.2.5.
const IPV4_FEEDBACK_TOS: u8 = 0xc0;
const IPV4_QUOTE_MAX: usize = IPV4_FEEDBACK_MAX - IPV4_HEADER - ICMP_HEADER;
const IPV6_QUOTE_MAX: usize = IPV6_FEEDBACK_MAX - IPV6_HEADER - ICMP_HEADER;
// Both quotes fit the R3 retained-quote bound.
const _: () = assert!(IPV4_QUOTE_MAX <= MAX_QUOTE && IPV6_QUOTE_MAX <= MAX_QUOTE);

/// The size class of one valid inner packet against an effective inner MPS.
/// A fitting packet is a size fact only; it does not authorize sending.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InnerDisposition {
    Fits {
        family: Family,
        len: InnerIpBytes,
    },
    /// DF=0 IPv4 that must be fragmented before encryption.
    Ipv4FragmentationRequired {
        len: InnerIpBytes,
        allowed: InnerIpBytes,
    },
    /// DF=1 IPv4 that cannot be sent; feedback may be generated.
    Ipv4DfDenied {
        len: InnerIpBytes,
        allowed: InnerIpBytes,
    },
    /// IPv6 above an MPS of at least 1280; a PTB may be generated.
    Ipv6TooBig {
        len: InnerIpBytes,
        allowed: InnerIpBytes,
    },
    /// Any IPv6 packet while the MPS is below 1280, fitting or not.
    Ipv6PathUnsupported {
        len: InnerIpBytes,
        allowed: InnerIpBytes,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Malformed {
    Truncated,
    Version,
    Ipv4HeaderLength,
    Ipv4TotalLength,
    Ipv4Checksum,
    Ipv4Options,
    Ipv4Fragment,
    Ipv6PayloadLength,
    Ipv6ExtensionChain,
}

/// A valid representation this helper deliberately does not interpret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unsupported {
    Ipv6Jumbogram,
}

/// Refusals. Every one leaves input, cursor and limiter state unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InnerError {
    /// Zero, above 65535, or an IPv4 MPS below 68.
    InvalidLimit,
    /// The path token is zero.
    InvalidPath,
    Malformed(Malformed),
    Unsupported(Unsupported),
    /// The packet's disposition is not DF=0 IPv4 fragmentation.
    NotFragmentable(InnerDisposition),
    TooManyFragments,
    /// Retryable with larger storage; nothing was written or advanced.
    DestinationTooSmall {
        required: usize,
    },
    /// The cursor was canceled; nothing more will be emitted.
    Terminated,
}

/// How the triggering packet reached the host, as known to the owner. An
/// L3 tunnel interface has no link layer and reports `Unicast`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkLayer {
    Unicast,
    Multicast,
    Broadcast,
}

/// Owner-established facts that cannot be inferred from packet bytes. `None`
/// means unknown and suppresses feedback wherever the fact matters; nothing
/// is guessed from a remote destination. The owner is responsible for the
/// sources being assigned, routable and correctly scoped locally.
#[derive(Clone, Copy)]
pub(crate) struct FeedbackContext {
    /// Local unicast source for IPv4 feedback.
    pub(crate) local_ipv4: Option<Ipv4Addr>,
    /// Local unicast source for IPv6 feedback.
    pub(crate) local_ipv6: Option<Ipv6Addr>,
    /// IPv4 only: IPv6 PTB is exempt (RFC 4443 2.4(e.4), (e.5)).
    pub(crate) link_layer: Option<LinkLayer>,
    /// IPv4 only: the destination is a directed broadcast address.
    pub(crate) ipv4_directed_broadcast_destination: Option<bool>,
    /// The original source does not identify a single node: an IPv4
    /// directed broadcast or a known IPv6 anycast address.
    pub(crate) source_not_unique: Option<bool>,
}

impl fmt::Debug for FeedbackContext {
    /// Addresses are reported only as present or absent.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FeedbackContext")
            .field("local_ipv4", &self.local_ipv4.is_some())
            .field("local_ipv6", &self.local_ipv6.is_some())
            .field("link_layer", &self.link_layer)
            .field(
                "ipv4_directed_broadcast_destination",
                &self.ipv4_directed_broadcast_destination,
            )
            .field("source_not_unique", &self.source_not_unique)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Suppression {
    /// The packet fits, or is DF=0 IPv4: no feedback is defined for it.
    NotApplicable,
    /// MPS below 1280: no small-MTU PTB is fabricated.
    Ipv6PathUnsupported,
    NoLocalSource,
    InvalidLocalSource,
    /// A fact the decision needs was not supplied.
    UnknownHostFact,
    ErrorMessage,
    Redirect,
    NonInitialFragment,
    InvalidSource,
    Broadcast,
    Multicast,
    /// Eligibility cannot be established safely (unknown ICMP type,
    /// unsupported extension chain, missing ICMPv6 type).
    Ineligible,
    RateLimited,
}

/// Generation is not injection: the owner still has to deliver the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FeedbackOutcome {
    Generated { family: Family, len: usize },
    Suppressed(Suppression),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Bucket {
    tokens: u32,
    /// Refill reference; `None` until first use.
    stamp: Option<u64>,
}

impl Bucket {
    const fn full(capacity: u32) -> Self {
        Self {
            tokens: capacity,
            stamp: None,
        }
    }

    /// Whole tokens earned since the reference, capped at `capacity`. A
    /// regressing clock earns nothing and leaves the reference in place.
    fn refilled(self, now: u64, capacity: u32, interval: u64) -> Self {
        let stamp = match self.stamp {
            None => {
                return Self {
                    tokens: self.tokens,
                    stamp: Some(now),
                }
            }
            Some(stamp) => stamp,
        };
        let elapsed = match now.checked_sub(stamp) {
            Some(elapsed) => elapsed,
            None => return self,
        };
        let gained = elapsed / interval;
        let missing = u64::from(capacity - self.tokens);
        if gained >= missing {
            Self {
                tokens: capacity,
                stamp: Some(now),
            }
        } else {
            // gained < missing <= capacity, and gained * interval <= elapsed.
            Self {
                tokens: self.tokens + gained as u32,
                stamp: Some(stamp + gained * interval),
            }
        }
    }
}

/// One per peer, shared by all of that peer's source addresses so a source
/// change cannot reset admission. Owned by the caller; not `Clone`.
#[derive(Debug)]
pub(crate) struct FeedbackLimiter {
    bucket: Bucket,
}

impl FeedbackLimiter {
    pub(crate) const fn new() -> Self {
        Self {
            bucket: Bucket::full(PEER_FEEDBACK_BURST),
        }
    }

    /// Tokens held at the last accounting time, without refilling.
    pub(crate) fn tokens(&self) -> u32 {
        self.bucket.tokens
    }
}

/// One per process (or per FFI owner pool), reused across every peer. Owned
/// by the caller; not `Clone`.
#[derive(Debug)]
pub(crate) struct SharedFeedbackLimiter {
    bucket: Bucket,
}

impl SharedFeedbackLimiter {
    pub(crate) const fn new() -> Self {
        Self {
            bucket: Bucket::full(SHARED_FEEDBACK_BURST),
        }
    }

    pub(crate) fn tokens(&self) -> u32 {
        self.bucket.tokens
    }
}

/// Both buckets after spending one token each, committed only after the
/// feedback packet has been written.
struct Admission {
    peer: Bucket,
    shared: Bucket,
}

fn admit(
    now: MonotonicMillis,
    peer: &FeedbackLimiter,
    shared: &SharedFeedbackLimiter,
) -> Option<Admission> {
    let p = peer
        .bucket
        .refilled(now.0, PEER_FEEDBACK_BURST, PEER_FEEDBACK_INTERVAL_MS);
    let s = shared
        .bucket
        .refilled(now.0, SHARED_FEEDBACK_BURST, SHARED_FEEDBACK_INTERVAL_MS);
    if p.tokens == 0 || s.tokens == 0 {
        return None;
    }
    Some(Admission {
        peer: Bucket {
            tokens: p.tokens - 1,
            ..p
        },
        shared: Bucket {
            tokens: s.tokens - 1,
            ..s
        },
    })
}

#[derive(Clone, Copy)]
struct Ipv4Header {
    ihl: usize,
    df: bool,
    mf: bool,
    offset8: u16,
    protocol: u8,
    src: [u8; 4],
    dst: [u8; 4],
}

#[derive(Clone, Copy)]
struct Ipv6Header {
    next: u8,
    src: [u8; 16],
}

#[derive(Clone, Copy)]
enum Parsed {
    V4(Ipv4Header),
    V6(Ipv6Header),
}

fn checked_limit(allowed: InnerIpBytes) -> Result<u32, InnerError> {
    if allowed.0 == 0 || allowed.0 > MAX_INNER_LIMIT {
        Err(InnerError::InvalidLimit)
    } else {
        Ok(allowed.0)
    }
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

/// RFC 1071 Internet checksum, seeded with an already summed prefix.
fn checksum(data: &[u8], seed: u64) -> u16 {
    let mut sum = seed;
    let mut words = data.chunks_exact(2);
    for w in &mut words {
        sum += u64::from(u16::from_be_bytes([w[0], w[1]]));
    }
    if let [last] = words.remainder() {
        sum += u64::from(*last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn parse(packet: &[u8]) -> Result<Parsed, InnerError> {
    match packet.first().map(|b| b >> 4) {
        None => Err(InnerError::Malformed(Malformed::Truncated)),
        Some(4) => parse_ipv4(packet).map(Parsed::V4),
        Some(6) => parse_ipv6(packet).map(Parsed::V6),
        Some(_) => Err(InnerError::Malformed(Malformed::Version)),
    }
}

fn parse_ipv4(p: &[u8]) -> Result<Ipv4Header, InnerError> {
    let bad = InnerError::Malformed;
    if p.len() < IPV4_HEADER {
        return Err(bad(Malformed::Ipv4HeaderLength));
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    if ihl < IPV4_HEADER || ihl > p.len() {
        return Err(bad(Malformed::Ipv4HeaderLength));
    }
    if usize::from(be16(p, 2)) != p.len() {
        return Err(bad(Malformed::Ipv4TotalLength));
    }
    if checksum(&p[..ihl], 0) != 0 {
        return Err(bad(Malformed::Ipv4Checksum));
    }
    if !options_valid(&p[IPV4_HEADER..ihl]) {
        return Err(bad(Malformed::Ipv4Options));
    }
    let field = be16(p, 6);
    let mf = field & 0x2000 != 0;
    let offset8 = field & 0x1fff;
    let payload = p.len() - ihl;
    // Reserved bit set, a non-final fragment that carries nothing or is not
    // on the 8-byte grid, or an end beyond the largest datagram.
    if field & 0x8000 != 0
        || (mf && (payload == 0 || payload % 8 != 0))
        || ihl + usize::from(offset8) * 8 + payload > usize::from(u16::MAX)
    {
        return Err(bad(Malformed::Ipv4Fragment));
    }
    let mut src = [0u8; 4];
    src.copy_from_slice(&p[12..16]);
    let mut dst = [0u8; 4];
    dst.copy_from_slice(&p[16..20]);
    Ok(Ipv4Header {
        ihl,
        df: field & 0x4000 != 0,
        mf,
        offset8,
        protocol: p[9],
        src,
        dst,
    })
}

/// RFC 791 option framing: end-of-list stops the walk, no-operation is one
/// byte, every other option has a length of at least two within the header.
fn options_valid(options: &[u8]) -> bool {
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            0 => return true,
            1 => i += 1,
            _ => match options.get(i + 1).map(|l| usize::from(*l)) {
                Some(len) if len >= 2 && i + len <= options.len() => i += len,
                _ => return false,
            },
        }
    }
    true
}

/// Options whose copy flag is set, in order, zero-padded to a 4-byte
/// boundary (RFC 791 fragmentation). Expects `options_valid` options.
fn copied_options(options: &[u8]) -> ([u8; 40], usize) {
    let mut out = [0u8; 40];
    let mut len = 0;
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let size = options.get(i + 1).map_or(0, |l| usize::from(*l));
                if size < 2 || i + size > options.len() {
                    break;
                }
                if kind & 0x80 != 0 {
                    out[len..len + size].copy_from_slice(&options[i..i + size]);
                    len += size;
                }
                i += size;
            }
        }
    }
    (out, (len + 3) & !3)
}

fn parse_ipv6(p: &[u8]) -> Result<Ipv6Header, InnerError> {
    if p.len() < IPV6_HEADER {
        return Err(InnerError::Malformed(Malformed::Ipv6PayloadLength));
    }
    let payload = usize::from(be16(p, 4));
    // A zero payload length is a jumbogram only when bytes follow; a bare
    // 40-byte header is a valid empty packet.
    if payload == 0 && p.len() > IPV6_HEADER {
        return Err(InnerError::Unsupported(Unsupported::Ipv6Jumbogram));
    }
    if IPV6_HEADER + payload != p.len() {
        return Err(InnerError::Malformed(Malformed::Ipv6PayloadLength));
    }
    let mut src = [0u8; 16];
    src.copy_from_slice(&p[8..24]);
    Ok(Ipv6Header { next: p[6], src })
}

fn classify_parsed(
    parsed: &Parsed,
    len: usize,
    limit: u32,
) -> Result<InnerDisposition, InnerError> {
    // Parsing bounds IPv4 to 65535 and IPv6 to 65575 bytes.
    let len32 = u32::try_from(len).map_err(|_| InnerError::Malformed(Malformed::Truncated))?;
    let size = InnerIpBytes(len32);
    let allowed = InnerIpBytes(limit);
    Ok(match parsed {
        Parsed::V4(h) => {
            if limit < IPV4_MIN_MPS {
                return Err(InnerError::InvalidLimit);
            }
            if len32 <= limit {
                InnerDisposition::Fits {
                    family: Family::Ipv4,
                    len: size,
                }
            } else if h.df {
                InnerDisposition::Ipv4DfDenied { len: size, allowed }
            } else {
                InnerDisposition::Ipv4FragmentationRequired { len: size, allowed }
            }
        }
        Parsed::V6(_) => {
            if limit < IPV6_MIN_MPS {
                InnerDisposition::Ipv6PathUnsupported { len: size, allowed }
            } else if len32 <= limit {
                InnerDisposition::Fits {
                    family: Family::Ipv6,
                    len: size,
                }
            } else {
                InnerDisposition::Ipv6TooBig { len: size, allowed }
            }
        }
    })
}

/// Classify a complete inner IP packet against the effective inner MPS.
/// Equality fits. Validates the IPv4 header (length, checksum, options,
/// fragment arithmetic) or the IPv6 base header; it never reassembles.
pub(crate) fn classify_inner(
    packet: &[u8],
    allowed: InnerIpBytes,
) -> Result<InnerDisposition, InnerError> {
    let limit = checked_limit(allowed)?;
    let parsed = parse(packet)?;
    classify_parsed(&parsed, packet.len(), limit)
}

/// Build source feedback for an oversized DF=1 IPv4 or IPv6 packet into
/// `dst`, writing only the reported prefix. Suppression, refusal and short
/// storage write nothing and spend no token; a generated packet spends one
/// token from each limiter. The original is quoted, never modified.
pub(crate) fn make_feedback(
    packet: &[u8],
    allowed: InnerIpBytes,
    context: &FeedbackContext,
    now: MonotonicMillis,
    peer: &mut FeedbackLimiter,
    shared: &mut SharedFeedbackLimiter,
    dst: &mut [u8],
) -> Result<FeedbackOutcome, InnerError> {
    let limit = checked_limit(allowed)?;
    let parsed = parse(packet)?;
    let disposition = classify_parsed(&parsed, packet.len(), limit)?;
    let suppressed = |s| Ok(FeedbackOutcome::Suppressed(s));
    let (family, total) = match (parsed, disposition) {
        (Parsed::V4(h), InnerDisposition::Ipv4DfDenied { .. }) => {
            let local = match context.local_ipv4 {
                None => return suppressed(Suppression::NoLocalSource),
                Some(a) if !ipv4_unicast(a.octets()) => {
                    return suppressed(Suppression::InvalidLocalSource)
                }
                Some(a) => a.octets(),
            };
            if let Some(s) = ipv4_suppression(packet, &h, context) {
                return suppressed(s);
            }
            let total = IPV4_HEADER + ICMP_HEADER + packet.len().min(IPV4_QUOTE_MAX);
            let out = dst
                .get_mut(..total)
                .ok_or(InnerError::DestinationTooSmall { required: total })?;
            let admission = match admit(now, peer, shared) {
                Some(a) => a,
                None => return suppressed(Suppression::RateLimited),
            };
            write_ipv4_feedback(out, packet, local, h.src, limit);
            commit(admission, peer, shared);
            (Family::Ipv4, total)
        }
        (Parsed::V6(h), InnerDisposition::Ipv6TooBig { .. }) => {
            let local = match context.local_ipv6 {
                None => return suppressed(Suppression::NoLocalSource),
                Some(a) if !ipv6_unicast(a.octets()) => {
                    return suppressed(Suppression::InvalidLocalSource)
                }
                Some(a) => a.octets(),
            };
            if let Some(s) = ipv6_suppression(packet, &h, context)? {
                return suppressed(s);
            }
            let total = IPV6_HEADER + ICMP_HEADER + packet.len().min(IPV6_QUOTE_MAX);
            let out = dst
                .get_mut(..total)
                .ok_or(InnerError::DestinationTooSmall { required: total })?;
            let admission = match admit(now, peer, shared) {
                Some(a) => a,
                None => return suppressed(Suppression::RateLimited),
            };
            write_ipv6_feedback(out, packet, local, h.src, limit);
            commit(admission, peer, shared);
            (Family::Ipv6, total)
        }
        (_, InnerDisposition::Ipv6PathUnsupported { .. }) => {
            return suppressed(Suppression::Ipv6PathUnsupported)
        }
        _ => return suppressed(Suppression::NotApplicable),
    };
    Ok(FeedbackOutcome::Generated { family, len: total })
}

fn commit(admission: Admission, peer: &mut FeedbackLimiter, shared: &mut SharedFeedbackLimiter) {
    peer.bucket = admission.peer;
    shared.bucket = admission.shared;
}

/// Not network 0 or 127, not class D or E (which covers 255.255.255.255).
fn ipv4_unicast(a: [u8; 4]) -> bool {
    a[0] != 0 && a[0] != 127 && a[0] < 224
}

/// Not unspecified, loopback or multicast.
fn ipv6_unicast(a: [u8; 16]) -> bool {
    let mut loopback = [0u8; 16];
    loopback[15] = 1;
    a != [0u8; 16] && a != loopback && a[0] != 0xff
}

/// RFC 1812 4.3.2.7 and 5.3.7, in the order: noninitial fragment (whose
/// payload is never read as ICMP), ICMP errors, source, destination.
fn ipv4_suppression(packet: &[u8], h: &Ipv4Header, c: &FeedbackContext) -> Option<Suppression> {
    if h.offset8 != 0 {
        return Some(Suppression::NonInitialFragment);
    }
    if h.protocol == 1 {
        match packet.get(h.ihl) {
            // Destination unreachable, source quench, redirect, time
            // exceeded, parameter problem.
            Some(3 | 4 | 5 | 11 | 12) => return Some(Suppression::ErrorMessage),
            // Echo, router advertisement/solicitation, timestamp,
            // information, address mask and extended echo (RFC 8335).
            Some(0 | 8 | 9 | 10 | 13 | 14 | 15 | 16 | 17 | 18 | 42 | 43) => {}
            _ => return Some(Suppression::Ineligible),
        }
    }
    if !ipv4_unicast(h.src) {
        return Some(Suppression::InvalidSource);
    }
    match c.source_not_unique {
        None => return Some(Suppression::UnknownHostFact),
        Some(true) => return Some(Suppression::InvalidSource),
        Some(false) => {}
    }
    if h.dst == [255; 4] {
        return Some(Suppression::Broadcast);
    }
    if h.dst[0] & 0xf0 == 0xe0 {
        return Some(Suppression::Multicast);
    }
    match c.ipv4_directed_broadcast_destination {
        None => return Some(Suppression::UnknownHostFact),
        Some(true) => return Some(Suppression::Broadcast),
        Some(false) => {}
    }
    match c.link_layer {
        None => Some(Suppression::UnknownHostFact),
        Some(LinkLayer::Broadcast) => Some(Suppression::Broadcast),
        Some(LinkLayer::Multicast) => Some(Suppression::Multicast),
        Some(LinkLayer::Unicast) => None,
    }
}

enum Upper {
    /// ICMPv6 header at this offset (possibly past the end).
    Icmpv6(usize),
    /// Any other upper layer, ESP or no next header.
    Other,
    NonInitialFragment,
    /// A chain this walk does not interpret safely.
    Unsupported,
}

/// Bounded RFC 8200 extension-header walk to the upper-layer header. A
/// header that is truncated, an AH of impossible length, an option escaping
/// its Options header or an unaligned nonfinal fragment is malformed.
fn ipv6_upper(packet: &[u8], first: u8) -> Result<Upper, InnerError> {
    let malformed = InnerError::Malformed(Malformed::Ipv6ExtensionChain);
    let mut next = first;
    let mut at = IPV6_HEADER;
    let mut count = 0;
    loop {
        let header_len = match next {
            58 => return Ok(Upper::Icmpv6(at)),
            // ESP payload is opaque; no-next-header ends the packet.
            50 | 59 => return Ok(Upper::Other),
            // Experimental values with no defined format.
            253 | 254 => return Ok(Upper::Unsupported),
            // Hop-by-hop is only valid immediately after the base header.
            0 if count != 0 => return Ok(Upper::Unsupported),
            // Hop-by-hop, routing, destination options, mobility, HIP, shim6.
            0 | 43 | 60 | 135 | 139 | 140 => {
                let units = packet.get(at + 1).ok_or(malformed)?;
                (usize::from(*units) + 1) * 8
            }
            // Authentication header (RFC 4302 sections 2-2.2): 4-byte units,
            // minus two. Its 12 fixed bytes must fit, and in IPv6 its length
            // must be a multiple of 8.
            51 => {
                let units = packet.get(at + 1).ok_or(malformed)?;
                let len = (usize::from(*units) + 2) * 4;
                if len < 12 || len % 8 != 0 {
                    return Err(malformed);
                }
                len
            }
            44 => 8,
            _ => return Ok(Upper::Other),
        };
        if count == IPV6_MAX_EXTENSION_HEADERS {
            return Ok(Upper::Unsupported);
        }
        let end = at + header_len;
        if end > packet.len() {
            return Err(malformed);
        }
        match next {
            0 | 60 if !ipv6_options_valid(&packet[at + 2..end]) => return Err(malformed),
            44 => {
                let field = be16(packet, at + 2);
                // RFC 8200 section 4.5: with M set, the fragment data after
                // this header is a multiple of 8 bytes.
                if field & 1 != 0 && (packet.len() - end) % 8 != 0 {
                    return Err(malformed);
                }
                if field & 0xfff8 != 0 {
                    return Ok(Upper::NonInitialFragment);
                }
            }
            _ => {}
        }
        next = packet[at];
        at = end;
        count += 1;
    }
}

/// RFC 8200 section 4.2 option framing within one Hop-by-Hop or
/// Destination Options header: Pad1 is a single byte, every other option
/// has a length byte and all of its data inside this header. Option types
/// and their semantics are not interpreted.
fn ipv6_options_valid(options: &[u8]) -> bool {
    let mut i = 0;
    while i < options.len() {
        if options[i] == 0 {
            i += 1;
            continue;
        }
        match options.get(i + 1) {
            Some(len) if i + 2 + usize::from(*len) <= options.len() => i += 2 + usize::from(*len),
            _ => return false,
        }
    }
    true
}

/// RFC 4443 2.4(e). A noninitial fragment is suppressed conservatively,
/// because its upper-layer type cannot be known. The PTB exception means a
/// multicast destination or link-layer multicast/broadcast never suppresses.
fn ipv6_suppression(
    packet: &[u8],
    h: &Ipv6Header,
    c: &FeedbackContext,
) -> Result<Option<Suppression>, InnerError> {
    match ipv6_upper(packet, h.next)? {
        Upper::NonInitialFragment => return Ok(Some(Suppression::NonInitialFragment)),
        Upper::Unsupported => return Ok(Some(Suppression::Ineligible)),
        Upper::Icmpv6(at) => match packet.get(at) {
            None => return Ok(Some(Suppression::Ineligible)),
            Some(kind) if *kind < 128 => return Ok(Some(Suppression::ErrorMessage)),
            Some(137) => return Ok(Some(Suppression::Redirect)),
            Some(_) => {}
        },
        Upper::Other => {}
    }
    if !ipv6_unicast(h.src) {
        return Ok(Some(Suppression::InvalidSource));
    }
    Ok(match c.source_not_unique {
        None => Some(Suppression::UnknownHostFact),
        Some(true) => Some(Suppression::InvalidSource),
        Some(false) => None,
    })
}

/// ICMP destination unreachable, fragmentation needed (RFC 792, RFC 1191
/// section 4): unused high half zero, next-hop MTU in the low 16 bits.
///
/// The datagram is atomic (RFC 6864 section 4): DF=1, MF=0, offset 0, so
/// it is never fragmented and never shares a reassembly with other
/// feedback. Its identification is then arbitrary (section 4.1) and is
/// zero; no identification state exists. A return hop smaller than the
/// message drops it instead of fragmenting it.
fn write_ipv4_feedback(out: &mut [u8], packet: &[u8], local: [u8; 4], to: [u8; 4], mtu: u32) {
    let total = out.len();
    let quote = total - IPV4_HEADER - ICMP_HEADER;
    out[0] = 0x45;
    out[1] = IPV4_FEEDBACK_TOS;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    out[4..8].copy_from_slice(&[0, 0, 0x40, 0]);
    out[8] = FEEDBACK_HOP_LIMIT;
    out[9] = 1;
    out[10..12].copy_from_slice(&[0, 0]);
    out[12..16].copy_from_slice(&local);
    out[16..20].copy_from_slice(&to);
    let icmp = &mut out[IPV4_HEADER..];
    icmp[0] = 3;
    icmp[1] = 4;
    icmp[2..6].copy_from_slice(&[0, 0, 0, 0]);
    // The limit is at most 65535 (checked_limit).
    icmp[6..8].copy_from_slice(&(mtu as u16).to_be_bytes());
    icmp[ICMP_HEADER..].copy_from_slice(&packet[..quote]);
    let c = checksum(icmp, 0);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
    let c = checksum(&out[..IPV4_HEADER], 0);
    out[10..12].copy_from_slice(&c.to_be_bytes());
}

/// ICMPv6 Packet Too Big (RFC 4443 section 3.2) with the pseudo-header
/// checksum of section 2.3.
fn write_ipv6_feedback(out: &mut [u8], packet: &[u8], local: [u8; 16], to: [u8; 16], mtu: u32) {
    let total = out.len();
    let upper = total - IPV6_HEADER;
    let quote = upper - ICMP_HEADER;
    out[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
    out[4..6].copy_from_slice(&(upper as u16).to_be_bytes());
    out[6] = 58;
    out[7] = FEEDBACK_HOP_LIMIT;
    out[8..24].copy_from_slice(&local);
    out[24..40].copy_from_slice(&to);
    let mut seed = 0u64;
    for word in out[8..40].chunks_exact(2) {
        seed += u64::from(u16::from_be_bytes([word[0], word[1]]));
    }
    seed += upper as u64 + 58;
    let icmp = &mut out[IPV6_HEADER..];
    icmp[0] = 2;
    icmp[1] = 0;
    icmp[2..4].copy_from_slice(&[0, 0]);
    icmp[4..8].copy_from_slice(&mtu.to_be_bytes());
    icmp[ICMP_HEADER..].copy_from_slice(&packet[..quote]);
    let c = checksum(icmp, seed);
    icmp[2..4].copy_from_slice(&c.to_be_bytes());
}

/// Fragments needed for `payload` bytes when the first fragment carries a
/// `first_header`-byte header and later ones `rest_header` bytes, or `None`
/// when no progress is possible or more than 8192 would be needed.
pub(crate) fn plan_fragment_count(
    payload: usize,
    first_header: usize,
    rest_header: usize,
    limit: u32,
) -> Option<u32> {
    let limit = usize::try_from(limit).ok()?;
    let first_room = limit.checked_sub(first_header)?;
    if payload <= first_room {
        return Some(1);
    }
    let first = first_room & !7;
    let rest_room = limit.checked_sub(rest_header)?;
    let rest = rest_room & !7;
    if first == 0 || rest == 0 {
        return None;
    }
    let remaining = payload - first;
    let beyond = remaining.saturating_sub(rest_room);
    let middle = beyond.div_ceil(rest);
    u32::try_from(middle + 2)
        .ok()
        .filter(|n| *n <= MAX_FRAGMENTS)
}

/// Metadata for one emitted plaintext fragment. `offset` is in bytes within
/// the original datagram. Emission by this helper is not a network send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FragmentInfo {
    pub(crate) len: usize,
    pub(crate) offset: u32,
    pub(crate) more_fragments: bool,
    /// The last fragment of this drain (MF may still be set when the
    /// original was itself a non-final fragment).
    pub(crate) final_piece: bool,
    pub(crate) index: u32,
}

/// A terminal partial drop: the original packet, returned once so the owner
/// can generate any eligible feedback before releasing it, and the number of
/// fragments this helper had emitted (not a delivery count).
#[derive(PartialEq, Eq)]
pub(crate) struct CanceledFragments {
    packet: Vec<u8>,
    emitted: u32,
}

impl CanceledFragments {
    pub(crate) fn emitted(&self) -> u32 {
        self.emitted
    }

    pub(crate) fn original(&self) -> &[u8] {
        &self.packet
    }

    pub(crate) fn into_original(self) -> Vec<u8> {
        self.packet
    }
}

impl fmt::Debug for CanceledFragments {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanceledFragments")
            .field("original_len", &self.packet.len())
            .field("emitted", &self.emitted)
            .finish()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FragmentStep {
    Fragment(FragmentInfo),
    Complete,
    Canceled(CanceledFragments),
}

/// A refused construction: the owned packet comes back unchanged.
pub(crate) struct FragmentInitError {
    pub(crate) packet: Vec<u8>,
    pub(crate) error: InnerError,
}

impl fmt::Debug for FragmentInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FragmentInitError")
            .field("packet_len", &self.packet.len())
            .field("error", &self.error)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CursorState {
    Draining,
    Complete,
    Canceled,
}

/// One-fragment-at-a-time RFC 791 fragmentation of one owned DF=0 IPv4
/// packet. The cap and nonzero path token are captured at construction; any
/// change cancels the remainder. No fragment queue is kept.
pub(crate) struct Ipv4Fragmenter {
    packet: Vec<u8>,
    state: CursorState,
    allowed: u32,
    path: u64,
    header_len: usize,
    copied: [u8; 40],
    copied_len: usize,
    base_offset8: u16,
    original_mf: bool,
    /// Payload bytes already emitted.
    sent: usize,
    emitted: u32,
    count: u32,
    /// Keep the original after the final piece until `take_completed`.
    hold: bool,
}

impl fmt::Debug for Ipv4Fragmenter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ipv4Fragmenter")
            .field("state", &self.state)
            .field("retained_len", &self.packet.len())
            .field("allowed", &self.allowed)
            .field("emitted", &self.emitted)
            .field("count", &self.count)
            .finish()
    }
}

impl Ipv4Fragmenter {
    pub(crate) fn new(
        packet: Vec<u8>,
        allowed: InnerIpBytes,
        path: u64,
    ) -> Result<Self, FragmentInitError> {
        match Self::plan(&packet, allowed, path) {
            Ok(mut cursor) => {
                cursor.packet = packet;
                Ok(cursor)
            }
            Err(error) => Err(FragmentInitError { packet, error }),
        }
    }

    fn plan(packet: &[u8], allowed: InnerIpBytes, path: u64) -> Result<Self, InnerError> {
        let limit = checked_limit(allowed)?;
        if path == 0 {
            return Err(InnerError::InvalidPath);
        }
        let parsed = parse(packet)?;
        let h = match (parsed, classify_parsed(&parsed, packet.len(), limit)?) {
            (Parsed::V4(h), InnerDisposition::Ipv4FragmentationRequired { .. }) => h,
            (_, other) => return Err(InnerError::NotFragmentable(other)),
        };
        let (copied, copied_len) = copied_options(&packet[IPV4_HEADER..h.ihl]);
        let count =
            plan_fragment_count(packet.len() - h.ihl, h.ihl, IPV4_HEADER + copied_len, limit)
                .ok_or(InnerError::TooManyFragments)?;
        Ok(Self {
            packet: Vec::new(),
            state: CursorState::Draining,
            allowed: limit,
            path,
            header_len: h.ihl,
            copied,
            copied_len,
            base_offset8: h.offset8,
            original_mf: h.mf,
            sent: 0,
            emitted: 0,
            count,
            hold: false,
        })
    }

    /// Write the next fragment into `dst`. Invalid limits/paths and short
    /// storage change nothing; a different cap or path cancels the rest.
    pub(crate) fn next_fragment(
        &mut self,
        allowed: InnerIpBytes,
        path: u64,
        dst: &mut [u8],
    ) -> Result<FragmentStep, InnerError> {
        match self.state {
            CursorState::Complete => return Ok(FragmentStep::Complete),
            CursorState::Canceled => return Err(InnerError::Terminated),
            CursorState::Draining => {}
        }
        let limit = checked_limit(allowed)?;
        if path == 0 {
            return Err(InnerError::InvalidPath);
        }
        if limit != self.allowed || path != self.path {
            return Ok(FragmentStep::Canceled(self.take_canceled()));
        }
        let first = self.emitted == 0;
        let header_len = if first {
            self.header_len
        } else {
            IPV4_HEADER + self.copied_len
        };
        let remaining = self.packet.len() - self.header_len - self.sent;
        let room = self.allowed as usize - header_len;
        let final_piece = remaining <= room;
        let piece = if final_piece { remaining } else { room & !7 };
        let total = header_len + piece;
        let out = dst
            .get_mut(..total)
            .ok_or(InnerError::DestinationTooSmall { required: total })?;
        if first {
            out[..header_len].copy_from_slice(&self.packet[..header_len]);
        } else {
            out[..IPV4_HEADER].copy_from_slice(&self.packet[..IPV4_HEADER]);
            out[0] = 0x40 | (header_len / 4) as u8;
            out[IPV4_HEADER..header_len].copy_from_slice(&self.copied[..self.copied_len]);
        }
        let start = self.header_len + self.sent;
        out[header_len..].copy_from_slice(&self.packet[start..start + piece]);
        // Validated at construction: the datagram end fits in 65535 bytes.
        let offset8 = self.base_offset8 + (self.sent / 8) as u16;
        let more_fragments = !final_piece || self.original_mf;
        let field = offset8 | if more_fragments { 0x2000 } else { 0 };
        out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        out[6..8].copy_from_slice(&field.to_be_bytes());
        out[10..12].copy_from_slice(&[0, 0]);
        let c = checksum(&out[..header_len], 0);
        out[10..12].copy_from_slice(&c.to_be_bytes());
        let info = FragmentInfo {
            len: total,
            offset: u32::from(offset8) * 8,
            more_fragments,
            final_piece,
            index: self.emitted,
        };
        self.sent += piece;
        self.emitted += 1;
        if final_piece {
            self.state = CursorState::Complete;
            if !self.hold {
                self.packet = Vec::new();
            }
        }
        Ok(FragmentStep::Fragment(info))
    }

    /// Keep the original after the final piece is written, for an owner
    /// whose final piece may still be canceled before it is sent -- a
    /// partial drop whose feedback quotes it ([`Self::take_completed`]).
    /// Without this, completion releases it at once.
    #[cfg_attr(not(feature = "ffi-bindings"), allow(dead_code))]
    pub(crate) fn hold_until_taken(mut self) -> Self {
        self.hold = true;
        self
    }

    /// The original of a cursor whose final piece was written (held by
    /// [`Self::hold_until_taken`]), once.
    #[cfg_attr(not(feature = "ffi-bindings"), allow(dead_code))]
    pub(crate) fn take_completed(&mut self) -> Option<Vec<u8>> {
        match self.state {
            CursorState::Complete if !self.packet.is_empty() => {
                Some(std::mem::take(&mut self.packet))
            }
            _ => None,
        }
    }

    /// Cancel a draining cursor, returning the original exactly once.
    pub(crate) fn cancel(&mut self) -> Option<CanceledFragments> {
        match self.state {
            CursorState::Draining => Some(self.take_canceled()),
            _ => None,
        }
    }

    fn take_canceled(&mut self) -> CanceledFragments {
        self.state = CursorState::Canceled;
        CanceledFragments {
            packet: std::mem::take(&mut self.packet),
            emitted: self.emitted,
        }
    }

    pub(crate) fn emitted(&self) -> u32 {
        self.emitted
    }

    pub(crate) fn fragment_count(&self) -> u32 {
        self.count
    }

    /// Bytes of the original still owned: zero once completed or canceled.
    pub(crate) fn retained_len(&self) -> usize {
        self.packet.len()
    }
}

#[cfg(test)]
#[path = "inner_tests.rs"]
mod tests;
