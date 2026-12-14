//! Deterministic fixtures for the portable inner-packet helper. Packets are
//! built and decoded here with an independent checksum and independent field
//! offsets, so generated feedback and fragments are checked against the RFC
//! layouts rather than against the production parser.

use super::*;
use crate::pmtu::{Config, Controller};
use std::net::{Ipv4Addr, Ipv6Addr};

const SRC4: [u8; 4] = [192, 168, 7, 10];
const DST4: [u8; 4] = [198, 51, 100, 20];
const LOCAL4: [u8; 4] = [10, 9, 0, 1];
const SRC6: [u8; 16] = [0xfd, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
const DST6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20,
];
const LOCAL6: [u8; 16] = [0xfd, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const T0: MonotonicMillis = MonotonicMillis(1_000);
const PATH: u64 = 7;
const GUARD: u8 = 0xa5;

/// RFC 1071 one's-complement checksum, written independently of the
/// production helper: zero over a correctly checksummed region.
fn sum16(data: &[u8]) -> u16 {
    let mut acc: u64 = 0;
    for chunk in data.chunks(2) {
        let hi = u64::from(chunk[0]) << 8;
        let lo = chunk.get(1).map_or(0, |b| u64::from(*b));
        acc += hi | lo;
    }
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i.wrapping_mul(7).wrapping_add(3)) as u8)
        .collect()
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Recompute an IPv4 header checksum after a deliberate field mutation, so
/// the mutation itself, not a stale checksum, is what the parser sees.
fn reseal4(p: &mut [u8]) {
    let ihl = usize::from(p[0] & 0x0f) * 4;
    p[10] = 0;
    p[11] = 0;
    let c = sum16(&p[..ihl]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
}

#[derive(Clone)]
struct V4 {
    tos: u8,
    id: u16,
    df: bool,
    mf: bool,
    offset8: u16,
    ttl: u8,
    proto: u8,
    src: [u8; 4],
    dst: [u8; 4],
    options: Vec<u8>,
    payload: Vec<u8>,
}

impl V4 {
    /// A DF=1 UDP packet of `total` bytes with a 20-byte header.
    fn new(total: usize) -> V4 {
        V4 {
            tos: 0x2e,
            id: 0x5a5a,
            df: true,
            mf: false,
            offset8: 0,
            ttl: 61,
            proto: 17,
            src: SRC4,
            dst: DST4,
            options: Vec::new(),
            payload: pattern(total - 20),
        }
    }

    fn df(mut self, df: bool) -> V4 {
        self.df = df;
        self
    }

    fn bytes(&self) -> Vec<u8> {
        assert_eq!(self.options.len() % 4, 0);
        let ihl = 20 + self.options.len();
        let total = ihl + self.payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x40 | (ihl / 4) as u8;
        p[1] = self.tos;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&self.id.to_be_bytes());
        let mut flags = self.offset8;
        if self.df {
            flags |= 0x4000;
        }
        if self.mf {
            flags |= 0x2000;
        }
        p[6..8].copy_from_slice(&flags.to_be_bytes());
        p[8] = self.ttl;
        p[9] = self.proto;
        p[12..16].copy_from_slice(&self.src);
        p[16..20].copy_from_slice(&self.dst);
        p[20..ihl].copy_from_slice(&self.options);
        p[ihl..].copy_from_slice(&self.payload);
        reseal4(&mut p);
        p
    }
}

/// An IPv6 packet with the given first next-header, extension bytes and a
/// patterned body.
fn v6(next: u8, ext: &[u8], body: usize) -> Vec<u8> {
    v6_from(SRC6, DST6, next, ext, &pattern(body))
}

fn v6_from(src: [u8; 16], dst: [u8; 16], next: u8, ext: &[u8], body: &[u8]) -> Vec<u8> {
    let plen = ext.len() + body.len();
    let mut p = vec![0u8; 40 + plen];
    p[0] = 0x6b;
    p[1] = 0x80;
    p[2] = 0x12;
    p[3] = 0x34;
    p[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
    p[6] = next;
    p[7] = 57;
    p[8..24].copy_from_slice(&src);
    p[24..40].copy_from_slice(&dst);
    p[40..40 + ext.len()].copy_from_slice(ext);
    p[40 + ext.len()..].copy_from_slice(body);
    p
}

/// A generic-format extension header (hop-by-hop, routing, destination
/// options) of `(len8 + 1) * 8` bytes.
fn ext(next: u8, len8: u8) -> Vec<u8> {
    let mut e = vec![0u8; (usize::from(len8) + 1) * 8];
    e[0] = next;
    e[1] = len8;
    e
}

fn frag_hdr(next: u8, offset8: u16, more: bool) -> Vec<u8> {
    let field = (offset8 << 3) | u16::from(more);
    let mut e = vec![next, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef];
    e[2..4].copy_from_slice(&field.to_be_bytes());
    e
}

fn ctx() -> FeedbackContext {
    FeedbackContext {
        local_ipv4: Some(Ipv4Addr::from(LOCAL4)),
        local_ipv6: Some(Ipv6Addr::from(LOCAL6)),
        link_layer: Some(LinkLayer::Unicast),
        ipv4_directed_broadcast_destination: Some(false),
        source_not_unique: Some(false),
    }
}

fn limiters() -> (FeedbackLimiter, SharedFeedbackLimiter) {
    (FeedbackLimiter::new(), SharedFeedbackLimiter::new())
}

fn inner(n: u32) -> InnerIpBytes {
    InnerIpBytes(n)
}

/// Generate feedback with fresh limiters into a guarded buffer and return
/// the outcome with the produced bytes.
fn feedback(packet: &[u8], allowed: u32, context: &FeedbackContext) -> (FeedbackOutcome, Vec<u8>) {
    let (mut peer, mut shared) = limiters();
    let mut dst = vec![GUARD; 2048];
    let outcome = make_feedback(
        packet,
        inner(allowed),
        context,
        T0,
        &mut peer,
        &mut shared,
        &mut dst,
    )
    .expect("well-formed input");
    let produced = match outcome {
        FeedbackOutcome::Generated { len, .. } => {
            assert!(dst[len..].iter().all(|b| *b == GUARD), "tail untouched");
            dst[..len].to_vec()
        }
        FeedbackOutcome::Suppressed(_) => {
            assert!(dst.iter().all(|b| *b == GUARD), "nothing written");
            Vec::new()
        }
    };
    (outcome, produced)
}

fn suppressed(packet: &[u8], allowed: u32, context: &FeedbackContext) -> Suppression {
    match feedback(packet, allowed, context).0 {
        FeedbackOutcome::Suppressed(reason) => reason,
        other => panic!("expected suppression, got {:?}", other),
    }
}

fn generated(packet: &[u8], allowed: u32, context: &FeedbackContext) -> Vec<u8> {
    match feedback(packet, allowed, context) {
        (FeedbackOutcome::Generated { .. }, bytes) => bytes,
        (other, _) => panic!("expected feedback, got {:?}", other),
    }
}

/// Independently decoded ICMPv4 fragmentation-needed feedback.
struct Icmp4 {
    tos: u8,
    total: u16,
    ttl: u8,
    src: [u8; 4],
    dst: [u8; 4],
    kind: u8,
    code: u8,
    unused: u16,
    mtu: u16,
    quote: Vec<u8>,
}

fn decode_icmp4(b: &[u8]) -> Icmp4 {
    assert_eq!(b[0], 0x45, "version 4, 20-byte header");
    assert_eq!(usize::from(be16(b, 2)), b.len(), "total length");
    assert_eq!(be16(b, 6) & 0xbfff, 0, "unfragmented");
    assert_eq!(b[9], 1, "ICMP");
    assert_eq!(sum16(&b[..20]), 0, "IPv4 header checksum");
    assert_eq!(sum16(&b[20..]), 0, "ICMP checksum");
    let mut src = [0u8; 4];
    src.copy_from_slice(&b[12..16]);
    let mut dst = [0u8; 4];
    dst.copy_from_slice(&b[16..20]);
    Icmp4 {
        tos: b[1],
        total: be16(b, 2),
        ttl: b[8],
        src,
        dst,
        kind: b[20],
        code: b[21],
        unused: be16(b, 24),
        mtu: be16(b, 26),
        quote: b[28..].to_vec(),
    }
}

/// Independently decoded ICMPv6 Packet Too Big.
struct Ptb {
    payload_len: u16,
    hop: u8,
    src: [u8; 16],
    dst: [u8; 16],
    kind: u8,
    code: u8,
    mtu: u32,
    quote: Vec<u8>,
}

fn decode_ptb(b: &[u8]) -> Ptb {
    assert_eq!(b[0], 0x60, "version 6, traffic class 0");
    assert_eq!(&b[1..4], &[0, 0, 0], "traffic class and flow label 0");
    assert_eq!(b[6], 58, "ICMPv6 next header");
    let upper = b.len() - 40;
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&b[8..40]);
    pseudo.extend_from_slice(&(upper as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&b[40..]);
    assert_eq!(sum16(&pseudo), 0, "ICMPv6 pseudo-header checksum");
    let mut src = [0u8; 16];
    src.copy_from_slice(&b[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&b[24..40]);
    Ptb {
        payload_len: be16(b, 4),
        hop: b[7],
        src,
        dst,
        kind: b[40],
        code: b[41],
        mtu: be32(b, 44),
        quote: b[48..].to_vec(),
    }
}

/// One independently decoded IPv4 fragment.
#[derive(Debug)]
struct Frag {
    ihl: usize,
    tos: u8,
    id: u16,
    df: bool,
    mf: bool,
    offset: usize,
    ttl: u8,
    proto: u8,
    src: [u8; 4],
    dst: [u8; 4],
    options: Vec<u8>,
    payload: Vec<u8>,
}

fn decode_frag(b: &[u8]) -> Frag {
    assert_eq!(b[0] >> 4, 4);
    let ihl = usize::from(b[0] & 0x0f) * 4;
    assert!(ihl >= 20 && ihl <= b.len());
    assert_eq!(usize::from(be16(b, 2)), b.len(), "total length");
    assert_eq!(sum16(&b[..ihl]), 0, "fragment header checksum");
    let flags = be16(b, 6);
    assert_eq!(flags & 0x8000, 0, "reserved bit clear");
    let mut src = [0u8; 4];
    src.copy_from_slice(&b[12..16]);
    let mut dst = [0u8; 4];
    dst.copy_from_slice(&b[16..20]);
    Frag {
        ihl,
        tos: b[1],
        id: be16(b, 4),
        df: flags & 0x4000 != 0,
        mf: flags & 0x2000 != 0,
        offset: usize::from(flags & 0x1fff) * 8,
        ttl: b[8],
        proto: b[9],
        src,
        dst,
        options: b[20..ihl].to_vec(),
        payload: b[ihl..].to_vec(),
    }
}

/// Drain a fragmenter at a fixed cap and path, one fragment per call, with
/// an explicit iteration bound so a zero-progress defect fails instead of
/// spinning.
fn drain(f: &mut Ipv4Fragmenter, cap: u32) -> Vec<(FragmentInfo, Vec<u8>)> {
    let mut out = Vec::new();
    let mut dst = vec![GUARD; 70_000];
    for _ in 0..9_000 {
        match f.next_fragment(inner(cap), PATH, &mut dst).unwrap() {
            FragmentStep::Fragment(info) => {
                assert!(dst[info.len..].iter().all(|b| *b == GUARD), "tail");
                out.push((info, dst[..info.len].to_vec()));
                for b in dst[..info.len].iter_mut() {
                    *b = GUARD;
                }
            }
            FragmentStep::Complete => return out,
            FragmentStep::Canceled(c) => panic!("unexpected cancel after {}", c.emitted()),
        }
    }
    panic!("fragmenter made no terminal progress");
}

/// Check every fragment against the original and rebuild its payload from
/// the decoded offsets alone: every byte covered exactly once.
fn reconstruct(original: &[u8], frags: &[(FragmentInfo, Vec<u8>)], cap: usize) -> Vec<Frag> {
    let o_ihl = usize::from(original[0] & 0x0f) * 4;
    let o_flags = be16(original, 6);
    let o_offset = usize::from(o_flags & 0x1fff) * 8;
    let o_mf = o_flags & 0x2000 != 0;
    let o_payload = &original[o_ihl..];
    let mut rebuilt = vec![None; o_payload.len()];
    let mut decoded = Vec::new();
    for (i, (info, bytes)) in frags.iter().enumerate() {
        let f = decode_frag(bytes);
        let last = i + 1 == frags.len();
        assert!(
            bytes.len() <= cap,
            "fragment {} is {} > cap {}",
            i,
            bytes.len(),
            cap
        );
        assert_eq!(info.len, bytes.len());
        assert_eq!(info.index as usize, i);
        assert_eq!(info.final_piece, last);
        assert_eq!(info.offset as usize, f.offset);
        assert_eq!(info.more_fragments, f.mf);
        assert_eq!(f.id, be16(original, 4));
        assert_eq!(f.tos, original[1]);
        assert_eq!(f.ttl, original[8], "TTL preserved, not a routing hop");
        assert_eq!(f.proto, original[9]);
        assert_eq!(&f.src[..], &original[12..16]);
        assert_eq!(&f.dst[..], &original[16..20]);
        assert!(!f.df);
        assert_eq!(f.mf, !last || o_mf, "MF at fragment {}", i);
        if !last {
            assert_eq!(f.payload.len() % 8, 0, "non-final payload aligned");
            assert!(!f.payload.is_empty(), "progress");
        }
        let rel = f.offset - o_offset;
        for (k, b) in f.payload.iter().enumerate() {
            let slot = &mut rebuilt[rel + k];
            assert!(slot.is_none(), "overlap at {}", rel + k);
            *slot = Some(*b);
        }
        decoded.push(f);
    }
    let rebuilt: Vec<u8> = rebuilt
        .into_iter()
        .enumerate()
        .map(|(k, b)| b.unwrap_or_else(|| panic!("gap at {}", k)))
        .collect();
    assert_eq!(rebuilt, o_payload, "payload reconstructs exactly");
    decoded
}

fn expected_count(payload: usize, first_hdr: usize, rest_hdr: usize, cap: usize) -> usize {
    let mut remaining = payload;
    let mut hdr = first_hdr;
    let mut n = 0;
    loop {
        n += 1;
        if remaining <= cap - hdr {
            return n;
        }
        remaining -= (cap - hdr) / 8 * 8;
        hdr = rest_hdr;
    }
}

fn status_text(c: &Controller) -> String {
    format!("{:?}", c.status())
}

#[test]
fn inner_size_boundaries_and_units() {
    let packet = V4::new(1400).bytes();
    let copy = packet.clone();
    assert_eq!(
        classify_inner(&packet, inner(1399)),
        Ok(InnerDisposition::Ipv4DfDenied {
            len: inner(1400),
            allowed: inner(1399)
        })
    );
    for cap in [1400, 1401, 65535] {
        assert_eq!(
            classify_inner(&packet, inner(cap)),
            Ok(InnerDisposition::Fits {
                family: Family::Ipv4,
                len: inner(1400)
            }),
            "cap {}",
            cap
        );
    }
    let df0 = V4::new(1400).df(false).bytes();
    assert_eq!(
        classify_inner(&df0, inner(1399)),
        Ok(InnerDisposition::Ipv4FragmentationRequired {
            len: inner(1400),
            allowed: inner(1399)
        })
    );
    let six = v6(17, &[], 1360);
    assert_eq!(six.len(), 1400);
    assert_eq!(
        classify_inner(&six, inner(1399)),
        Ok(InnerDisposition::Ipv6TooBig {
            len: inner(1400),
            allowed: inner(1399)
        })
    );
    assert_eq!(
        classify_inner(&six, inner(1400)),
        Ok(InnerDisposition::Fits {
            family: Family::Ipv6,
            len: inner(1400)
        })
    );

    // A bare 40-byte IPv6 header with a zero payload length is a valid empty
    // packet, not a jumbogram.
    let empty = v6(59, &[], 0);
    assert_eq!(empty.len(), 40);
    assert_eq!(
        classify_inner(&empty, inner(1280)),
        Ok(InnerDisposition::Fits {
            family: Family::Ipv6,
            len: inner(40)
        })
    );

    // U = 1420 with no S4 and the 32-byte transport overhead gives an
    // effective inner MPS of 1388 computed by the owner. The helper compares
    // the complete inner length to that value directly: no second
    // subtraction of outer or transport headers.
    let u = 1420u32;
    let allowed = inner(u - 32);
    let at_cap = V4::new(1388).bytes();
    assert_eq!(
        classify_inner(&at_cap, allowed),
        Ok(InnerDisposition::Fits {
            family: Family::Ipv4,
            len: inner(1388)
        })
    );
    let over = V4::new(1389).bytes();
    assert!(matches!(
        classify_inner(&over, allowed),
        Ok(InnerDisposition::Ipv4DfDenied { .. })
    ));
    assert_eq!(packet, copy, "input unchanged");

    // A fitting classification is a size fact only: it grants no
    // controller readiness and leaves controller state untouched.
    let mut controller = Controller::new(Config::default(), [1; 16]).unwrap();
    let before = status_text(&controller);
    assert!(controller.status().operational.is_none());
    assert!(matches!(
        classify_inner(&packet, inner(1500)),
        Ok(InnerDisposition::Fits { .. })
    ));
    assert!(controller.on_event(T0, crate::pmtu::Event::Tick).is_empty());
    assert_eq!(status_text(&controller), before);
    assert!(controller.status().confirmed.is_none());
}

#[test]
fn invalid_limits_are_not_unbounded() {
    let four = V4::new(60).bytes();
    let big4 = V4::new(1400).bytes();
    let six = v6(17, &[], 1400);
    for cap in [0u32, 65536, 70_000, u32::MAX] {
        for p in [&four, &big4, &six] {
            assert_eq!(
                classify_inner(p, inner(cap)),
                Err(InnerError::InvalidLimit),
                "cap {}",
                cap
            );
        }
    }
    // IPv4 needs a meaningful MPS of at least 68, even when this packet fits.
    for cap in [1u32, 20, 60, 67] {
        assert_eq!(
            classify_inner(&four, inner(cap)),
            Err(InnerError::InvalidLimit)
        );
        assert_eq!(
            classify_inner(&big4, inner(cap)),
            Err(InnerError::InvalidLimit)
        );
    }
    assert!(matches!(
        classify_inner(&four, inner(68)),
        Ok(InnerDisposition::Fits { .. })
    ));
    assert!(matches!(
        classify_inner(&big4, inner(65535)),
        Ok(InnerDisposition::Fits { .. })
    ));

    let (mut peer, mut shared) = limiters();
    let mut dst = vec![GUARD; 2048];
    for cap in [0u32, 67, 65536, u32::MAX] {
        assert_eq!(
            make_feedback(
                &big4,
                inner(cap),
                &ctx(),
                T0,
                &mut peer,
                &mut shared,
                &mut dst
            ),
            Err(InnerError::InvalidLimit)
        );
    }
    assert_eq!(
        make_feedback(&six, inner(0), &ctx(), T0, &mut peer, &mut shared, &mut dst),
        Err(InnerError::InvalidLimit)
    );
    assert!(dst.iter().all(|b| *b == GUARD));
    assert_eq!(peer.tokens(), PEER_FEEDBACK_BURST);
    assert_eq!(shared.tokens(), SHARED_FEEDBACK_BURST);

    let df0 = V4::new(1400).df(false).bytes();
    for cap in [0u32, 67, 65536] {
        let err = Ipv4Fragmenter::new(df0.clone(), inner(cap), PATH).unwrap_err();
        assert_eq!(err.error, InnerError::InvalidLimit);
        assert_eq!(err.packet, df0, "packet returned on refusal");
    }
}

#[test]
fn malformed_headers_produce_no_feedback() {
    let base = V4::new(1400);
    // The unmutated fixture does produce feedback, so each refusal below is
    // caused by its mutation alone.
    assert!(!generated(&base.bytes(), 1280, &ctx()).is_empty());

    type Mutation = (&'static str, fn(&mut Vec<u8>), InnerError);
    let m = InnerError::Malformed;
    let cases: Vec<Mutation> = vec![
        ("empty", |p| p.clear(), m(Malformed::Truncated)),
        (
            "nineteen bytes",
            |p| p.truncate(19),
            m(Malformed::Ipv4HeaderLength),
        ),
        (
            "version 5",
            |p| {
                p[0] = 0x55;
            },
            m(Malformed::Version),
        ),
        (
            "version 0",
            |p| {
                p[0] = 0x05;
            },
            m(Malformed::Version),
        ),
        (
            "IHL 4",
            |p| {
                p[0] = 0x44;
                reseal4_short(p, 20);
            },
            m(Malformed::Ipv4HeaderLength),
        ),
        (
            "IHL beyond packet",
            |p| {
                p.truncate(40);
                p[2..4].copy_from_slice(&40u16.to_be_bytes());
                p[0] = 0x4f;
                reseal4_short(p, 20);
            },
            m(Malformed::Ipv4HeaderLength),
        ),
        (
            "declared length +1",
            |p| {
                p[2..4].copy_from_slice(&1401u16.to_be_bytes());
                reseal4(p);
            },
            m(Malformed::Ipv4TotalLength),
        ),
        (
            "declared length -1",
            |p| {
                p[2..4].copy_from_slice(&1399u16.to_be_bytes());
                reseal4(p);
            },
            m(Malformed::Ipv4TotalLength),
        ),
        (
            "declared below header",
            |p| {
                p[2..4].copy_from_slice(&10u16.to_be_bytes());
                reseal4(p);
            },
            m(Malformed::Ipv4TotalLength),
        ),
        (
            "trailing byte",
            |p| p.push(0),
            m(Malformed::Ipv4TotalLength),
        ),
        ("checksum", |p| p[10] ^= 1, m(Malformed::Ipv4Checksum)),
        (
            "reserved flag",
            |p| {
                p[6] |= 0x80;
                reseal4(p);
            },
            m(Malformed::Ipv4Fragment),
        ),
        (
            "MF with unaligned payload",
            |p| {
                p[6] = 0x20;
                p[7] = 0;
                reseal4(p);
            },
            m(Malformed::Ipv4Fragment),
        ),
        (
            "offset overflows datagram",
            |p| {
                p[6] = 0x1f;
                p[7] = 0xff;
                reseal4(p);
            },
            m(Malformed::Ipv4Fragment),
        ),
    ];
    let options: Vec<Mutation> = vec![
        (
            "option length 1",
            |p| set_options(p, &[0x94, 0x01, 0, 0]),
            m(Malformed::Ipv4Options),
        ),
        (
            "option length 0",
            |p| set_options(p, &[0x07, 0x00, 0, 0]),
            m(Malformed::Ipv4Options),
        ),
        (
            "option beyond header",
            |p| set_options(p, &[0x01, 0x07, 0x08, 4]),
            m(Malformed::Ipv4Options),
        ),
        (
            "option missing length",
            |p| set_options(p, &[0x01, 0x01, 0x01, 0x94]),
            m(Malformed::Ipv4Options),
        ),
    ];
    let six: Vec<Mutation> = vec![
        (
            "IPv6 39 bytes",
            |p| {
                *p = v6(17, &[], 1400);
                p.truncate(39);
            },
            m(Malformed::Ipv6PayloadLength),
        ),
        (
            "IPv6 payload length +1",
            |p| {
                *p = v6(17, &[], 1400);
                p[4..6].copy_from_slice(&1401u16.to_be_bytes());
            },
            m(Malformed::Ipv6PayloadLength),
        ),
        (
            "IPv6 trailing byte",
            |p| {
                *p = v6(17, &[], 1400);
                p.push(0);
            },
            m(Malformed::Ipv6PayloadLength),
        ),
        (
            "IPv6 jumbogram representation",
            |p| {
                let mut hbh = ext(17, 0);
                hbh[2] = 0xc2;
                hbh[3] = 4;
                *p = v6(0, &hbh, 1400);
                p[4] = 0;
                p[5] = 0;
            },
            InnerError::Unsupported(Unsupported::Ipv6Jumbogram),
        ),
    ];
    let chain: Vec<Mutation> = vec![
        (
            "IPv6 extension past end",
            |p| {
                let mut dest = ext(17, 0);
                dest[1] = 255;
                *p = v6(60, &dest, 1300);
            },
            m(Malformed::Ipv6ExtensionChain),
        ),
        (
            "IPv6 fragment header truncated",
            |p| {
                // 1288 bytes of destination options, then only half of the
                // eight-byte fragment header.
                let dest = ext(44, 160);
                *p = v6(60, &dest, 0);
                p.extend_from_slice(&[17, 0, 0, 0]);
                let plen = (p.len() - 40) as u16;
                p[4..6].copy_from_slice(&plen.to_be_bytes());
            },
            m(Malformed::Ipv6ExtensionChain),
        ),
    ];

    for (name, mutate, expected) in cases.into_iter().chain(options).chain(six) {
        let mut p = base.bytes();
        mutate(&mut p);
        let copy = p.clone();
        assert_eq!(classify_inner(&p, inner(1280)), Err(expected), "{}", name);
        check_no_feedback(&p, expected, name);
        let frag = Ipv4Fragmenter::new(p.clone(), inner(1280), PATH).unwrap_err();
        assert_eq!(frag.error, expected, "{}", name);
        assert_eq!(frag.packet, copy, "{}", name);
        assert_eq!(p, copy, "{} input unchanged", name);
    }
    // Extension-chain faults do not change the size classification, but
    // feedback eligibility needs a well-formed chain.
    for (name, mutate, expected) in chain {
        let mut p = Vec::new();
        mutate(&mut p);
        assert!(
            matches!(
                classify_inner(&p, inner(1280)),
                Ok(InnerDisposition::Ipv6TooBig { .. })
            ),
            "{}",
            name
        );
        check_no_feedback(&p, expected, name);
    }
}

fn reseal4_short(p: &mut [u8], ihl: usize) {
    p[10] = 0;
    p[11] = 0;
    let c = sum16(&p[..ihl]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
}

/// Replace the fixture's header with one carrying `options`, keeping the
/// total length and a valid checksum.
fn set_options(p: &mut Vec<u8>, options: &[u8]) {
    let mut v = V4::new(1400);
    v.options = options.to_vec();
    v.payload.truncate(1380 - options.len());
    *p = v.bytes();
}

fn check_no_feedback(p: &[u8], expected: InnerError, name: &str) {
    let (mut peer, mut shared) = limiters();
    let mut dst = vec![GUARD; 2048];
    let r = make_feedback(p, inner(1280), &ctx(), T0, &mut peer, &mut shared, &mut dst);
    assert_eq!(r, Err(expected), "{}", name);
    assert!(dst.iter().all(|b| *b == GUARD), "{}: no output", name);
    assert_eq!(
        peer.tokens(),
        PEER_FEEDBACK_BURST,
        "{}: no peer charge",
        name
    );
    assert_eq!(
        shared.tokens(),
        SHARED_FEEDBACK_BURST,
        "{}: no shared charge",
        name
    );
}

#[test]
fn ipv4_df_feedback_fields_checksum_and_quote() {
    let packet = V4::new(1400).bytes();
    let copy = packet.clone();
    let (outcome, bytes) = feedback(&packet, 1280, &ctx());
    assert_eq!(
        outcome,
        FeedbackOutcome::Generated {
            family: Family::Ipv4,
            len: 576
        }
    );
    let f = decode_icmp4(&bytes);
    assert_eq!(f.total, 576);
    assert_eq!(f.tos, 0xc0, "precedence 6 (RFC 1812 4.3.2.5), normal TOS");
    assert_eq!(f.ttl, 64);
    assert_eq!(f.src, LOCAL4, "supplied local source");
    assert_eq!(f.dst, SRC4, "toward the original source");
    assert_eq!((f.kind, f.code), (3, 4), "fragmentation needed and DF set");
    assert_eq!(f.unused, 0, "unused high half zero (RFC 1191 section 4)");
    assert_eq!(f.mtu, 1280, "effective inner MTU in the low 16 bits");
    assert_eq!(f.quote.len(), 548);
    assert_eq!(&f.quote[..], &packet[..548], "original bytes quoted");
    assert_eq!(packet, copy);
    println!(
        "ipv4 feedback trace: len={} tos={:#04x} ttl={} src={:?} dst={:?} type={} code={} mtu={} quote={} quoted-header-checksum-ok={}",
        bytes.len(),
        f.tos,
        f.ttl,
        Ipv4Addr::from(f.src),
        Ipv4Addr::from(f.dst),
        f.kind,
        f.code,
        f.mtu,
        f.quote.len(),
        sum16(&f.quote[..20]) == 0
    );

    // A short original is quoted whole; the MTU field follows the cap.
    let small = V4::new(100).bytes();
    let f = decode_icmp4(&generated(&small, 80, &ctx()));
    assert_eq!(f.total, 128);
    assert_eq!(f.mtu, 80);
    assert_eq!(f.quote, small);
    let f = decode_icmp4(&generated(&V4::new(69).bytes(), 68, &ctx()));
    assert_eq!(f.mtu, 68);
    let f = decode_icmp4(&generated(&V4::new(65535).bytes(), 65534, &ctx()));
    assert_eq!(f.mtu, 65534);
}

#[test]
fn feedback_quotes_are_bounded_and_original() {
    for len in [69usize, 548, 549, 1400, 65535] {
        let packet = V4::new(len).bytes();
        let bytes = generated(&packet, 68, &ctx());
        let quote = len.min(548);
        assert_eq!(bytes.len(), 28 + quote, "len {}", len);
        assert!(bytes.len() <= 576);
        assert_eq!(&bytes[28..], &packet[..quote]);
    }
    for (len, cap) in [
        (1281usize, 1280u32),
        (1500, 1400),
        (9000, 1280),
        (65535, 65000),
    ] {
        let packet = v6(17, &[], len - 40);
        let bytes = generated(&packet, cap, &ctx());
        assert_eq!(bytes.len(), 1280, "len {}", len);
        assert_eq!(&bytes[48..], &packet[..1232]);
    }

    // Exactly sized storage works; one byte less is refused before any write.
    let packet = V4::new(1400).bytes();
    let (mut peer, mut shared) = limiters();
    let mut exact = vec![GUARD; 576];
    assert!(matches!(
        make_feedback(
            &packet,
            inner(1280),
            &ctx(),
            T0,
            &mut peer,
            &mut shared,
            &mut exact
        ),
        Ok(FeedbackOutcome::Generated { len: 576, .. })
    ));
    let mut short = vec![GUARD; 575];
    assert_eq!(
        make_feedback(
            &packet,
            inner(1280),
            &ctx(),
            T0,
            &mut peer,
            &mut shared,
            &mut short
        ),
        Err(InnerError::DestinationTooSmall { required: 576 })
    );
    assert!(short.iter().all(|b| *b == GUARD));
    let six = v6(17, &[], 1460);
    let mut short6 = vec![GUARD; 1279];
    assert_eq!(
        make_feedback(
            &six,
            inner(1280),
            &ctx(),
            T0,
            &mut peer,
            &mut shared,
            &mut short6
        ),
        Err(InnerError::DestinationTooSmall { required: 1280 })
    );
    assert!(short6.iter().all(|b| *b == GUARD));
}

#[test]
fn feedback_requires_valid_local_source() {
    let four = V4::new(1400).bytes();
    let six = v6(17, &[], 1460);

    let mut c = ctx();
    c.local_ipv4 = None;
    assert_eq!(suppressed(&four, 1280, &c), Suppression::NoLocalSource);
    // An IPv6 source cannot answer an IPv4 packet.
    assert!(!generated(&six, 1280, &c).is_empty());
    let mut c = ctx();
    c.local_ipv6 = None;
    assert_eq!(suppressed(&six, 1280, &c), Suppression::NoLocalSource);
    assert!(!generated(&four, 1280, &c).is_empty());

    for bad in [
        "0.0.0.0",
        "0.1.2.3",
        "127.0.0.1",
        "224.0.0.1",
        "239.255.0.1",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        let mut c = ctx();
        c.local_ipv4 = Some(bad.parse().unwrap());
        assert_eq!(
            suppressed(&four, 1280, &c),
            Suppression::InvalidLocalSource,
            "{}",
            bad
        );
    }
    for bad in ["::", "::1", "ff02::1", "ff0e::5"] {
        let mut c = ctx();
        c.local_ipv6 = Some(bad.parse().unwrap());
        assert_eq!(
            suppressed(&six, 1280, &c),
            Suppression::InvalidLocalSource,
            "{}",
            bad
        );
    }

    // The generated source is exactly the owner-supplied address, never the
    // original destination or an invented remote router.
    let f = decode_icmp4(&generated(&four, 1280, &ctx()));
    assert_eq!(f.src, LOCAL4);
    assert_ne!(f.src, DST4);
    let p = decode_ptb(&generated(&six, 1280, &ctx()));
    assert_eq!(p.src, LOCAL6);
    assert_ne!(p.src, DST6);
}

fn icmp4(kind: u8, total: usize) -> Vec<u8> {
    let mut v = V4::new(total);
    v.proto = 1;
    v.payload[0] = kind;
    v.bytes()
}

#[test]
fn ipv4_error_and_fragment_suppression() {
    for kind in [3u8, 4, 5, 11, 12] {
        assert_eq!(
            suppressed(&icmp4(kind, 1400), 1280, &ctx()),
            Suppression::ErrorMessage,
            "type {}",
            kind
        );
    }
    // Informational ICMP is answered.
    for kind in [0u8, 8, 9, 10, 13, 14, 15, 16, 17, 18, 42, 43] {
        let f = decode_icmp4(&generated(&icmp4(kind, 1400), 1280, &ctx()));
        assert_eq!(f.quote[20], kind, "type {}", kind);
    }
    // An unknown ICMP type cannot be shown not to be an error.
    assert_eq!(
        suppressed(&icmp4(99, 1400), 1280, &ctx()),
        Suppression::Ineligible
    );

    // A noninitial fragment is never answered, and its payload is never
    // read as an ICMP type.
    let mut nonfirst = V4::new(1400);
    nonfirst.offset8 = 100;
    assert_eq!(
        suppressed(&nonfirst.bytes(), 1280, &ctx()),
        Suppression::NonInitialFragment
    );
    nonfirst.proto = 1;
    nonfirst.payload[0] = 8;
    assert_eq!(
        suppressed(&nonfirst.bytes(), 1280, &ctx()),
        Suppression::NonInitialFragment
    );
    nonfirst.payload[0] = 3;
    assert_eq!(
        suppressed(&nonfirst.bytes(), 1280, &ctx()),
        Suppression::NonInitialFragment
    );
    // The initial fragment of a larger datagram is eligible.
    let mut first = V4::new(1404);
    first.mf = true;
    assert!(!generated(&first.bytes(), 1280, &ctx()).is_empty());

    // Source eligibility (RFC 1812 4.3.2.7 and 5.3.7).
    for src in [
        [0, 0, 0, 0],
        [0, 1, 2, 3],
        [127, 0, 0, 1],
        [224, 0, 0, 9],
        [239, 1, 1, 1],
        [240, 0, 0, 1],
        [255, 255, 255, 255],
    ] {
        let mut v = V4::new(1400);
        v.src = src;
        assert_eq!(
            suppressed(&v.bytes(), 1280, &ctx()),
            Suppression::InvalidSource,
            "{:?}",
            src
        );
    }
    let packet = V4::new(1400).bytes();
    let mut c = ctx();
    c.source_not_unique = Some(true);
    assert_eq!(suppressed(&packet, 1280, &c), Suppression::InvalidSource);
    c.source_not_unique = None;
    assert_eq!(suppressed(&packet, 1280, &c), Suppression::UnknownHostFact);
}

#[test]
fn ipv4_broadcast_and_multicast_suppression() {
    let mut v = V4::new(1400);
    v.dst = [255, 255, 255, 255];
    assert_eq!(suppressed(&v.bytes(), 1280, &ctx()), Suppression::Broadcast);
    for dst in [[224, 0, 0, 1], [239, 255, 255, 250]] {
        v.dst = dst;
        assert_eq!(suppressed(&v.bytes(), 1280, &ctx()), Suppression::Multicast);
    }

    let packet = V4::new(1400).bytes();
    let mut c = ctx();
    c.ipv4_directed_broadcast_destination = Some(true);
    assert_eq!(suppressed(&packet, 1280, &c), Suppression::Broadcast);
    c.ipv4_directed_broadcast_destination = None;
    assert_eq!(suppressed(&packet, 1280, &c), Suppression::UnknownHostFact);

    let mut c = ctx();
    c.link_layer = Some(LinkLayer::Broadcast);
    assert_eq!(suppressed(&packet, 1280, &c), Suppression::Broadcast);
    c.link_layer = Some(LinkLayer::Multicast);
    assert_eq!(suppressed(&packet, 1280, &c), Suppression::Multicast);
    c.link_layer = None;
    assert_eq!(suppressed(&packet, 1280, &c), Suppression::UnknownHostFact);

    // Explicit unicast facts permit feedback.
    assert!(!generated(&packet, 1280, &ctx()).is_empty());
}

fn fragmenter(packet: &[u8], cap: u32) -> Ipv4Fragmenter {
    Ipv4Fragmenter::new(packet.to_vec(), inner(cap), PATH).unwrap()
}

#[test]
fn ipv4_fragments_reconstruct_payload() {
    let original = V4::new(1400).df(false).bytes();
    for cap in [68u32, 69, 75, 76, 100, 576, 1000, 1280, 1399] {
        let mut f = fragmenter(&original, cap);
        let frags = drain(&mut f, cap);
        assert_eq!(
            frags.len(),
            expected_count(1380, 20, 20, cap as usize),
            "cap {}",
            cap
        );
        assert_eq!(f.fragment_count() as usize, frags.len());
        reconstruct(&original, &frags, cap as usize);
    }
    let mut udp = V4::new(65535).df(false);
    udp.proto = 6;
    let original = udp.bytes();
    let mut f = fragmenter(&original, 1280);
    let frags = drain(&mut f, 1280);
    let decoded = reconstruct(&original, &frags, 1280);
    println!(
        "fragment trace: original={} cap=1280 fragments={} first=(len {}, off {}, mf {}) second=(len {}, off {}, mf {}) last=(len {}, off {}, mf {})",
        original.len(),
        frags.len(),
        frags[0].1.len(),
        decoded[0].offset,
        decoded[0].mf,
        frags[1].1.len(),
        decoded[1].offset,
        decoded[1].mf,
        frags[frags.len() - 1].1.len(),
        decoded[decoded.len() - 1].offset,
        decoded[decoded.len() - 1].mf
    );
    let small = V4::new(1400).df(false).bytes();
    let mut f = fragmenter(&small, 576);
    let frags = drain(&mut f, 576);
    for (info, bytes) in &frags {
        let d = decode_frag(bytes);
        println!(
            "fragment trace 1400@576: index={} len={} offset={} mf={} final={} checksum_ok={}",
            info.index,
            info.len,
            d.offset,
            d.mf,
            info.final_piece,
            sum16(&bytes[..d.ihl]) == 0
        );
    }
}

#[test]
fn ipv4_fragment_options_copy_rules() {
    // Router alert (148, copied), record route (7, not copied), NOP, EOL and
    // zero padding: 4 + 7 + 1 + 1 + 3 = 16 option bytes.
    let options = vec![
        0x94, 0x04, 0x00, 0x00, 0x07, 0x07, 0x04, 0, 0, 0, 0, 0x01, 0x00, 0, 0, 0,
    ];
    let mut v = V4::new(1400).df(false);
    v.options = options.clone();
    v.payload.truncate(1380 - 16);
    let original = v.bytes();
    assert_eq!(original.len(), 1400);
    for cap in [68u32, 100, 576] {
        let mut f = fragmenter(&original, cap);
        let frags = drain(&mut f, cap);
        let decoded = reconstruct(&original, &frags, cap as usize);
        assert_eq!(decoded[0].ihl, 36, "first fragment keeps every option");
        assert_eq!(decoded[0].options, options);
        for d in &decoded[1..] {
            assert_eq!(d.ihl, 24, "later fragments carry copied options only");
            assert_eq!(d.options, vec![0x94, 0x04, 0x00, 0x00]);
        }
        assert_eq!(frags.len(), expected_count(1364, 36, 24, cap as usize));
    }

    // A copied option whose length leaves a partial word is padded with zero.
    let mut v = V4::new(1400).df(false);
    v.options = vec![0x83, 0x03, 0x04, 0x01, 0x07, 0x03, 0x04, 0x00];
    v.payload.truncate(1372);
    let original = v.bytes();
    let mut f = fragmenter(&original, 300);
    let decoded = reconstruct(&original, &drain(&mut f, 300), 300);
    assert_eq!(decoded[0].options, v.options);
    for d in &decoded[1..] {
        assert_eq!(d.options, vec![0x83, 0x03, 0x04, 0x00]);
    }

    // Copy-flagged bytes after an end-of-list are padding, not options.
    let mut v = V4::new(1400).df(false);
    v.options = vec![0x00, 0x94, 0x04, 0x00];
    v.payload.truncate(1376);
    let original = v.bytes();
    let mut f = fragmenter(&original, 300);
    let decoded = reconstruct(&original, &drain(&mut f, 300), 300);
    for d in &decoded[1..] {
        assert_eq!(d.ihl, 20);
    }

    // Forty bytes of copied options: every fragment needs the full header.
    let mut v = V4::new(1400).df(false);
    v.options = [0x94u8, 0x04, 0x00, 0x00].repeat(10);
    v.payload.truncate(1340);
    let original = v.bytes();
    let mut f = fragmenter(&original, 68);
    let frags = drain(&mut f, 68);
    let decoded = reconstruct(&original, &frags, 68);
    assert!(decoded.iter().all(|d| d.ihl == 60));
    assert!(decoded[..decoded.len() - 1]
        .iter()
        .all(|d| d.payload.len() == 8));

    // A malformed option list is refused and the packet returned.
    let mut v = V4::new(1400).df(false);
    v.options = vec![0x94, 0x09, 0x00, 0x00];
    v.payload.truncate(1376);
    let bad = v.bytes();
    let err = Ipv4Fragmenter::new(bad.clone(), inner(576), PATH).unwrap_err();
    assert_eq!(err.error, InnerError::Malformed(Malformed::Ipv4Options));
    assert_eq!(err.packet, bad);
}

#[test]
fn ipv4_refragment_preserves_offset_and_mf() {
    for original_mf in [true, false] {
        let mut v = V4::new(1220).df(false);
        v.offset8 = 100;
        v.mf = original_mf;
        let original = v.bytes();
        let mut f = fragmenter(&original, 500);
        let frags = drain(&mut f, 500);
        let decoded = reconstruct(&original, &frags, 500);
        assert_eq!(decoded[0].offset, 800);
        assert!(decoded[..decoded.len() - 1].iter().all(|d| d.mf));
        assert_eq!(decoded[decoded.len() - 1].mf, original_mf);
    }

    // The largest representable datagram end: 20 + 64512 + 1003 = 65535.
    let mut v = V4::new(1023).df(false);
    v.offset8 = 8064;
    let original = v.bytes();
    let mut f = fragmenter(&original, 576);
    let decoded = reconstruct(&original, &drain(&mut f, 576), 576);
    let last = decoded.last().unwrap();
    assert!(last.offset / 8 <= 0x1fff);
    assert_eq!(last.offset + last.payload.len() + 20, 65535);

    // One byte more cannot be represented by any fragment.
    let mut v = V4::new(1024).df(false);
    v.offset8 = 8064;
    let bad = v.bytes();
    assert_eq!(
        classify_inner(&bad, inner(576)),
        Err(InnerError::Malformed(Malformed::Ipv4Fragment))
    );
    let err = Ipv4Fragmenter::new(bad.clone(), inner(576), PATH).unwrap_err();
    assert_eq!(err.error, InnerError::Malformed(Malformed::Ipv4Fragment));
    assert_eq!(err.packet, bad);
}

#[test]
fn ipv4_fragment_alignment_and_progress() {
    let original = V4::new(1400).df(false).bytes();
    // 75 - 20 = 55 bytes of room: 48 per non-final fragment.
    let mut f = fragmenter(&original, 75);
    let frags = drain(&mut f, 75);
    let decoded = reconstruct(&original, &frags, 75);
    for d in &decoded[..decoded.len() - 1] {
        assert_eq!(d.payload.len(), 48);
    }
    assert_eq!(
        decoded.last().unwrap().payload.len(),
        1380 - 48 * (decoded.len() - 1)
    );
    let mut previous = None;
    for d in &decoded {
        if let Some(p) = previous {
            assert!(d.offset > p, "strictly advancing offsets");
        }
        previous = Some(d.offset);
    }
    // The smallest useful space: 68 bytes with a 20-byte header.
    let mut f = fragmenter(&original, 68);
    let decoded = reconstruct(&original, &drain(&mut f, 68), 68);
    assert!(decoded[..decoded.len() - 1]
        .iter()
        .all(|d| d.payload.len() == 48));
    // A completed cursor has nothing more to emit and never loops.
    let mut dst = vec![0u8; 100];
    for _ in 0..3 {
        assert!(matches!(
            f.next_fragment(inner(68), PATH, &mut dst),
            Ok(FragmentStep::Complete)
        ));
    }
    // A final remainder that is exactly the room is one fragment, not two.
    let exact = V4::new(20 + 48 + 48).df(false).bytes();
    let mut f = fragmenter(&exact, 68);
    let frags = drain(&mut f, 68);
    assert_eq!(frags.len(), 2);
    reconstruct(&exact, &frags, 68);
}

#[test]
fn fragment_retention_and_count_are_bounded() {
    // Worst case under the domain: 65535 bytes, 40 bytes of copied options
    // and the minimum 68-byte cap give 8-byte fragments.
    let mut v = V4::new(65535).df(false);
    v.options = [0x94u8, 0x04, 0x00, 0x00].repeat(10);
    v.payload.truncate(65535 - 60);
    let original = v.bytes();
    let mut f = fragmenter(&original, 68);
    let expected = expected_count(65475, 60, 60, 68);
    assert_eq!(f.fragment_count() as usize, expected);
    assert!(expected as u32 <= MAX_FRAGMENTS);
    assert_eq!(f.retained_len(), 65535, "exactly one owned original");
    let mut dst = vec![0u8; 68];
    let mut n = 0;
    loop {
        match f.next_fragment(inner(68), PATH, &mut dst).unwrap() {
            FragmentStep::Fragment(info) => {
                assert_eq!(info.index, n);
                n += 1;
                assert_eq!(f.emitted(), n, "one fragment per call");
            }
            FragmentStep::Complete => break,
            FragmentStep::Canceled(_) => unreachable!(),
        }
        assert!(n as usize <= expected);
    }
    assert_eq!(n as usize, expected);
    assert_eq!(f.retained_len(), 0, "completion releases the original");

    // The cursor holds one packet and a fixed-size header template: no
    // queue of prepared fragments.
    assert!(std::mem::size_of::<Ipv4Fragmenter>() <= 128);
    // The plan refuses more than 8192 fragments.
    assert_eq!(plan_fragment_count(65515, 20, 20, 68), Some(1365));
    assert_eq!(plan_fragment_count(8 * 8192, 20, 20, 28), Some(8192));
    assert_eq!(plan_fragment_count(8 * 8192 + 1, 20, 20, 28), None);
    // Input larger than any IPv4 datagram is refused and returned.
    let mut huge = V4::new(65535).df(false).bytes();
    huge.push(0);
    let err = Ipv4Fragmenter::new(huge.clone(), inner(1280), PATH).unwrap_err();
    assert_eq!(err.error, InnerError::Malformed(Malformed::Ipv4TotalLength));
    assert_eq!(err.packet.len(), 65536);
}

#[test]
fn fragment_short_destination_is_retryable() {
    let original = V4::new(1400).df(false).bytes();
    let mut reference = fragmenter(&original, 576);
    let expected = drain(&mut reference, 576);

    let mut f = fragmenter(&original, 576);
    let mut big = vec![GUARD; 600];
    let mut got = Vec::new();
    for (i, (info, bytes)) in expected.iter().enumerate() {
        // Storage one byte short of this fragment: retryable, nothing
        // written, cursor unchanged. The cap itself is unchanged.
        let mut short = vec![GUARD; info.len - 1];
        assert_eq!(
            f.next_fragment(inner(576), PATH, &mut short),
            Err(InnerError::DestinationTooSmall { required: info.len })
        );
        assert!(short.iter().all(|b| *b == GUARD));
        assert_eq!(f.emitted() as usize, i);
        match f.next_fragment(inner(576), PATH, &mut big).unwrap() {
            FragmentStep::Fragment(again) => {
                assert_eq!(again, *info);
                assert_eq!(&big[..again.len], &bytes[..]);
                assert!(big[again.len..].iter().all(|b| *b == GUARD));
                got.push((again, big[..again.len].to_vec()));
            }
            other => panic!("expected fragment, got {:?}", other),
        }
        for b in big.iter_mut() {
            *b = GUARD;
        }
    }
    reconstruct(&original, &got, 576);
}

#[test]
fn fragment_cap_or_path_change_cancels_remainder() {
    let original = V4::new(1400).df(false).bytes();
    let mut dst = vec![0u8; 2000];
    let changes: [(u32, u64, &str); 4] = [
        (500, PATH, "cap shrink"),
        (1000, PATH, "cap increase"),
        (576, PATH + 1, "path change"),
        (1399, PATH, "cap increase to fit"),
    ];
    for (cap, path, name) in changes {
        let mut f = fragmenter(&original, 576);
        for _ in 0..2 {
            assert!(matches!(
                f.next_fragment(inner(576), PATH, &mut dst),
                Ok(FragmentStep::Fragment(_))
            ));
        }
        match f.next_fragment(inner(cap), path, &mut dst).unwrap() {
            FragmentStep::Canceled(c) => {
                assert_eq!(c.emitted(), 2, "{}", name);
                assert_eq!(c.original(), &original[..], "{}", name);
                // A DF=0 original gets no fabricated fragmentation-needed
                // feedback merely because its drain was canceled.
                let (mut peer, mut shared) = limiters();
                let mut out = vec![GUARD; 600];
                assert_eq!(
                    make_feedback(
                        c.original(),
                        inner(cap),
                        &ctx(),
                        T0,
                        &mut peer,
                        &mut shared,
                        &mut out
                    ),
                    Ok(FeedbackOutcome::Suppressed(Suppression::NotApplicable)),
                    "{}",
                    name
                );
                assert_eq!(peer.tokens(), PEER_FEEDBACK_BURST);
            }
            other => panic!("{}: expected cancel, got {:?}", name, other),
        }
        // Terminal: no replay at either the new or the old cap.
        assert_eq!(
            f.next_fragment(inner(cap), path, &mut dst),
            Err(InnerError::Terminated)
        );
        assert_eq!(
            f.next_fragment(inner(576), PATH, &mut dst),
            Err(InnerError::Terminated)
        );
        assert!(f.cancel().is_none());
        assert_eq!(f.retained_len(), 0);
    }

    // A change before the first fragment cancels with nothing emitted.
    let mut f = fragmenter(&original, 576);
    match f.next_fragment(inner(575), PATH, &mut dst).unwrap() {
        FragmentStep::Canceled(c) => assert_eq!(c.emitted(), 0),
        other => panic!("expected cancel, got {:?}", other),
    }

    // Invalid inputs are refused without touching the cursor.
    let mut f = fragmenter(&original, 576);
    assert!(matches!(
        f.next_fragment(inner(576), PATH, &mut dst),
        Ok(FragmentStep::Fragment(_))
    ));
    assert_eq!(
        f.next_fragment(inner(0), PATH, &mut dst),
        Err(InnerError::InvalidLimit)
    );
    assert_eq!(
        f.next_fragment(inner(70_000), PATH, &mut dst),
        Err(InnerError::InvalidLimit)
    );
    assert_eq!(
        f.next_fragment(inner(576), 0, &mut dst),
        Err(InnerError::InvalidPath)
    );
    assert_eq!(f.emitted(), 1);
    let rest = drain(&mut f, 576);
    assert_eq!(rest.len() + 1, f.fragment_count() as usize);
}

#[test]
fn fragment_cancel_releases_owned_input() {
    let original = V4::new(1400).df(false).bytes();

    // Construction refusals hand the very same allocation back.
    let refusals: Vec<(Vec<u8>, u32, u64, InnerError)> = vec![
        (
            V4::new(1400).bytes(),
            576,
            PATH,
            InnerError::NotFragmentable(InnerDisposition::Ipv4DfDenied {
                len: inner(1400),
                allowed: inner(576),
            }),
        ),
        (
            original.clone(),
            1400,
            PATH,
            InnerError::NotFragmentable(InnerDisposition::Fits {
                family: Family::Ipv4,
                len: inner(1400),
            }),
        ),
        (
            v6(17, &[], 1400),
            1280,
            PATH,
            InnerError::NotFragmentable(InnerDisposition::Ipv6TooBig {
                len: inner(1440),
                allowed: inner(1280),
            }),
        ),
        (original.clone(), 576, 0, InnerError::InvalidPath),
    ];
    for (packet, cap, path, expected) in refusals {
        let ptr = packet.as_ptr();
        let copy = packet.clone();
        let err = Ipv4Fragmenter::new(packet, inner(cap), path).unwrap_err();
        assert_eq!(err.error, expected);
        assert_eq!(err.packet.as_ptr(), ptr, "same allocation returned");
        assert_eq!(err.packet, copy);
    }

    // Cancellation transfers the original exactly once.
    let owned = original.clone();
    let ptr = owned.as_ptr();
    let mut f = Ipv4Fragmenter::new(owned, inner(576), PATH).unwrap();
    let mut dst = vec![0u8; 600];
    assert!(matches!(
        f.next_fragment(inner(576), PATH, &mut dst),
        Ok(FragmentStep::Fragment(_))
    ));
    let canceled = f.cancel().expect("first cancel returns the original");
    assert_eq!(canceled.emitted(), 1);
    let back = canceled.into_original();
    assert_eq!(back.as_ptr(), ptr, "no copy");
    assert_eq!(back, original);
    assert!(f.cancel().is_none(), "idempotent");
    assert_eq!(f.retained_len(), 0);
    assert_eq!(
        f.next_fragment(inner(576), PATH, &mut dst),
        Err(InnerError::Terminated)
    );

    // Cancel before any fragment also returns it.
    let mut f = fragmenter(&original, 576);
    assert_eq!(
        f.cancel().map(|c| (c.emitted(), c.into_original())),
        Some((0, original.clone()))
    );

    // A completed drain released its storage; there is nothing to cancel.
    let mut f = fragmenter(&original, 576);
    drain(&mut f, 576);
    assert_eq!(f.retained_len(), 0);
    assert!(f.cancel().is_none());
    assert!(matches!(
        f.next_fragment(inner(576), PATH, &mut dst),
        Ok(FragmentStep::Complete)
    ));
}

#[test]
fn ipv6_ptb_checksum_mtu_and_quote() {
    let packet = v6(17, &[], 1460);
    let copy = packet.clone();
    let (outcome, bytes) = feedback(&packet, 1400, &ctx());
    assert_eq!(
        outcome,
        FeedbackOutcome::Generated {
            family: Family::Ipv6,
            len: 1280
        }
    );
    let p = decode_ptb(&bytes);
    assert_eq!(p.payload_len, 1240);
    assert_eq!(p.hop, 64);
    assert_eq!(p.src, LOCAL6);
    assert_eq!(p.dst, SRC6, "toward the original source");
    assert_eq!((p.kind, p.code), (2, 0));
    assert_eq!(p.mtu, 1400);
    assert_eq!(&p.quote[..], &packet[..1232]);
    assert_eq!(packet, copy);
    println!(
        "ipv6 feedback trace: len={} payload_len={} hop={} src={} dst={} type={} code={} mtu={} quote={}",
        bytes.len(),
        p.payload_len,
        p.hop,
        Ipv6Addr::from(p.src),
        Ipv6Addr::from(p.dst),
        p.kind,
        p.code,
        p.mtu,
        p.quote.len()
    );
    let p = decode_ptb(&generated(&v6(6, &[], 65535), 65535 - 1, &ctx()));
    assert_eq!(p.mtu, 65534);
}

#[test]
fn ipv6_minimum_mps_policy() {
    let fits = v6(17, &[], 1240);
    assert_eq!(fits.len(), 1280);
    assert_eq!(
        classify_inner(&fits, inner(1280)),
        Ok(InnerDisposition::Fits {
            family: Family::Ipv6,
            len: inner(1280)
        })
    );
    let over = v6(17, &[], 1241);
    assert_eq!(
        classify_inner(&over, inner(1280)),
        Ok(InnerDisposition::Ipv6TooBig {
            len: inner(1281),
            allowed: inner(1280)
        })
    );
    assert_eq!(decode_ptb(&generated(&over, 1280, &ctx())).mtu, 1280);

    // Below 1280 the path is unsupported for IPv6, even for short packets,
    // and nothing is fabricated: no small-MTU PTB, no IPv6 fragments.
    for (body, cap) in [(60usize, 1279u32), (60, 1), (1240, 1279), (1241, 1279)] {
        let p = v6(17, &[], body);
        let len = inner(p.len() as u32);
        assert_eq!(
            classify_inner(&p, inner(cap)),
            Ok(InnerDisposition::Ipv6PathUnsupported {
                len,
                allowed: inner(cap)
            })
        );
        assert_eq!(
            suppressed(&p, cap, &ctx()),
            Suppression::Ipv6PathUnsupported
        );
        let err = Ipv4Fragmenter::new(p.clone(), inner(cap), PATH).unwrap_err();
        assert!(matches!(err.error, InnerError::NotFragmentable(_)));
    }
}

fn icmp6(kind: u8, body: usize) -> Vec<u8> {
    let mut p = v6(58, &[], body);
    p[40] = kind;
    p
}

#[test]
fn ipv6_error_redirect_and_source_suppression() {
    for kind in [0u8, 1, 2, 3, 4, 127] {
        assert_eq!(
            suppressed(&icmp6(kind, 1400), 1280, &ctx()),
            Suppression::ErrorMessage,
            "type {}",
            kind
        );
    }
    assert_eq!(
        suppressed(&icmp6(137, 1400), 1280, &ctx()),
        Suppression::Redirect
    );
    for kind in [128u8, 129, 135, 255] {
        let p = decode_ptb(&generated(&icmp6(kind, 1400), 1280, &ctx()));
        assert_eq!(p.quote[40], kind);
    }
    let unspecified = [0u8; 16];
    let mut loopback = [0u8; 16];
    loopback[15] = 1;
    let mut multicast = [0u8; 16];
    multicast[0] = 0xff;
    multicast[1] = 0x02;
    multicast[15] = 1;
    for src in [unspecified, loopback, multicast] {
        let p = v6_from(src, DST6, 17, &[], &pattern(1400));
        assert_eq!(
            suppressed(&p, 1280, &ctx()),
            Suppression::InvalidSource,
            "{:?}",
            src
        );
    }
    // A source the owner knows to be anycast does not identify one node.
    let p = v6(17, &[], 1400);
    let mut c = ctx();
    c.source_not_unique = Some(true);
    assert_eq!(suppressed(&p, 1280, &c), Suppression::InvalidSource);
    c.source_not_unique = None;
    assert_eq!(suppressed(&p, 1280, &c), Suppression::UnknownHostFact);
    // A valid unicast source is answered.
    assert_eq!(decode_ptb(&generated(&p, 1280, &ctx())).dst, SRC6);
}

#[test]
fn ipv6_multicast_ptb_exception() {
    let mut group = [0u8; 16];
    group[0] = 0xff;
    group[1] = 0x0e;
    group[15] = 0x2a;
    let to_group = v6_from(SRC6, group, 17, &[], &pattern(1400));
    let p = decode_ptb(&generated(&to_group, 1280, &ctx()));
    assert_eq!(p.dst, SRC6);
    // Link-layer multicast or broadcast delivery does not suppress a PTB,
    // and IPv4-only facts are not consulted.
    for link in [Some(LinkLayer::Multicast), Some(LinkLayer::Broadcast), None] {
        let mut c = ctx();
        c.link_layer = link;
        c.ipv4_directed_broadcast_destination = None;
        assert!(!generated(&to_group, 1280, &c).is_empty(), "{:?}", link);
    }
    // Other rules still apply to multicast destinations.
    let mut err = v6_from(SRC6, group, 58, &[], &pattern(1400));
    err[40] = 1;
    assert_eq!(suppressed(&err, 1280, &ctx()), Suppression::ErrorMessage);
    let mut src = group;
    src[1] = 0x02;
    let from_group = v6_from(src, group, 17, &[], &pattern(1400));
    assert_eq!(
        suppressed(&from_group, 1280, &ctx()),
        Suppression::InvalidSource
    );
    // IPv4 has no such exception.
    let mut v = V4::new(1400);
    v.dst = [239, 1, 2, 3];
    assert_eq!(suppressed(&v.bytes(), 1280, &ctx()), Suppression::Multicast);
}

#[test]
fn ipv6_extension_and_fragment_eligibility() {
    // Hop-by-hop then destination options then an ICMPv6 error.
    let mut chain = ext(60, 0);
    chain.extend(ext(58, 1));
    let mut p = v6(0, &chain, 1400);
    p[40 + chain.len()] = 1;
    assert_eq!(suppressed(&p, 1280, &ctx()), Suppression::ErrorMessage);
    p[40 + chain.len()] = 128;
    assert!(!generated(&p, 1280, &ctx()).is_empty());

    // Routing and a first fragment before ICMPv6 informational.
    let mut chain = ext(43, 0);
    chain.extend(ext(44, 2));
    chain.extend(frag_hdr(58, 0, true));
    let mut p = v6(0, &chain, 1400);
    p[40 + chain.len()] = 128;
    assert!(!generated(&p, 1280, &ctx()).is_empty());
    p[40 + chain.len()] = 4;
    assert_eq!(suppressed(&p, 1280, &ctx()), Suppression::ErrorMessage);

    // A noninitial fragment: the bytes after the fragment header are not an
    // ICMPv6 header, whatever they look like.
    for (next, first_byte) in [(58u8, 1u8), (58, 128), (17, 1)] {
        let chain = frag_hdr(next, 185, false);
        let mut p = v6(44, &chain, 1400);
        p[48] = first_byte;
        assert_eq!(
            suppressed(&p, 1280, &ctx()),
            Suppression::NonInitialFragment
        );
    }

    // Authentication header lengths use 4-byte units.
    let mut ah = vec![0u8; 24];
    ah[0] = 58;
    ah[1] = 4;
    let mut p = v6(51, &ah, 1400);
    p[40 + 24] = 3;
    assert_eq!(suppressed(&p, 1280, &ctx()), Suppression::ErrorMessage);

    // ESP and no-next-header end the walk without an ICMPv6 header.
    assert!(!generated(&v6(50, &[], 1400), 1280, &ctx()).is_empty());
    let mut p = v6(60, &ext(59, 0), 1400);
    p[48] = 1;
    assert!(!generated(&p, 1280, &ctx()).is_empty());

    // Conservative suppression where eligibility cannot be established.
    let mut misplaced = ext(0, 0);
    misplaced.extend(ext(58, 0));
    let mut p = v6(60, &misplaced, 1400);
    p[56] = 128;
    assert_eq!(
        suppressed(&p, 1280, &ctx()),
        Suppression::Ineligible,
        "late hop-by-hop"
    );
    let mut long = Vec::new();
    for _ in 0..8 {
        long.extend(ext(60, 0));
    }
    long.extend(ext(17, 0));
    assert_eq!(
        suppressed(&v6(60, &long, 1400), 1280, &ctx()),
        Suppression::Ineligible,
        "nine headers"
    );
    let mut eight = Vec::new();
    for _ in 0..7 {
        eight.extend(ext(60, 0));
    }
    eight.extend(ext(17, 0));
    assert!(
        !generated(&v6(60, &eight, 1400), 1280, &ctx()).is_empty(),
        "eight headers"
    );
    assert_eq!(
        suppressed(&v6(253, &[], 1400), 1280, &ctx()),
        Suppression::Ineligible
    );
    // ICMPv6 announced but no type byte left in the packet.
    let filler = ext(58, 159);
    assert_eq!(filler.len(), 1280);
    assert_eq!(
        suppressed(&v6(60, &filler, 0), 1280, &ctx()),
        Suppression::Ineligible
    );
}

#[test]
fn feedback_peer_and_shared_limits() {
    let packet = V4::new(1400).bytes();
    let mut dst = vec![0u8; 600];
    let (mut peer, mut shared) = limiters();
    for i in 0..PEER_FEEDBACK_BURST {
        assert!(
            matches!(
                make_feedback(
                    &packet,
                    inner(1280),
                    &ctx(),
                    T0,
                    &mut peer,
                    &mut shared,
                    &mut dst
                ),
                Ok(FeedbackOutcome::Generated { .. })
            ),
            "peer burst {}",
            i
        );
    }
    assert_eq!(
        make_feedback(
            &packet,
            inner(1280),
            &ctx(),
            T0,
            &mut peer,
            &mut shared,
            &mut dst
        ),
        Ok(FeedbackOutcome::Suppressed(Suppression::RateLimited))
    );
    assert_eq!(shared.tokens(), SHARED_FEEDBACK_BURST - PEER_FEEDBACK_BURST);

    // Changing the original source does not open a new peer allowance.
    let (mut peer, mut shared) = limiters();
    for i in 0..20u8 {
        let mut v = V4::new(1400);
        v.src = [192, 168, 7, 10 + i];
        let r = make_feedback(
            &v.bytes(),
            inner(1280),
            &ctx(),
            T0,
            &mut peer,
            &mut shared,
            &mut dst,
        );
        if u32::from(i) < PEER_FEEDBACK_BURST {
            assert!(matches!(r, Ok(FeedbackOutcome::Generated { .. })));
        } else {
            assert_eq!(r, Ok(FeedbackOutcome::Suppressed(Suppression::RateLimited)));
        }
    }

    // One shared limiter across peers caps the total at 100.
    let mut shared = SharedFeedbackLimiter::new();
    let mut peers: Vec<FeedbackLimiter> = (0..11).map(|_| FeedbackLimiter::new()).collect();
    let mut generated_total = 0;
    for p in peers.iter_mut().take(10) {
        for _ in 0..PEER_FEEDBACK_BURST {
            let r = make_feedback(&packet, inner(1280), &ctx(), T0, p, &mut shared, &mut dst);
            assert!(matches!(r, Ok(FeedbackOutcome::Generated { .. })));
            generated_total += 1;
        }
    }
    assert_eq!(generated_total, SHARED_FEEDBACK_BURST);
    let fresh = &mut peers[10];
    assert_eq!(
        make_feedback(
            &packet,
            inner(1280),
            &ctx(),
            T0,
            fresh,
            &mut shared,
            &mut dst
        ),
        Ok(FeedbackOutcome::Suppressed(Suppression::RateLimited))
    );
    // Admission is atomic: the refused peer kept its token.
    assert_eq!(fresh.tokens(), PEER_FEEDBACK_BURST);
    assert_eq!(shared.tokens(), 0);
}

fn spend(peer: &mut FeedbackLimiter, shared: &mut SharedFeedbackLimiter, now: u64) -> bool {
    let packet = V4::new(1400).bytes();
    let mut dst = vec![0u8; 600];
    match make_feedback(
        &packet,
        inner(1280),
        &ctx(),
        MonotonicMillis(now),
        peer,
        shared,
        &mut dst,
    ) {
        Ok(FeedbackOutcome::Generated { .. }) => true,
        Ok(FeedbackOutcome::Suppressed(Suppression::RateLimited)) => false,
        other => panic!("unexpected {:?}", other),
    }
}

#[test]
fn feedback_refill_and_time_boundaries() {
    let t = 50_000u64;
    let (mut peer, mut shared) = limiters();
    for _ in 0..10 {
        assert!(spend(&mut peer, &mut shared, t));
    }
    assert!(!spend(&mut peer, &mut shared, t), "same timestamp");
    assert!(!spend(&mut peer, &mut shared, t + 99), "99 ms");
    assert!(spend(&mut peer, &mut shared, t + 100), "100 ms refills one");
    assert!(!spend(&mut peer, &mut shared, t + 100));
    assert!(!spend(&mut peer, &mut shared, t + 199));
    // Time going backwards refills nothing and does not move the reference.
    assert!(!spend(&mut peer, &mut shared, t - 5_000));
    assert!(spend(&mut peer, &mut shared, t + 200));
    // A long gap refills only to the burst.
    for _ in 0..10 {
        assert!(spend(&mut peer, &mut shared, t + 60_000));
    }
    assert!(!spend(&mut peer, &mut shared, t + 60_000));

    // Shared refill at 10 ms, spread across peers.
    let mut shared = SharedFeedbackLimiter::new();
    let mut peers: Vec<FeedbackLimiter> = (0..12).map(|_| FeedbackLimiter::new()).collect();
    for p in peers.iter_mut().take(10) {
        for _ in 0..10 {
            assert!(spend(p, &mut shared, t));
        }
    }
    let (a, rest) = peers.split_at_mut(11);
    let spare = &mut a[10];
    assert!(!spend(spare, &mut shared, t + 9), "9 ms");
    assert!(spend(spare, &mut shared, t + 10), "10 ms refills one");
    assert!(!spend(&mut rest[0], &mut shared, t + 10));
    assert!(!spend(&mut rest[0], &mut shared, t + 19));
    assert!(spend(&mut rest[0], &mut shared, t + 20));

    // Large and boundary times use checked arithmetic.
    let (mut peer, mut shared) = limiters();
    assert!(spend(&mut peer, &mut shared, 0));
    // The jump refills to the burst, not beyond it.
    for _ in 0..10 {
        assert!(spend(&mut peer, &mut shared, u64::MAX));
    }
    assert!(!spend(&mut peer, &mut shared, u64::MAX));
    assert!(
        !spend(&mut peer, &mut shared, 0),
        "regression from the maximum"
    );
}

#[test]
fn feedback_refusals_do_not_spend_budget() {
    let (mut peer, mut shared) = limiters();
    let mut dst = vec![GUARD; 2048];
    let mut no_source = ctx();
    no_source.local_ipv4 = None;
    let mut bad = V4::new(1400).bytes();
    bad[10] ^= 0xff;
    let fitting = V4::new(1000).bytes();
    let df0 = V4::new(1400).df(false).bytes();
    let error = icmp4(3, 1400);
    let small6 = v6(17, &[], 100);
    let good = V4::new(1400).bytes();
    let c = ctx();
    let calls: Vec<(&[u8], u32, &FeedbackContext, usize)> = vec![
        (&bad, 1280, &c, 2048),
        (&fitting, 1280, &c, 2048),
        (&df0, 1280, &c, 2048),
        (&error, 1280, &c, 2048),
        (&good, 1280, &no_source, 2048),
        (&small6, 1279, &c, 2048),
        (&good, 1280, &c, 575),
        (&good, 0, &c, 2048),
    ];
    for (packet, cap, context, room) in calls {
        let r = make_feedback(
            packet,
            inner(cap),
            context,
            T0,
            &mut peer,
            &mut shared,
            &mut dst[..room],
        );
        assert!(
            !matches!(r, Ok(FeedbackOutcome::Generated { .. })),
            "{:?}",
            r
        );
        assert_eq!(peer.tokens(), PEER_FEEDBACK_BURST, "{:?}", r);
        assert_eq!(shared.tokens(), SHARED_FEEDBACK_BURST, "{:?}", r);
        assert!(dst.iter().all(|b| *b == GUARD), "{:?}", r);
    }
    // A shared refusal leaves the peer bucket intact, and vice versa.
    let mut drained = SharedFeedbackLimiter::new();
    let mut other = FeedbackLimiter::new();
    for _ in 0..10 {
        for _ in 0..10 {
            let _ = make_feedback(
                &good,
                inner(1280),
                &ctx(),
                T0,
                &mut other,
                &mut drained,
                &mut dst,
            );
        }
        other = FeedbackLimiter::new();
    }
    assert_eq!(drained.tokens(), 0);
    let r = make_feedback(
        &good,
        inner(1280),
        &ctx(),
        T0,
        &mut peer,
        &mut drained,
        &mut dst,
    );
    assert_eq!(r, Ok(FeedbackOutcome::Suppressed(Suppression::RateLimited)));
    assert_eq!(peer.tokens(), PEER_FEEDBACK_BURST);
    // A generated packet spends exactly one token from each.
    let r = make_feedback(
        &good,
        inner(1280),
        &ctx(),
        T0,
        &mut peer,
        &mut shared,
        &mut dst,
    );
    assert!(matches!(r, Ok(FeedbackOutcome::Generated { len: 576, .. })));
    assert_eq!(peer.tokens(), PEER_FEEDBACK_BURST - 1);
    assert_eq!(shared.tokens(), SHARED_FEEDBACK_BURST - 1);
}

#[test]
fn inner_debug_omits_packet_payload() {
    // A marker payload that would be visible if any bytes were formatted.
    let mut v = V4::new(1400).df(false);
    for b in v.payload.iter_mut() {
        *b = 0xee;
    }
    let packet = v.bytes();
    let marker = "238, 238";
    let mut texts = Vec::new();
    texts.push(format!("{:?}", classify_inner(&packet, inner(576))));
    let mut f = Ipv4Fragmenter::new(packet.clone(), inner(576), PATH).unwrap();
    texts.push(format!("{:?}", f));
    let mut dst = vec![0u8; 600];
    texts.push(format!("{:?}", f.next_fragment(inner(576), PATH, &mut dst)));
    texts.push(format!("{:?}", f.next_fragment(inner(500), PATH, &mut dst)));
    let mut f = Ipv4Fragmenter::new(packet.clone(), inner(576), PATH).unwrap();
    texts.push(format!("{:?}", f.cancel()));
    let err = Ipv4Fragmenter::new(packet.clone(), inner(1400), PATH).unwrap_err();
    texts.push(format!("{:?}", err));
    let mut df = v.clone();
    df.df = true;
    let (outcome, _) = feedback(&df.bytes(), 1280, &ctx());
    texts.push(format!("{:?}", outcome));
    texts.push(format!("{:?}", ctx()));
    let (peer, shared) = limiters();
    texts.push(format!("{:?} {:?}", peer, shared));
    for text in &texts {
        assert!(!text.contains(marker), "packet bytes in {}", text);
        assert!(
            !text.contains("10.9.0.1") && !text.contains("fd00:9::1"),
            "address in {}",
            text
        );
    }
    assert!(texts[1].contains("len"), "{}", texts[1]);
    assert!(texts[2].contains("len"), "{}", texts[2]);
    assert!(texts[3].contains("emitted"), "{}", texts[3]);
}

// Structural IPv6 extension regressions (coordinator review of a02c113,
// findings F1-F3). Each malformed fixture differs from an eligible control
// only in the field under test; the source, context, declared lengths,
// limiters and storage are all eligible.

/// Refuse `packet` as malformed: no output, unchanged input, unchanged
/// admission state; the same limiters then still admit a valid packet.
fn refused_as_malformed(packet: &[u8], label: &str) {
    let (mut peer, mut shared) = limiters();
    let mut dst = vec![GUARD; 2048];
    let copy = packet.to_vec();
    assert!(
        matches!(
            classify_inner(packet, inner(1280)),
            Ok(InnerDisposition::Ipv6TooBig { .. })
        ),
        "{}: size classification is unchanged",
        label
    );
    let r = make_feedback(
        packet,
        inner(1280),
        &ctx(),
        T0,
        &mut peer,
        &mut shared,
        &mut dst,
    );
    assert_eq!(
        r,
        Err(InnerError::Malformed(Malformed::Ipv6ExtensionChain)),
        "{}",
        label
    );
    assert_eq!(packet, &copy[..], "{}: input unchanged", label);
    assert!(dst.iter().all(|b| *b == GUARD), "{}: no output", label);
    assert_eq!(peer.tokens(), PEER_FEEDBACK_BURST, "{}: peer", label);
    assert_eq!(shared.tokens(), SHARED_FEEDBACK_BURST, "{}: shared", label);
    let valid = v6(17, &[], 1400);
    let r = make_feedback(
        &valid,
        inner(1280),
        &ctx(),
        T0,
        &mut peer,
        &mut shared,
        &mut dst,
    );
    assert!(
        matches!(r, Ok(FeedbackOutcome::Generated { len: 1280, .. })),
        "{}: later admission",
        label
    );
    assert_eq!(peer.tokens(), PEER_FEEDBACK_BURST - 1);
    assert_eq!(shared.tokens(), SHARED_FEEDBACK_BURST - 1);
}

/// An authentication header with Payload Len `units` ((units + 2) * 4
/// bytes) carrying `next`.
fn ah(next: u8, units: u8) -> Vec<u8> {
    let mut h = vec![0u8; (usize::from(units) + 2) * 4];
    h[0] = next;
    h[1] = units;
    // SPI and sequence number: arbitrary nonzero values.
    if h.len() >= 12 {
        h[4..8].copy_from_slice(&[0, 0, 1, 0]);
        h[8..12].copy_from_slice(&[0, 0, 0, 9]);
    }
    h
}

#[test]
fn ipv6_ah_payload_len_zero_is_malformed() {
    // Coordinator reproducer: an eight-byte AH cannot hold Next Header,
    // Payload Len, Reserved, SPI and Sequence Number (RFC 4302 section 2).
    assert!(!generated(&v6(51, &ah(17, 4), 1400), 1280, &ctx()).is_empty());
    assert!(!generated(&v6(51, &ah(17, 2), 1400), 1280, &ctx()).is_empty());
    refused_as_malformed(&v6(51, &ah(17, 0), 1400), "8-byte AH");
}

#[test]
fn ipv6_ah_payload_len_one_is_malformed() {
    // Coordinator reproducer: twelve bytes are not a multiple of eight, as
    // IPv6 requires (RFC 4302 section 2.2).
    refused_as_malformed(&v6(51, &ah(17, 1), 1400), "12-byte AH");
}

#[test]
fn ipv6_ah_structure_bounds_and_controls() {
    // Larger misaligned AHs next to aligned ones.
    for units in [3u8, 5, 255] {
        let label = format!("{}-byte AH", (usize::from(units) + 2) * 4);
        refused_as_malformed(&v6(51, &ah(17, units), 1400), &label);
    }
    for units in [2u8, 4, 6, 254] {
        let p = v6(51, &ah(17, units), 1400);
        assert!(!generated(&p, 1280, &ctx()).is_empty(), "units {}", units);
    }
    // An aligned 24-byte AH cut by the packet end: 1296 bytes of
    // destination options, then 20 of the AH's 24 bytes.
    let mut chain = ext(51, 161);
    let mut cut = ah(17, 4);
    cut.truncate(20);
    chain.extend(cut);
    refused_as_malformed(&v6(60, &chain, 0), "truncated AH");
    // A valid AH does not hide an ICMPv6 error or redirect behind it.
    for (kind, expected) in [
        (1u8, Suppression::ErrorMessage),
        (137, Suppression::Redirect),
    ] {
        let mut p = v6(51, &ah(58, 4), 1400);
        p[40 + 24] = kind;
        assert_eq!(suppressed(&p, 1280, &ctx()), expected);
        p[40 + 24] = 128;
        assert!(!generated(&p, 1280, &ctx()).is_empty());
    }
    // AH after another extension header is checked the same way.
    let mut chain = ext(51, 0);
    chain.extend(ah(17, 1));
    refused_as_malformed(&v6(60, &chain, 1400), "AH after options");
    let mut chain = ext(51, 0);
    chain.extend(ah(17, 4));
    assert!(!generated(&v6(60, &chain, 1400), 1280, &ctx()).is_empty());
}

/// An Options header carrying `next` and exactly `options` (whose length
/// plus two must be a multiple of eight).
fn options_hdr(next: u8, options: &[u8]) -> Vec<u8> {
    let len = options.len() + 2;
    assert_eq!(len % 8, 0, "fixture length");
    let mut h = vec![next, (len / 8 - 1) as u8];
    h.extend_from_slice(options);
    h
}

/// (label, eligible control, malformed variant differing in one byte).
type OptionPair = (&'static str, Vec<u8>, Vec<u8>);

fn option_pairs() -> Vec<OptionPair> {
    vec![
        // Coordinator reproducer: PadN at offset 2 with 4 data bytes fills the
        // eight-byte header; 5 would take a byte of the following header.
        (
            "PadN overrun",
            vec![1, 4, 0, 0, 0, 0],
            vec![1, 5, 0, 0, 0, 0],
        ),
        // A final Pad1 is complete; any other type needs a length byte.
        (
            "missing length byte",
            vec![1, 3, 0, 0, 0, 0],
            vec![1, 3, 0, 0, 0, 0x1e],
        ),
        // An unknown skippable option (action bits 00) ending exactly at the
        // header end is valid; one more declared data byte is not.
        (
            "unknown option overrun",
            vec![0x1e, 4, 0xaa, 0xbb, 0xcc, 0xdd],
            vec![0x1e, 5, 0xaa, 0xbb, 0xcc, 0xdd],
        ),
        // Consecutive padding, then an option overrunning by one byte.
        (
            "padding then overrun",
            vec![0, 0, 1, 2, 0, 0],
            vec![0, 0, 1, 3, 0, 0],
        ),
        // A sixteen-byte header: the second word's option must also fit.
        (
            "two-word header",
            vec![1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1e, 0],
            vec![1, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1e, 1],
        ),
    ]
}

fn options_header_regressions(first: u8, name: &str) {
    for (label, control, malformed) in option_pairs() {
        let label = format!("{} {}", name, label);
        let good = v6(first, &options_hdr(17, &control), 1400);
        assert!(
            !generated(&good, 1280, &ctx()).is_empty(),
            "{} control",
            label
        );
        let bad = v6(first, &options_hdr(17, &malformed), 1400);
        // Same declared lengths: only the option bytes differ.
        assert_eq!(good.len(), bad.len());
        refused_as_malformed(&bad, &label);
    }
    // Pad1-only headers of one and two words remain eligible.
    assert!(!generated(&v6(first, &ext(17, 0), 1400), 1280, &ctx()).is_empty());
    assert!(!generated(&v6(first, &ext(17, 1), 1400), 1280, &ctx()).is_empty());
    // A valid options header does not hide a following ICMPv6 error or
    // redirect.
    for (kind, expected) in [
        (1u8, Suppression::ErrorMessage),
        (137, Suppression::Redirect),
    ] {
        let mut p = v6(first, &options_hdr(58, &[0x1e, 4, 1, 2, 3, 4]), 1400);
        p[48] = kind;
        assert_eq!(suppressed(&p, 1280, &ctx()), expected, "{}", name);
    }
}

#[test]
fn ipv6_hop_by_hop_options_stay_within_header() {
    options_header_regressions(0, "hop-by-hop");
    // Hop-by-hop after another header is still out of place.
    let mut chain = ext(0, 0);
    chain.extend(options_hdr(17, &[1, 4, 0, 0, 0, 0]));
    assert_eq!(
        suppressed(&v6(60, &chain, 1400), 1280, &ctx()),
        Suppression::Ineligible
    );
}

#[test]
fn ipv6_destination_options_stay_within_header() {
    options_header_regressions(60, "destination options");
    // Hop-by-hop then destination options, malformed in the second header.
    let mut chain = ext(60, 0);
    chain.extend(options_hdr(17, &[1, 5, 0, 0, 0, 0]));
    refused_as_malformed(&v6(0, &chain, 1400), "second options header");
    // The header-count limit still applies to valid options headers.
    let mut long = Vec::new();
    for _ in 0..8 {
        long.extend(options_hdr(60, &[1, 4, 0, 0, 0, 0]));
    }
    long.extend(ext(17, 0));
    assert_eq!(
        suppressed(&v6(60, &long, 1400), 1280, &ctx()),
        Suppression::Ineligible
    );
}

#[test]
fn ipv6_nonfinal_fragment_data_is_aligned() {
    // Coordinator reproducer: offset 0, M=1, 1400 fragment-data bytes are
    // aligned; 1401 are not (RFC 8200 section 4.5).
    let first = frag_hdr(17, 0, true);
    assert!(!generated(&v6(44, &first, 1400), 1280, &ctx()).is_empty());
    refused_as_malformed(&v6(44, &first, 1401), "M=1 with 1401 bytes");
    for body in [1403usize, 1404, 1407] {
        refused_as_malformed(&v6(44, &first, body), "unaligned M=1");
    }
    // The data length is counted after the Fragment header wherever it is:
    // a 16-byte destination options header in front changes nothing.
    let mut chain = ext(44, 1);
    chain.extend(frag_hdr(17, 0, true));
    assert!(!generated(&v6(60, &chain, 1400), 1280, &ctx()).is_empty());
    refused_as_malformed(&v6(60, &chain, 1401), "unaligned M=1 after options");
    refused_as_malformed(&v6(60, &chain, 1404), "unaligned M=1 after options, 1404");
    // Atomic fragments (offset 0, M=0) need no alignment.
    for body in [1400usize, 1401, 1403] {
        let atomic = frag_hdr(17, 0, false);
        assert!(
            !generated(&v6(44, &atomic, body), 1280, &ctx()).is_empty(),
            "atomic {}",
            body
        );
    }
    // ICMPv6 errors and redirects behind an aligned first fragment stay
    // suppressed; informational ICMPv6 is answered.
    for (kind, expected) in [
        (1u8, Suppression::ErrorMessage),
        (137, Suppression::Redirect),
    ] {
        let mut p = v6(44, &frag_hdr(58, 0, true), 1400);
        p[48] = kind;
        assert_eq!(suppressed(&p, 1280, &ctx()), expected);
    }
    let mut p = v6(44, &frag_hdr(58, 0, true), 1400);
    p[48] = 128;
    assert!(!generated(&p, 1280, &ctx()).is_empty());
    // Noninitial fragments stay suppressed and are never read as ICMPv6.
    for (body, more) in [(1400usize, true), (1401, false)] {
        let mut p = v6(44, &frag_hdr(58, 185, more), body);
        p[48] = 128;
        assert_eq!(
            suppressed(&p, 1280, &ctx()),
            Suppression::NonInitialFragment
        );
    }
    // An unaligned nonfinal noninitial fragment gets no feedback either.
    let p = v6(44, &frag_hdr(58, 185, true), 1401);
    let (mut peer, mut shared) = limiters();
    let mut dst = vec![GUARD; 2048];
    let r = make_feedback(
        &p,
        inner(1280),
        &ctx(),
        T0,
        &mut peer,
        &mut shared,
        &mut dst,
    );
    assert!(
        !matches!(r, Ok(FeedbackOutcome::Generated { .. })),
        "{:?}",
        r
    );
    assert!(dst.iter().all(|b| *b == GUARD));
    assert_eq!(peer.tokens(), PEER_FEEDBACK_BURST);
    assert_eq!(shared.tokens(), SHARED_FEEDBACK_BURST);
}

// Generated IPv4 feedback identity (coordinator assessment of 670f961,
// finding F4). Generated feedback must be atomic (RFC 6864 section 4):
// DF=1, MF=0 and offset 0, so no two generated datagrams can ever share a
// reassembly, whatever their identification. Bytes 4..8 are decoded here
// with the RFC 791 bit positions, never through a production constant.

/// Independently decoded identification and flags of a generated packet.
#[derive(Debug, PartialEq, Eq)]
struct Ident {
    id: u16,
    reserved: bool,
    df: bool,
    mf: bool,
    offset8: u16,
}

fn ident(b: &[u8]) -> Ident {
    let flags = be16(b, 6);
    Ident {
        id: be16(b, 4),
        reserved: flags & 0x8000 != 0,
        df: flags & 0x4000 != 0,
        mf: flags & 0x2000 != 0,
        offset8: flags & 0x1fff,
    }
}

/// Atomic per RFC 6864 section 4: (DF==1) && (MF==0) && (offset==0), with
/// the reserved bit clear.
fn assert_atomic(b: &[u8], label: &str) {
    let i = ident(b);
    assert!(!i.reserved, "{}: reserved flag clear", label);
    assert!(i.df, "{}: DF set on generated feedback", label);
    assert!(!i.mf, "{}: MF clear", label);
    assert_eq!(i.offset8, 0, "{}: fragment offset zero", label);
}

/// The complete feedback expected for `original` under `cap`, serialized
/// here from the RFC 791, 792, 1191 and 1812 field positions. The
/// identification of an atomic datagram is arbitrary (RFC 6864 section
/// 4.1), so it is taken from the generated packet; every other byte, both
/// checksums included, is computed independently.
fn expected_icmp4(original: &[u8], cap: u16, id: u16) -> Vec<u8> {
    let quote = original.len().min(548);
    let total = 28 + quote;
    let mut e = vec![0u8; total];
    e[0] = 0x45;
    e[1] = 0xc0;
    e[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    e[4..6].copy_from_slice(&id.to_be_bytes());
    e[6..8].copy_from_slice(&[0x40, 0x00]);
    e[8] = 64;
    e[9] = 1;
    e[12..16].copy_from_slice(&LOCAL4);
    e[16..20].copy_from_slice(&original[12..16]);
    e[20] = 3;
    e[21] = 4;
    e[26..28].copy_from_slice(&cap.to_be_bytes());
    e[28..].copy_from_slice(&original[..quote]);
    let c = sum16(&e[20..]);
    e[22..24].copy_from_slice(&c.to_be_bytes());
    let c = sum16(&e[..20]);
    e[10..12].copy_from_slice(&c.to_be_bytes());
    e
}

/// Generate IPv4 feedback through the real admission path with the given
/// limiters, into guarded storage, and check it field by field.
fn generate4(
    original: &[u8],
    cap: u16,
    now: MonotonicMillis,
    peer: &mut FeedbackLimiter,
    shared: &mut SharedFeedbackLimiter,
) -> Vec<u8> {
    let mut dst = vec![GUARD; 2048];
    let r = make_feedback(
        original,
        inner(u32::from(cap)),
        &ctx(),
        now,
        peer,
        shared,
        &mut dst,
    );
    let len = match r {
        Ok(FeedbackOutcome::Generated {
            family: Family::Ipv4,
            len,
        }) => len,
        other => panic!("expected IPv4 feedback, got {:?}", other),
    };
    assert!(dst[len..].iter().all(|b| *b == GUARD), "tail untouched");
    dst.truncate(len);
    let f = decode_icmp4(&dst);
    assert_eq!(f.quote, &original[..original.len().min(548)]);
    assert_eq!(f.mtu, cap);
    println!(
        "generated: len={} id={} flags={:#06x} ip-checksum-ok={} icmp-checksum-ok={}",
        len,
        be16(&dst, 4),
        be16(&dst, 6),
        sum16(&dst[..20]) == 0,
        sum16(&dst[20..]) == 0
    );
    assert_atomic(&dst, "generated");
    assert_eq!(
        dst,
        expected_icmp4(original, cap, ident(&dst).id),
        "every byte but the arbitrary atomic identification"
    );
    dst
}

/// Two different oversized DF=1 originals with the same source,
/// destination and protocol, so their feedback has the same IPv4 tuple.
fn same_tuple_originals() -> (Vec<u8>, Vec<u8>) {
    let a = V4::new(1400).bytes();
    let mut b = V4::new(1400);
    b.id = 0x1234;
    b.payload[300] ^= 0x55;
    (a, b.bytes())
}

fn assert_same_tuple(a: &[u8], b: &[u8]) {
    assert_eq!(&a[12..16], &b[12..16], "same source");
    assert_eq!(&a[16..20], &b[16..20], "same destination");
    assert_eq!(a[9], b[9], "same protocol");
    assert_ne!(a, b, "different datagrams");
}

#[test]
fn ipv4_feedback_same_peer_same_tuple_is_atomic() {
    let (original_a, original_b) = same_tuple_originals();
    let (mut peer, mut shared) = limiters();
    let a = generate4(&original_a, 1280, T0, &mut peer, &mut shared);
    let b = generate4(&original_b, 1280, T0, &mut peer, &mut shared);
    assert_same_tuple(&a, &b);
    assert_eq!((a.len(), b.len()), (576, 576));
    assert_atomic(&a, "first");
    assert_atomic(&b, "second");
    assert_eq!(peer.tokens(), PEER_FEEDBACK_BURST - 2);
    assert_eq!(shared.tokens(), SHARED_FEEDBACK_BURST - 2);
    println!(
        "same peer: ids=({}, {}) flags=({:#06x}, {:#06x}) tuple equal",
        be16(&a, 4),
        be16(&b, 4),
        be16(&a, 6),
        be16(&b, 6)
    );
}

#[test]
fn ipv4_feedback_cross_peer_same_tuple_is_atomic() {
    let (original_a, original_b) = same_tuple_originals();
    let mut first = FeedbackLimiter::new();
    let mut second = FeedbackLimiter::new();
    let mut shared = SharedFeedbackLimiter::new();
    let a = generate4(&original_a, 1280, T0, &mut first, &mut shared);
    let b = generate4(&original_b, 1280, T0, &mut second, &mut shared);
    assert_same_tuple(&a, &b);
    assert_atomic(&a, "first peer");
    assert_atomic(&b, "second peer");
    assert_eq!(first.tokens(), PEER_FEEDBACK_BURST - 1);
    assert_eq!(second.tokens(), PEER_FEEDBACK_BURST - 1);
    assert_eq!(shared.tokens(), SHARED_FEEDBACK_BURST - 2);
    println!(
        "cross peer: ids=({}, {}) flags=({:#06x}, {:#06x}) tuple equal",
        be16(&a, 4),
        be16(&b, 4),
        be16(&a, 6),
        be16(&b, 6)
    );
}

/// A conforming transit hop of the given MTU (RFC 6864 section 4.3:
/// datagrams with DF=1 must not be fragmented). It forwards a datagram
/// that fits unchanged and drops one that does not; it never fragments,
/// because a generated feedback packet that it could fragment is a defect.
fn conforming_hop(packet: &[u8], mtu: usize) -> Option<Vec<u8>> {
    if packet.len() <= mtu {
        return Some(packet.to_vec());
    }
    assert!(ident(packet).df, "only DF=1 feedback may reach this hop");
    None
}

#[test]
fn ipv4_atomic_feedback_has_no_shared_reassembly() {
    // The coordinator's scenario: two same-tuple 576-byte messages.
    let (original_a, original_b) = same_tuple_originals();
    let (mut peer, mut shared) = limiters();
    let a = generate4(&original_a, 1280, T0, &mut peer, &mut shared);
    let b = generate4(&original_b, 1280, T0, &mut peer, &mut shared);
    assert_same_tuple(&a, &b);
    for (mtu, delivered) in [(296usize, false), (575, false), (576, true), (1500, true)] {
        let hop_a = conforming_hop(&a, mtu);
        let hop_b = conforming_hop(&b, mtu);
        if delivered {
            // Each arrives whole: MF=0 and offset 0 make it a complete
            // datagram that never enters reassembly, so no part of one
            // message can complete the other.
            for (sent, got) in [(&a, hop_a), (&b, hop_b)] {
                let got = got.expect("fits");
                assert_eq!(&got, sent);
                assert_atomic(&got, "delivered");
                assert_eq!(sum16(&got[20..]), 0, "intact ICMP message");
            }
        } else {
            // The documented limit: a return hop smaller than the message
            // drops it rather than fragmenting it. Nothing is mixed.
            assert!(hop_a.is_none() && hop_b.is_none(), "mtu {}", mtu);
        }
    }

    // Every feedback size and MTU-field value is atomic, with every byte
    // other than the identification independently reproduced.
    let (mut peer, mut shared) = limiters();
    for (len, cap) in [
        (69usize, 68u16),
        (100, 80),
        (548, 500),
        (549, 548),
        (1400, 1280),
        (65535, 65534),
    ] {
        let original = V4::new(len).bytes();
        let f = generate4(&original, cap, T0, &mut peer, &mut shared);
        assert_eq!(f.len(), 28 + len.min(548));
        assert!(f.len() <= 576);
        assert_atomic(&f, "size sweep");
    }
    // Informational ICMP originals and a DF=1 original that carries
    // options are answered with atomic feedback too.
    for original in [icmp4(8, 1400), icmp4(0, 1400), {
        let mut v = V4::new(1400);
        v.options = vec![0x01, 0x01, 0x01, 0x00];
        v.payload.truncate(1376);
        v.bytes()
    }] {
        let (mut peer, mut shared) = limiters();
        let f = generate4(&original, 1280, T0, &mut peer, &mut shared);
        assert_atomic(&f, "other originals");
    }
}

#[test]
fn ipv4_atomic_feedback_is_stateless_around_refusals() {
    let original = V4::new(1400).bytes();
    let six = v6(17, &[], 1460);
    let six_fresh = generated(&six, 1280, &ctx());
    let (mut peer, mut shared) = limiters();
    let first = generate4(&original, 1280, T0, &mut peer, &mut shared);
    assert_atomic(&first, "first");
    let tokens = |p: &FeedbackLimiter, s: &SharedFeedbackLimiter| (p.tokens(), s.tokens());
    assert_eq!(tokens(&peer, &shared), (9, 99));

    // Each refusal leaves storage, input and both buckets untouched.
    let refuse = |packet: &[u8],
                  storage: usize,
                  now: MonotonicMillis,
                  peer: &mut FeedbackLimiter,
                  shared: &mut SharedFeedbackLimiter|
     -> Result<FeedbackOutcome, InnerError> {
        let before = tokens(peer, shared);
        let copy = packet.to_vec();
        let mut dst = vec![GUARD; storage];
        let r = make_feedback(packet, inner(1280), &ctx(), now, peer, shared, &mut dst);
        assert!(dst.iter().all(|b| *b == GUARD), "nothing written");
        assert_eq!(packet, &copy[..]);
        assert_eq!(tokens(peer, shared), before, "nothing spent");
        r
    };

    // Short storage, then the retry.
    assert_eq!(
        refuse(&original, 575, T0, &mut peer, &mut shared),
        Err(InnerError::DestinationTooSmall { required: 576 })
    );
    // Suppressed: an ICMP error original and a noninitial fragment.
    assert_eq!(
        refuse(&icmp4(3, 1400), 2048, T0, &mut peer, &mut shared),
        Ok(FeedbackOutcome::Suppressed(Suppression::ErrorMessage))
    );
    let mut fragment = V4::new(1400);
    fragment.offset8 = 185;
    assert_eq!(
        refuse(&fragment.bytes(), 2048, T0, &mut peer, &mut shared),
        Ok(FeedbackOutcome::Suppressed(Suppression::NonInitialFragment))
    );
    // Malformed: a corrupted header checksum.
    let mut bad = original.clone();
    bad[10] ^= 0x01;
    assert_eq!(
        refuse(&bad, 2048, T0, &mut peer, &mut shared),
        Err(InnerError::Malformed(Malformed::Ipv4Checksum))
    );
    // IPv6 feedback interleaved with IPv4 is byte-identical to IPv6
    // feedback generated with fresh limiters: no IPv4 history reaches it.
    let mut dst = vec![GUARD; 2048];
    assert_eq!(
        make_feedback(
            &six,
            inner(1280),
            &ctx(),
            T0,
            &mut peer,
            &mut shared,
            &mut dst
        ),
        Ok(FeedbackOutcome::Generated {
            family: Family::Ipv6,
            len: 1280
        })
    );
    assert_eq!(&dst[..1280], &six_fresh[..]);
    assert_eq!(tokens(&peer, &shared), (8, 98));

    // The retry after all those refusals is byte-identical to the first
    // message: no identification or flag state advanced on any path.
    let retry = generate4(&original, 1280, T0, &mut peer, &mut shared);
    assert_eq!(retry, first);
    assert_eq!(tokens(&peer, &shared), (7, 97));

    // Rate limiting: exhaust the peer, then refuse at the same time and at
    // a regressing time; both refusals leave everything untouched.
    for _ in 0..7 {
        let again = generate4(&original, 1280, T0, &mut peer, &mut shared);
        assert_eq!(again, first);
    }
    assert_eq!(tokens(&peer, &shared), (0, 90));
    for now in [T0, MonotonicMillis(T0.0 - 500)] {
        assert_eq!(
            refuse(&original, 2048, now, &mut peer, &mut shared),
            Ok(FeedbackOutcome::Suppressed(Suppression::RateLimited))
        );
    }
    // One refill interval later the same message is generated again.
    let later = generate4(
        &original,
        1280,
        MonotonicMillis(T0.0 + 100),
        &mut peer,
        &mut shared,
    );
    assert_eq!(later, first);
    assert_atomic(&later, "after refill");
}
