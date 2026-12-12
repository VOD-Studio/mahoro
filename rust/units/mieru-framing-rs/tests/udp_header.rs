use std::io;

use mieru_framing_rs::tcp_metadata::{DataDirection, METADATA_LEN, SegmentKind};
use mieru_framing_rs::udp_header::{DatagramMetadata, HeaderCodec};

const MINUTE: u32 = 30_000_000;
const SESSION_ID: u32 = 0x4a61c392;
const CORPUS: &str = include_str!("../go-udp-metadata.txt");

#[test]
fn ordinary_udp_metadata_matches_go() {
    let mut acknowledgements = 0;
    let mut data = 0;
    let mut controls = 0;
    for (name, header) in vectors() {
        let metadata = DatagramMetadata::decode(&header, MINUTE).unwrap();
        assert_eq!(metadata.encode(), header, "{name}");
        let direction = if name.ends_with("-client") {
            DataDirection::ClientToServer
        } else {
            DataDirection::ServerToClient
        };
        match metadata {
            DatagramMetadata::Ack(ack) => {
                assert_eq!(ack.direction, direction);
                assert_eq!(ack.session_id, SESSION_ID);
                assert_eq!(ack.sequence, 2);
                assert_eq!(ack.acknowledged_before, 2);
                assert_eq!(ack.receive_window, 4094);
                assert_eq!((ack.prefix_padding, ack.suffix_padding), (11, 13));
                acknowledgements += 1;
            }
            DatagramMetadata::Segment(segment) => {
                assert_eq!(segment.session_id, SESSION_ID);
                match segment.kind {
                    SegmentKind::Session { .. } => {
                        assert_eq!(segment.payload_len, 0);
                        controls += 1;
                    }
                    SegmentKind::Data {
                        direction: received,
                        fragment,
                        ..
                    } => {
                        assert_eq!(received, direction);
                        let (expected_fragment, expected_length) = match direction {
                            DataDirection::ClientToServer => (1, 1000),
                            DataDirection::ServerToClient => (0, 13),
                        };
                        assert_eq!(fragment, expected_fragment);
                        assert_eq!(segment.payload_len, expected_length);
                        data += 1;
                    }
                }
            }
        }
    }
    assert_eq!((controls, acknowledgements, data), (4, 2, 2));
}

#[test]
fn authenticates_each_empty_datagram_with_a_distinct_nonce() {
    let codec = HeaderCodec::new("loopback-user", b"fixture-password", MINUTE).unwrap();
    for (_, header) in vectors() {
        let metadata = DatagramMetadata::decode(&header, MINUTE).unwrap();
        let (prefix, suffix) = match metadata {
            DatagramMetadata::Segment(segment) => {
                if segment.payload_len != 0 {
                    assert_eq!(
                        codec.encode(metadata, b"", b"").unwrap_err().kind(),
                        io::ErrorKind::Unsupported
                    );
                    continue;
                }
                (segment.prefix_padding(), segment.suffix_padding)
            }
            DatagramMetadata::Ack(ack) => (ack.prefix_padding, ack.suffix_padding),
        };
        let prefix = vec![b'p'; usize::from(prefix)];
        let suffix = vec![b's'; usize::from(suffix)];
        let wire = codec.encode(metadata, &prefix, &suffix).unwrap();
        let fresh_wire = codec.encode(metadata, &prefix, &suffix).unwrap();
        assert_eq!(wire.len(), 24 + 32 + 16 + prefix.len() + suffix.len());
        let decoded = codec.decode(&wire, MINUTE).unwrap();
        let fresh_decoded = codec.decode(&fresh_wire, MINUTE).unwrap();
        assert_eq!(decoded.metadata, metadata);
        assert_eq!(fresh_decoded.metadata, metadata);
        assert_eq!(decoded.prefix_padding, prefix);
        assert_eq!(decoded.suffix_padding, suffix);
        assert_eq!(decoded.replay_prefix, wire[..16]);
        assert_ne!(decoded.replay_prefix, fresh_decoded.replay_prefix);
    }
}

fn vectors() -> impl Iterator<Item = (&'static str, [u8; METADATA_LEN])> {
    CORPUS.lines().map(|line| {
        let (name, hex) = line.split_once(' ').unwrap();
        assert_eq!(hex.len(), METADATA_LEN * 2);
        let header = std::array::from_fn(|index| {
            u8::from_str_radix(&hex[2 * index..2 * index + 2], 16).unwrap()
        });
        (name, header)
    })
}
