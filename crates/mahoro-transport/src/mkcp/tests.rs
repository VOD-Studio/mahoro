use super::*;
use bytes::Bytes;

const VECTORS: &str = include_str!("../../../../rust/app-cases/fixtures/mkcp-wire-vectors.txt");

fn fixture_header(name: &str) -> Header {
    match name.to_ascii_lowercase().as_str() {
        "srtp" => Header::Srtp(u16::MAX),
        "utp" => Header::Utp(0x3456),
        "wechat-video" => Header::Wechat(u32::MAX),
        "dtls" => Header::Dtls {
            epoch: 0x1234,
            sequence: u32::MAX,
            length: 95,
        },
        _ => Header::new(name),
    }
}

#[test]
fn matches_go_datagrams_in_both_directions() {
    for line in VECTORS.lines() {
        let columns: Vec<_> = line.split('|').collect();
        let &[name, seed, header, packet, plaintext, count] = columns.as_slice() else {
            panic!("invalid fixture: {line}");
        };
        let packet = hex::decode(packet).unwrap();
        let plaintext = hex::decode(plaintext).unwrap();
        let mut codec = PacketCodec::new(seed, header);
        codec.header = fixture_header(header);

        let segments = codec.open(&mut packet.clone());
        assert_eq!(segments.len(), count.parse::<usize>().unwrap(), "{name}");
        let mut encoded = Vec::new();
        for segment in &segments {
            segment.write(&mut encoded);
        }
        assert_eq!(encoded, plaintext, "{name}");

        if let [segment] = segments.as_slice() {
            let nonce = if seed.is_empty() {
                [0; NONCE_SIZE]
            } else {
                *packet[codec.header.len()..]
                    .first_chunk::<NONCE_SIZE>()
                    .unwrap()
            };
            assert_eq!(
                codec.seal_with_nonce(segment, nonce).unwrap(),
                packet,
                "{name}"
            );
        }
    }
}

fn sample_data() -> Segment {
    Segment {
        conversation: 0x1234,
        options: OPTION_CLOSE,
        payload: Payload::Data {
            timestamp: 0x1122_3344,
            number: 0x0405_0607,
            sending_next: 0x1234_5678,
            bytes: Bytes::from_static(&[4, 5, 6]),
        },
    }
}

#[test]
fn preserves_reference_segment_fields_and_option_bits() {
    let mut data = hex::decode("123401011122334404050607123456780003040506").unwrap();
    assert_eq!(Segment::read(&mut data.as_slice()), Some(sample_data()));

    data = hex::decode("123400800000100000000007f1f2f3f4030000000200000008ffffffff").unwrap();
    assert_eq!(
        Segment::read(&mut data.as_slice()),
        Some(Segment {
            conversation: 0x1234,
            options: 0x80,
            payload: Payload::Ack {
                receiving_window: 4096,
                receiving_next: 7,
                timestamp: 0xf1f2_f3f4,
                numbers: vec![2, 8, u32::MAX],
            },
        })
    );
}

#[test]
fn rejects_seed_mismatch_and_tampered_datagrams() {
    let segment = sample_data();
    let mut sender = PacketCodec::new("secret", "wechat-video");
    let packet = sender.seal(&segment).unwrap();
    assert_eq!(
        packet.len(),
        segment.encoded_len().unwrap() + sender.overhead()
    );
    let receiver = PacketCodec::new("secret", "wechat");
    assert_eq!(receiver.open(&mut packet.clone()), [segment]);
    assert!(
        PacketCodec::new("different", "wechat")
            .open(&mut packet.clone())
            .is_empty()
    );
    let mut altered = packet;
    *altered.last_mut().unwrap() ^= 0x80;
    assert!(receiver.open(&mut altered).is_empty());
}

#[test]
fn rejects_segments_with_unrepresentable_lengths() {
    let mut sender = PacketCodec::new("", "none");
    let mut segment = sample_data();
    let Payload::Data { bytes, .. } = &mut segment.payload else {
        unreachable!()
    };
    *bytes = Bytes::from(vec![0; usize::from(u16::MAX) + 1]);
    assert_eq!(
        sender.seal(&segment).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}
