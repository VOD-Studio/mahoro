use openvpn_framing_rs::{ControlOpcode, ControlPacket, append_tcp_packet, decode_tcp_packet};

const GO_WIRE: &str = include_str!("go-wire.tsv");

fn hex(encoded: &str) -> Vec<u8> {
    assert!(encoded.len().is_multiple_of(2));
    (0..encoded.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&encoded[index..index + 2], 16).unwrap())
        .collect()
}

#[test]
fn control_and_tcp_packet_bytes_match_pinned_go() {
    let mut packets = Vec::new();
    let mut stream = Vec::new();
    for line in GO_WIRE.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let [
            name,
            opcode,
            key,
            local,
            acks,
            remote,
            id,
            payload,
            plain,
            framed,
        ] = fields.as_slice()
        else {
            panic!("incorrect fixture fields: {line}");
        };
        let body = hex(payload);
        let plain = hex(plain);
        let framed = hex(framed);
        let expected = ControlPacket {
            opcode: ControlOpcode::try_from(opcode.parse::<u8>().unwrap()).unwrap(),
            key_id: key.parse().unwrap(),
            local_session: hex(local).try_into().unwrap(),
            ack_ids: acks
                .split_terminator(',')
                .map(|id| id.parse().unwrap())
                .collect(),
            ack_remote_session: hex(remote).try_into().unwrap(),
            message_id: id.parse().unwrap(),
            payload: &body,
        };
        assert_eq!(ControlPacket::decode(&plain).unwrap(), expected, "{name}");
        let mut encoded = Vec::new();
        expected.append(&mut encoded).unwrap();
        assert_eq!(encoded, plain, "{name}");
        let offset = stream.len();
        append_tcp_packet(&mut stream, &encoded).unwrap();
        assert_eq!(stream[offset..], framed, "{name}");
        assert!((0..framed.len()).all(|n| decode_tcp_packet(&framed[..n]).unwrap().is_none()));
        packets.push(plain);
    }
    assert_eq!(packets.len(), 10);
    let mut remaining = stream.as_slice();
    for expected in packets {
        let packet = decode_tcp_packet(remaining).unwrap().unwrap();
        assert_eq!(packet.payload, expected);
        remaining = packet.remaining;
    }
    assert!(remaining.is_empty());
}

#[test]
fn tcp_accepts_a_full_length_packet() {
    let mut stream = Vec::new();
    let payload = vec![0xa9; usize::from(u16::MAX)];
    append_tcp_packet(&mut stream, &payload).unwrap();
    assert_eq!(&stream[..2], &[0xff, 0xff]);
    let packet = decode_tcp_packet(&stream).unwrap().unwrap();
    assert_eq!(packet.payload, payload);
    assert!(packet.remaining.is_empty());
}
