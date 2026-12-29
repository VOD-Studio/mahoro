use super::*;
use crate::{Interface, Offload, Route, Stack};

// UDP sockets pass a single Bytes today. Send through IP directly to exercise a
// real scatter/gather payload with a 16-bit word straddling the two pieces.
fn split_frame(protocol: u8, words: &[u16], offset: u16, offload: bool) -> (Checksum, u16) {
    let stack = Stack::builder([0; 32]).build(Instant::ZERO);
    let iface = stack
        .add_interface(Interface::ip().offload(Offload {
            checksum: offload,
            ..Offload::default()
        }))
        .unwrap();
    stack
        .add_route("0.0.0.0/0".parse().unwrap(), Route::through(&iface))
        .unwrap();
    let mut packet = Egress::new("198.51.100.2".parse().unwrap(), protocol);
    for word in words {
        packet.header.extend_from_slice(&word.to_be_bytes());
    }
    // The transport header includes the IPv4 pseudo-header seed for TCP/UDP.
    // Choose a suffix that brings the full sum to 0xffff, independently of Sum.
    let mut sum = 0x1234 + words.iter().copied().map(u32::from).sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let [hi, lo] = (!(sum as u16)).to_be_bytes();
    packet.body.push(Bytes::from_static(&[0x12]));
    packet.body.push(Bytes::from(vec![0x34, hi, lo]));
    if protocol != protocol::ICMP {
        packet.checksum = Checksum::Partial { start: 0, offset };
    }
    let mut context = Context::new(&stack.inner, Instant::ZERO);
    output(&mut context, Some("192.0.2.1".parse().unwrap()), packet).unwrap();
    context.finish();
    let batch = iface.port(0).take(Instant::ZERO).unwrap();
    let frame = &batch.packets()[0];
    let at = ipv4::HEADER_LEN + usize::from(offset);
    (frame.checksum, wire::get16(frame.head, at))
}

#[test]
fn split_udp_zero_is_normalized_only_after_software_completion() {
    let udp = [53, 12345, 12, 0xec54];
    assert_eq!(
        split_frame(protocol::UDP, &udp, 6, false),
        (Checksum::Valid, 0xffff)
    );
}

#[test]
fn offload_keeps_the_udp_pseudo_header_seed() {
    let udp = [53, 12345, 12, 0xec54];
    assert_eq!(
        split_frame(protocol::UDP, &udp, 6, true),
        (
            Checksum::Partial {
                start: 20,
                offset: 6
            },
            0xec54
        )
    );
}

#[test]
fn zero_is_preserved_for_tcp_and_already_checksummed_icmp() {
    let tcp = [53, 12345, 0, 0, 0, 0, 0x5010, 4096, 0xec55, 0];
    assert_eq!(
        split_frame(protocol::TCP, &tcp, 16, false),
        (Checksum::Valid, 0)
    );
    assert_eq!(
        split_frame(protocol::ICMP, &[0, 0, 1, 1], 2, false),
        (Checksum::Valid, 0)
    );
}
