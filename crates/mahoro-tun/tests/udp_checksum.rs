#![cfg(all(target_os = "linux", feature = "device"))]

use std::net::{IpAddr, SocketAddr};
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use mahoro_tun::device::{Bytes, Datagram, TunDevice, TunFdOptions};
use tcpip::wire::{ipv4, ipv6, protocol};
use tokio::time::timeout;

const MTU: usize = 1280;

// RFC 1071, independent of the stack's checksum implementation. For these lengths
// the two pseudo-headers differ only in their addresses and zero padding.
fn folded(src: IpAddr, dst: IpAddr, udp: &[u8]) -> u16 {
    fn words(bytes: &[u8]) -> u32 {
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&word| u32::from(u16::from_be_bytes(word)))
            .sum()
    }
    let address = |ip| match ip {
        IpAddr::V4(ip) => words(&ip.octets()),
        IpAddr::V6(ip) => words(&ip.octets()),
    };
    assert!(udp.len().is_multiple_of(2));
    let mut sum = address(src) + address(dst) + 17 + udp.len() as u32 + words(udp);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

async fn check_reply(src: &str, dst: &str, payload_len: usize, zero: bool) {
    let src: SocketAddr = src.parse().unwrap();
    let dst: SocketAddr = dst.parse().unwrap();
    let len = 8 + payload_len;
    let mut udp = vec![0x5a; len];
    udp[..2].copy_from_slice(&src.port().to_be_bytes());
    udp[2..4].copy_from_slice(&dst.port().to_be_bytes());
    udp[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    udp[6..8].fill(0);
    if zero {
        udp[len - 2..].fill(0);
        let last = !folded(src.ip(), dst.ip(), &udp);
        udp[len - 2..].copy_from_slice(&last.to_be_bytes());
    }
    let checksum = !folded(src.ip(), dst.ip(), &udp);
    assert_eq!(checksum == 0, zero);
    let expected = if zero { 0xffff } else { checksum };

    let (tun, peer) = UnixDatagram::pair().unwrap();
    let device = TunDevice::from_fd_with_options(
        tun.into(),
        MTU as u32,
        &[],
        TunFdOptions {
            allow_io_uring: false,
            health: None,
        },
    )
    .unwrap();
    peer.set_nonblocking(true).unwrap();
    let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
    let socket = device.bind_udp().unwrap();
    let udp = Bytes::from(udp);
    let reply = Datagram::new(src, dst, udp.slice(8..));
    socket.send(&[reply]).await.unwrap();

    let mut frame = [0; MTU + 1];
    let mut actual = Vec::with_capacity(len);
    let mut packet_id = None;
    let mut fragments = 0;
    loop {
        let n = timeout(Duration::from_secs(1), peer.recv(&mut frame))
            .await
            .unwrap()
            .unwrap();
        assert!(n <= MTU);
        let packet = &frame[..n];
        let (start, offset, more, id) = if src.is_ipv4() {
            let ip = ipv4::Header::parse(packet, true).unwrap();
            assert_eq!((ip.src.into(), ip.dst.into()), (src.ip(), dst.ip()));
            assert_eq!(ip.protocol, protocol::UDP);
            assert_eq!(ip.total_len, n);
            (
                ip.header_len,
                ip.fragment_offset,
                ip.more_fragments,
                u32::from(ip.id),
            )
        } else {
            let ip = ipv6::Header::parse(packet).unwrap();
            assert_eq!((ip.src.into(), ip.dst.into()), (src.ip(), dst.ip()));
            assert_eq!(ip.total_len(), n);
            let upper = ipv6::walk(packet, &ip).unwrap();
            assert_eq!(upper.protocol, protocol::UDP);
            match upper.fragment {
                Some(f) => (upper.offset, f.offset, f.more, f.id),
                None => (upper.offset, 0, false, 0),
            }
        };
        assert_eq!(*packet_id.get_or_insert(id), id);
        assert_eq!(offset, actual.len());
        actual.extend_from_slice(&packet[start..]);
        fragments += 1;
        if !more {
            break;
        }
        assert!(actual.len() < len);
    }
    assert_eq!(fragments, if payload_len >= MTU { 2 } else { 1 });
    assert_eq!(u16::from_be_bytes([actual[6], actual[7]]), expected);
    assert_eq!(folded(src.ip(), dst.ip(), &actual), 0xffff);
    assert_eq!(&actual[..6], &udp[..6]);
    assert!(actual[8..] == udp[8..]);
    device.close_checked().await.unwrap();
}

const V4: (&str, &str) = ("192.0.2.1:53", "198.51.100.2:12345");
const V6: (&str, &str) = ("[2001:db8::1]:53", "[2001:db8::2]:12345");

#[tokio::test]
async fn ipv4_computed_zero_is_transmitted_as_all_ones() {
    check_reply(V4.0, V4.1, 8, true).await;
}

#[tokio::test]
async fn ipv6_computed_zero_is_transmitted_as_all_ones() {
    check_reply(V6.0, V6.1, 8, true).await;
}

#[tokio::test]
async fn ordinary_checksums_are_preserved() {
    for (src, dst) in [V4, V6] {
        check_reply(src, dst, 8, false).await;
    }
}

#[tokio::test]
async fn fragmented_ipv4_reply_checksums_the_whole_datagram() {
    check_reply(V4.0, V4.1, MTU, true).await;
}

#[tokio::test]
async fn fragmented_ipv6_reply_checksums_the_whole_datagram() {
    check_reply(V6.0, V6.1, MTU, true).await;
}
