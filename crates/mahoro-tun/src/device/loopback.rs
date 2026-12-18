use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use tcpip::buffer::Pool;
use tcpip::drive::{Read, Write};
use tcpip::wire::{ipv4, ipv6, protocol, tcp};
use tcpip::{Clock, Data, Port, Received, Transmit};
use xtun::checksum::{pseudo_v4, pseudo_v6};
use xtun::{Checksum, OwnedFrame, Reader, Writer};

// One device batch contains up to 64 frames. The driver can poll eight batches per round.
pub(super) const MAX_PENDING: usize = 512;

pub(super) async fn drive(
    port: Port,
    reader: Reader,
    writer: Writer,
    addresses: Arc<[IpAddr]>,
) -> io::Result<()> {
    let pending = Arc::new(Mutex::new(Vec::new()));
    tcpip::drive(
        port,
        LoopbackReader {
            reader,
            addresses,
            pending: pending.clone(),
        },
        LoopbackWriter { writer, pending },
    )
    .await
}

struct LoopbackReader {
    reader: Reader,
    addresses: Arc<[IpAddr]>,
    pending: Arc<Mutex<Vec<OwnedFrame>>>,
}

impl Read for LoopbackReader {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        port: &Port,
        clock: &Clock,
    ) -> Poll<io::Result<usize>> {
        let mut batch = ready!(self.reader.poll_recv(cx))?;
        let count = batch.len();
        let mut pending = self.pending.lock().expect("TUN loopback frames");
        let frames = batch.frames().filter_map(|mut frame| {
            let (checksum, gso) = (frame.checksum(), frame.gso());
            if reflect_tcp(frame.data_mut(), &self.addresses, checksum) {
                if pending.len() < MAX_PENDING {
                    pending.push(frame.into_owned());
                }
                return None;
            }
            let data = match frame.block_len() {
                Some(memory) if !Pool::worth_copying(frame.data().len(), memory) => Data::Owned {
                    bytes: frame.into_owned().into(),
                    memory,
                },
                _ => Data::Borrowed(frame.into_data()),
            };
            Some(Received {
                data,
                checksum,
                gso,
            })
        });
        port.input(clock.now(), frames);
        Poll::Ready(Ok(count))
    }
}

struct LoopbackWriter {
    writer: Writer,
    pending: Arc<Mutex<Vec<OwnedFrame>>>,
}

impl Write for LoopbackWriter {
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut pending = self.pending.lock().expect("TUN loopback frames");
        if !pending.is_empty() {
            let frames: Vec<_> = pending.iter().map(OwnedFrame::packet).collect();
            ready!(self.writer.poll_send(cx, &frames))?;
            pending.clear();
        }
        self.writer.poll_writable(cx)
    }

    fn write(&mut self, packets: &[Transmit<'_>]) -> io::Result<()> {
        self.writer.try_send_pieces(packets)
    }
}

/// Swaps the IP addresses of matching TCP traffic. Address order contributes the same sum
/// to the IPv4 header and TCP pseudo-header checksums, including with partial checksums.
pub(super) fn reflect_tcp(packet: &mut [u8], addresses: &[IpAddr], checksum: Checksum) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            let Ok(ip) = ipv4::Header::parse(packet, true) else {
                return false;
            };
            if ip.protocol != protocol::TCP || !addresses.contains(&IpAddr::V4(ip.dst)) {
                return false;
            }
            if !ip.is_fragment() {
                let segment = &packet[ip.header_len..ip.total_len];
                if tcp::Header::parse(segment).is_err()
                    || (checksum == Checksum::Unverified
                        && pseudo_v4(
                            &ip.src.octets(),
                            &ip.dst.octets(),
                            protocol::TCP,
                            segment.len() as u16,
                        )
                        .bytes(segment)
                        .fold()
                            != u16::MAX)
                {
                    return false;
                }
            }
            let (source, destination) = packet[12..20].split_at_mut(4);
            source.swap_with_slice(destination);
            true
        }
        Some(6) => {
            let Ok(ip) = ipv6::Header::parse(packet) else {
                return false;
            };
            if !addresses.contains(&IpAddr::V6(ip.dst)) {
                return false;
            }
            let Ok(upper) = ipv6::walk(packet, &ip) else {
                return false;
            };
            if upper.protocol != protocol::TCP {
                return false;
            }
            if upper
                .fragment
                .is_none_or(|frag| frag.offset == 0 && !frag.more)
            {
                let segment = &packet[upper.offset..ip.total_len()];
                if tcp::Header::parse(segment).is_err()
                    || (checksum == Checksum::Unverified
                        && pseudo_v6(
                            &ip.src.octets(),
                            &ip.dst.octets(),
                            protocol::TCP,
                            segment.len() as u32,
                        )
                        .bytes(segment)
                        .fold()
                            != u16::MAX)
                {
                    return false;
                }
            }
            let (source, destination) = packet[8..40].split_at_mut(16);
            source.swap_with_slice(destination);
            true
        }
        _ => false,
    }
}
