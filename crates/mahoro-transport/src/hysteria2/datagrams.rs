use std::collections::HashMap;
use std::io;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use lru::LruCache;
use quinn_jls::{Connection, SendDatagramError, VarInt};
use quinn_proto_jls::coding::Codec;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::Instant;

use crate::socks5::SocksAddr;

use super::Session;

const MAX_PACKET: usize = 4096;
const MAX_ADDRESS: usize = 2048;
const HEADER_LEN: usize = 8;
const DEFAULT_UDP_MTU: usize = 1197;
const FRAGMENT_LIFETIME: Duration = Duration::from_secs(10);
const MAX_PARTIAL_PACKETS: NonZeroUsize = NonZeroUsize::new(64).unwrap();

type Packet = (Bytes, SocksAddr);

pub(super) struct Datagrams {
    routes: Mutex<Option<Routes>>,
}

#[derive(Default)]
struct Routes {
    next: u32,
    active: HashMap<u32, Route>,
}

struct Route {
    incoming: mpsc::Sender<Packet>,
    partial: LruCache<u16, Assembly>,
}

impl Datagrams {
    pub(super) fn new(connection: &Connection) -> Arc<Self> {
        let state = Arc::new(Self {
            routes: Mutex::new(Some(Routes::default())),
        });
        tokio::spawn(state.clone().receive(connection.clone()));
        state
    }

    pub(super) fn register(
        self: &Arc<Self>,
        session: &Arc<Session>,
        udp_mtu: usize,
    ) -> io::Result<Association> {
        let mut routes = self.routes.lock().expect("Hysteria 2 UDP routes");
        let routes = routes.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        while routes.active.contains_key(&routes.next) {
            routes.next = routes.next.wrapping_add(1);
        }
        let id = routes.next;
        routes.next = id.wrapping_add(1);

        let (sender, incoming) = mpsc::channel(64);
        routes.active.insert(
            id,
            Route {
                incoming: sender,
                partial: LruCache::new(MAX_PARTIAL_PACKETS),
            },
        );
        Ok(Association {
            id,
            udp_mtu: NonZeroUsize::new(udp_mtu).map_or(DEFAULT_UDP_MTU, NonZeroUsize::get),
            next_packet: AtomicU32::new(0),
            incoming: AsyncMutex::new(incoming),
            datagrams: self.clone(),
            session: session.clone(),
        })
    }

    async fn receive(self: Arc<Self>, connection: Connection) {
        while let Ok(packet) = connection.read_datagram().await {
            let Some((id, fragment)) = Fragment::decode(packet) else {
                connection.close(0u32.into(), b"");
                break;
            };
            let mut routes = self.routes.lock().expect("Hysteria 2 UDP routes");
            if let Some(route) = routes
                .as_mut()
                .and_then(|routes| routes.active.get_mut(&id))
                && let Some(packet) = route.reassemble(fragment)
            {
                let _ = route.incoming.try_send(packet);
            }
        }
        *self.routes.lock().expect("Hysteria 2 UDP routes") = None;
    }
}

/// A Hysteria 2 UDP association multiplexed over the authenticated connection.
pub struct Association {
    id: u32,
    udp_mtu: usize,
    next_packet: AtomicU32,
    incoming: AsyncMutex<mpsc::Receiver<Packet>>,
    datagrams: Arc<Datagrams>,
    session: Arc<Session>,
}

impl Association {
    pub async fn send_to(&self, payload: &[u8], destination: &SocksAddr) -> io::Result<usize> {
        let address = destination.to_string();
        if address.len() > MAX_ADDRESS || payload.len() > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria 2 UDP address or payload exceeds the protocol limit",
            ));
        }

        let mut header = Vec::with_capacity(HEADER_LEN + VarInt::MAX_SIZE + address.len());
        header.put_u32(self.id);
        header.put_u16(0);
        header.put_u8(0);
        header.put_u8(1);
        VarInt::from_u32(address.len() as u32).encode(&mut header);
        header.put_slice(address.as_bytes());

        let mut limit = self.datagram_limit()?;
        loop {
            let capacity = limit
                .checked_sub(header.len())
                .filter(|capacity| *capacity != 0 || payload.is_empty())
                .ok_or_else(datagram_too_small)?;
            let count = u8::try_from(payload.len().div_ceil(capacity.max(1)).max(1))
                .map_err(|_| datagram_too_small())?;
            match self
                .send_fragments(&mut header, payload, capacity, count)
                .await
            {
                Ok(()) => return Ok(payload.len()),
                Err(SendDatagramError::TooLarge) => {
                    let current = self.datagram_limit()?;
                    if current >= limit {
                        return Err(datagram_too_small());
                    }
                    limit = current;
                }
                Err(error) => return Err(io::Error::other(error)),
            }
        }
    }

    fn datagram_limit(&self) -> io::Result<usize> {
        self.session
            .connection
            .max_datagram_size()
            .map(|available| available.min(self.udp_mtu))
            .ok_or(io::ErrorKind::BrokenPipe.into())
    }

    async fn send_fragments(
        &self,
        header: &mut [u8],
        payload: &[u8],
        capacity: usize,
        count: u8,
    ) -> Result<(), SendDatagramError> {
        let packet_id = self
            .next_packet
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        header[4..6].copy_from_slice(&((packet_id % u32::from(u16::MAX)) as u16).to_be_bytes());
        header[7] = count;

        for index in 0..count {
            let start = usize::from(index) * capacity;
            let end = (start + capacity).min(payload.len());
            let mut wire = BytesMut::with_capacity(header.len() + end - start);
            header[6] = index;
            wire.put_slice(header);
            wire.put_slice(&payload[start..end]);
            self.session
                .connection
                .send_datagram_wait(wire.freeze())
                .await?;
        }
        Ok(())
    }

    pub async fn recv_from(&self) -> io::Result<(Bytes, SocksAddr)> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or(io::ErrorKind::BrokenPipe.into())
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        if let Some(routes) = self
            .datagrams
            .routes
            .lock()
            .expect("Hysteria 2 UDP routes")
            .as_mut()
        {
            routes.active.remove(&self.id);
        }
    }
}

fn datagram_too_small() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Hysteria 2 UDP packet does not fit in 255 fragments",
    )
}

struct Fragment {
    address: SocksAddr,
    packet_id: u16,
    index: u8,
    count: u8,
    data: Bytes,
}

impl Fragment {
    fn decode(mut packet: Bytes) -> Option<(u32, Self)> {
        if packet.remaining() < HEADER_LEN {
            return None;
        }
        let association = packet.get_u32();
        let packet_id = packet.get_u16();
        let index = packet.get_u8();
        let count = packet.get_u8();
        let len = usize::try_from(VarInt::decode(&mut packet).ok()?.into_inner()).ok()?;
        if len > MAX_ADDRESS || len > packet.remaining() {
            return None;
        }
        let target = packet.split_to(len);
        let (host, port) = std::str::from_utf8(&target).ok()?.rsplit_once(':')?;
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let address = SocksAddr::parse_host_port(host, port.parse().ok()?);
        Some((
            association,
            Self {
                address,
                packet_id,
                index,
                count,
                data: packet,
            },
        ))
    }
}

struct Assembly {
    pieces: Vec<Option<Bytes>>,
    address: Option<SocksAddr>,
    len: usize,
    missing: usize,
    updated: Instant,
}

impl Assembly {
    fn new(count: usize, now: Instant) -> Self {
        Self {
            pieces: vec![None; count],
            address: None,
            len: 0,
            missing: count,
            updated: now,
        }
    }
}

impl Route {
    fn reassemble(&mut self, fragment: Fragment) -> Option<Packet> {
        if fragment.data.len() > MAX_PACKET {
            return None;
        }
        if fragment.count <= 1 {
            return Some((fragment.data, fragment.address));
        }
        if fragment.index >= fragment.count {
            return None;
        }

        let now = Instant::now();
        let id = fragment.packet_id;
        let count = usize::from(fragment.count);
        let pending = self
            .partial
            .get_or_insert_mut(id, || Assembly::new(count, now));
        if pending.pieces.len() != count || now - pending.updated >= FRAGMENT_LIFETIME {
            *pending = Assembly::new(count, now);
        }
        pending.updated = now;
        let index = usize::from(fragment.index);
        let piece = &mut pending.pieces[index];
        if piece.is_some() {
            return None;
        }
        pending.len += fragment.data.len();
        if pending.len > MAX_PACKET {
            self.partial.pop(&id);
            return None;
        }
        if index == 0 {
            pending.address = Some(fragment.address);
        }
        *piece = Some(fragment.data);
        pending.missing -= 1;
        if pending.missing > 0 {
            return None;
        }

        let pending = self.partial.pop(&id)?;
        if pending.len == 0 {
            return None;
        }
        let mut payload = BytesMut::with_capacity(pending.len);
        for piece in pending.pieces.into_iter().flatten() {
            payload.put_slice(&piece);
        }
        Some((payload.freeze(), pending.address?))
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::timeout;

    use crate::hysteria::test_peer::GoPeer;

    use super::*;

    #[test]
    fn reassembles_interleaved_packet_ids_with_out_of_order_and_duplicate_fragments() {
        let mut route = Route {
            incoming: mpsc::channel(1).0,
            partial: LruCache::new(MAX_PARTIAL_PACKETS),
        };
        let target = SocksAddr::parse_host_port("example.test", 53);
        let fragment = |packet_id, index, data| Fragment {
            address: target.clone(),
            packet_id,
            index,
            count: 2,
            data: Bytes::from_static(data),
        };

        assert!(route.reassemble(fragment(0, 1, b"two")).is_none());
        assert!(route.reassemble(fragment(1, 0, b"red")).is_none());
        assert!(route.reassemble(fragment(0, 1, b"duplicate")).is_none());
        assert_eq!(
            route.reassemble(fragment(1, 1, b"blue")),
            Some((Bytes::from_static(b"redblue"), target.clone()))
        );
        assert_eq!(
            route.reassemble(fragment(0, 0, b"one")),
            Some((Bytes::from_static(b"onetwo"), target))
        );
    }

    #[tokio::test]
    #[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
    async fn udp_associations_exchange_with_pinned_hysteria2_service() {
        for (bind, mode) in [("127.0.0.1:0", "plain"), ("[::1]:0", "salamander")] {
            let peer = GoPeer::start(bind, mode, "hysteria2");
            timeout(Duration::from_secs(8), async {
                let (endpoint, connection) = peer.connect(bind, mode).await;
                let session =
                    Session::authenticate(endpoint, connection, "fixture-password", 112_000_000)
                        .await
                        .unwrap();
                let domain = "a".repeat(63) + ".example.test";
                let dns = SocksAddr::parse_host_port(&domain, 53);
                let ipv6 = SocksAddr::parse_host_port("2001:db8::2", 1234);
                let first = session.associate(600).unwrap();
                let second = session.associate(0).unwrap();
                let one = vec![0xa6; MAX_PACKET];
                let two = vec![0xcf; MAX_PACKET - 13];

                tokio::try_join!(first.send_to(&one, &dns), second.send_to(&two, &ipv6)).unwrap();
                assert_eq!(
                    first.recv_from().await.unwrap(),
                    (Bytes::from(one), dns.clone())
                );
                assert_eq!(
                    second.recv_from().await.unwrap(),
                    (Bytes::from(two), ipv6.clone())
                );
                assert_eq!(first.send_to(&[], &ipv6).await.unwrap(), 0);
                assert_eq!(first.recv_from().await.unwrap(), (Bytes::new(), ipv6));

                let error = first.send_to(&[0; MAX_PACKET + 1], &dns).await.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                drop(first);
                let next = session.associate(0).unwrap();
                assert_eq!(next.send_to(b"new-association", &dns).await.unwrap(), 15);
                assert_eq!(
                    next.recv_from().await.unwrap(),
                    (Bytes::from_static(b"new-association"), dns)
                );

                session.connection.close(0u32.into(), b"");
                let error = second.recv_from().await.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
                assert!(session.associate(0).is_err());
                eprintln!("{bind}: Hysteria 2 {mode} UDP association and fragmentation passed");
            })
            .await
            .unwrap();
        }
    }
}
