use std::collections::{HashMap, hash_map::Entry};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn_jls::{Connection, RecvStream, SendStream};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinHandle;

use crate::socks5::SocksAddr;

use super::Session;
use super::client::wire_len;

const HEADER_SIZE: usize = 14;
const QUEUE_SIZE: usize = 1024;
const MAX_PAYLOAD: usize = u16::MAX as usize;

type Packet = (Bytes, SocksAddr);

#[derive(Default)]
pub(super) struct Datagrams {
    routes: Mutex<HashMap<u32, Route>>,
    fragments: AsyncMutex<()>,
}

struct Route {
    incoming: mpsc::Sender<Packet>,
    partial: Option<Assembly>,
}

impl Datagrams {
    pub(super) fn new(connection: &Connection) -> Arc<Self> {
        let state = Arc::new(Self::default());
        tokio::spawn(state.clone().receive(connection.clone()));
        state
    }

    async fn receive(self: Arc<Self>, connection: Connection) {
        while let Ok(packet) = connection.read_datagram().await {
            let Some((id, fragment)) = Fragment::decode(packet) else {
                continue;
            };
            let mut routes = self.routes.lock().expect("Hysteria UDP routes");
            if let Some(route) = routes.get_mut(&id)
                && let Some(packet) = reassemble(&mut route.partial, fragment)
            {
                let _ = route.incoming.try_send(packet);
            }
        }
        self.routes.lock().expect("Hysteria UDP routes").clear();
    }

    pub(super) fn register(
        self: &Arc<Self>,
        session: &Arc<Session>,
        id: u32,
        mut send: SendStream,
        mut receive: RecvStream,
    ) -> io::Result<Association> {
        let (sender, incoming) = mpsc::channel(QUEUE_SIZE);
        let mut routes = self.routes.lock().expect("Hysteria UDP routes");
        let Entry::Vacant(slot) = routes.entry(id) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Hysteria peer reused an active UDP session ID",
            ));
        };
        slot.insert(Route {
            incoming: sender,
            partial: None,
        });
        drop(routes);

        let registration = Registration {
            datagrams: self.clone(),
            id,
            open: Arc::new(AtomicBool::new(true)),
        };
        let task_registration = registration.clone();
        let hold = tokio::spawn(async move {
            let _registration = task_registration;
            let mut buffer = [0; 1024];
            while let Ok(Some(_)) = receive.read(&mut buffer).await {}
            let _ = send.finish();
        });
        Ok(Association {
            session: session.clone(),
            registration,
            hold,
            incoming: AsyncMutex::new(incoming),
        })
    }
}

#[derive(Clone)]
struct Registration {
    datagrams: Arc<Datagrams>,
    id: u32,
    open: Arc<AtomicBool>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut routes = self.datagrams.routes.lock().expect("Hysteria UDP routes");
        if self.open.swap(false, Ordering::AcqRel) {
            routes.remove(&self.id);
        }
    }
}

/// A datagram association held open by a bidirectional Hysteria request stream.
pub struct Association {
    session: Arc<Session>,
    registration: Registration,
    hold: JoinHandle<()>,
    incoming: AsyncMutex<mpsc::Receiver<Packet>>,
}

impl Association {
    pub async fn send_to(&self, payload: &[u8], host: &str, port: u16) -> io::Result<usize> {
        if !self.registration.open.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        wire_len(payload.len(), "UDP payload")?;
        let destination = Destination {
            host,
            host_len: wire_len(host.len(), "UDP host")?,
            port,
        };
        let connection = &self.session.connection;
        let available = connection.max_datagram_size().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "Hysteria QUIC DATAGRAM unavailable",
            )
        })?;
        let capacity = available
            .checked_sub(destination.header_size())
            .ok_or_else(datagram_too_small)?;
        let id = self.registration.id;
        if payload.len() <= capacity {
            connection
                .send_datagram_wait(destination.encode(id, 0, 0, 1, payload))
                .await
                .map_err(io::Error::other)?;
        } else {
            if capacity == 0 {
                return Err(datagram_too_small());
            }
            let count = u8::try_from(payload.len().div_ceil(capacity)).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Hysteria UDP payload requires more than 255 fragments",
                )
            })?;
            // The peer assembles one fragmented datagram at a time.
            let _guard = self.registration.datagrams.fragments.lock().await;
            if !self.registration.open.load(Ordering::Acquire) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let message = rand::random_range(1..=u16::MAX);
            for (index, piece) in (0..count).zip(payload.chunks(capacity)) {
                connection
                    .send_datagram_wait(destination.encode(id, message, index, count, piece))
                    .await
                    .map_err(io::Error::other)?;
            }
        }
        Ok(payload.len())
    }

    pub async fn recv_from(&self) -> io::Result<(Bytes, SocksAddr)> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.hold.abort();
    }
}

fn datagram_too_small() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Hysteria UDP header exceeds the QUIC datagram limit",
    )
}

struct Destination<'a> {
    host: &'a str,
    host_len: u16,
    port: u16,
}

impl Destination<'_> {
    fn header_size(&self) -> usize {
        HEADER_SIZE + usize::from(self.host_len)
    }

    fn encode(&self, session: u32, message: u16, index: u8, count: u8, data: &[u8]) -> Bytes {
        let mut packet = BytesMut::with_capacity(self.header_size() + data.len());
        packet.put_u32(session);
        packet.put_u16(self.host_len);
        packet.put_slice(self.host.as_bytes());
        packet.put_u16(self.port);
        packet.put_u16(message);
        packet.put_u8(index);
        packet.put_u8(count);
        packet.put_u16(data.len() as u16);
        packet.put_slice(data);
        packet.freeze()
    }
}

struct Fragment {
    address: SocksAddr,
    message: u16,
    index: u8,
    count: u8,
    data: Bytes,
}

impl Fragment {
    fn decode(mut packet: Bytes) -> Option<(u32, Self)> {
        if packet.len() < HEADER_SIZE {
            return None;
        }
        let session = packet.get_u32();
        let host_len = usize::from(packet.get_u16());
        if packet.len() < host_len + HEADER_SIZE - 6 {
            return None;
        }
        let host = packet.split_to(host_len);
        let address =
            SocksAddr::parse_host_port(std::str::from_utf8(&host).ok()?, packet.get_u16());
        let message = packet.get_u16();
        let index = packet.get_u8();
        let count = packet.get_u8();
        let len = usize::from(packet.get_u16());
        if packet.len() != len {
            return None;
        }
        Some((
            session,
            Self {
                address,
                message,
                index,
                count,
                data: packet,
            },
        ))
    }
}

struct Assembly {
    address: SocksAddr,
    message: u16,
    pieces: Vec<Option<Bytes>>,
    missing: usize,
    bytes: usize,
}

fn reassemble(partial: &mut Option<Assembly>, fragment: Fragment) -> Option<Packet> {
    if fragment.count <= 1 {
        return Some((fragment.data, fragment.address));
    }
    if fragment.message == 0 || fragment.index >= fragment.count {
        return None;
    }
    let count = usize::from(fragment.count);
    if partial
        .as_ref()
        .is_none_or(|pending| pending.message != fragment.message)
    {
        *partial = Some(Assembly {
            address: fragment.address.clone(),
            message: fragment.message,
            pieces: vec![None; count],
            missing: count,
            bytes: 0,
        });
    }
    let pending = partial.as_mut()?;
    if pending.pieces.len() != count || pending.address != fragment.address {
        return None;
    }
    let piece = &mut pending.pieces[usize::from(fragment.index)];
    if piece.is_some() {
        return None;
    }
    pending.bytes += fragment.data.len();
    if pending.bytes > MAX_PAYLOAD {
        *partial = None;
        return None;
    }
    *piece = Some(fragment.data);
    pending.missing -= 1;
    if pending.missing != 0 {
        return None;
    }
    let pending = partial.take()?;
    let mut data = BytesMut::with_capacity(pending.bytes);
    for piece in pending.pieces.into_iter().flatten() {
        data.extend_from_slice(&piece);
    }
    Some((data.freeze(), pending.address))
}

#[cfg(test)]
mod tests;
