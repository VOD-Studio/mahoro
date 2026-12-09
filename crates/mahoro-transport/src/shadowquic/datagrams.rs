use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::{Buf as _, BufMut as _, Bytes, BytesMut};
use quinn_jls::{Connection, RecvStream, SendStream};
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc, oneshot};

use crate::socks5::SocksAddr;

use super::Session;

const ASSOCIATION_QUEUE: usize = 128;
const PENDING_PER_CONTEXT: usize = 32;

type Packet = (Bytes, SocksAddr);

pub(super) struct Datagrams {
    send_ids: Mutex<SendIds>,
    routes: Mutex<HashMap<u16, ReceiveSlot>>,
    routes_changed: Notify,
}

#[derive(Default)]
struct SendIds {
    next: u16,
    active: HashSet<u16>,
}

#[derive(Default)]
struct ReceiveSlot {
    recipient: Option<Recipient>,
    pending: Vec<Bytes>,
}

#[derive(Clone)]
struct Recipient {
    sender: mpsc::Sender<Packet>,
    address: SocksAddr,
}

impl Recipient {
    fn deliver(&self, payload: Bytes) {
        let _ = self.sender.try_send((payload, self.address.clone()));
    }
}

impl Datagrams {
    pub(super) fn new(connection: &Connection) -> Arc<Self> {
        let state = Arc::new(Self {
            send_ids: Mutex::default(),
            routes: Mutex::default(),
            routes_changed: Notify::new(),
        });
        tokio::spawn(state.clone().receive_datagrams(connection.clone()));
        tokio::spawn(state.clone().accept_packet_streams(connection.clone()));
        state
    }

    fn allocate(self: &Arc<Self>) -> io::Result<SendId> {
        let mut ids = self.send_ids.lock().expect("ShadowQUIC send ID lock");
        let start = ids.next;
        loop {
            let id = ids.next;
            ids.next = id.wrapping_add(1);
            if ids.active.insert(id) {
                return Ok(SendId {
                    id,
                    state: self.clone(),
                });
            }
            if ids.next == start {
                return Err(io::Error::other("shadowquic: too many udp contexts"));
            }
        }
    }

    async fn receive_datagrams(self: Arc<Self>, connection: Connection) {
        while let Ok(mut packet) = connection.read_datagram().await {
            if packet.len() < 2 {
                continue;
            }
            let id = packet.get_u16();
            let mut routes = self.routes.lock().expect("ShadowQUIC route lock");
            let slot = routes.entry(id).or_default();
            if let Some(recipient) = &slot.recipient {
                recipient.deliver(packet);
            } else if slot.pending.len() < PENDING_PER_CONTEXT {
                // An unreliable datagram can arrive before its reliable control frame.
                slot.pending.push(packet);
            }
        }
    }

    async fn accept_packet_streams(self: Arc<Self>, connection: Connection) {
        while let Ok(stream) = connection.accept_uni().await {
            tokio::spawn(
                self.clone()
                    .receive_packet_stream(connection.clone(), stream),
            );
        }
    }

    async fn receive_packet_stream(
        self: Arc<Self>,
        connection: Connection,
        mut stream: RecvStream,
    ) {
        let Ok(id) = stream.read_u16().await else {
            return;
        };
        let recipient = loop {
            let update = self.routes_changed.notified();
            let recipient = self
                .routes
                .lock()
                .expect("ShadowQUIC route lock")
                .get(&id)
                .and_then(|slot| slot.recipient.clone());
            if let Some(recipient) = recipient {
                break recipient;
            }
            tokio::select! {
                () = update => {},
                _ = connection.closed() => return,
            }
        };
        while let Ok(length) = stream.read_u16().await {
            let mut payload = vec![0; usize::from(length)];
            if stream.read_exact(&mut payload).await.is_err() {
                break;
            }
            recipient.deliver(Bytes::from(payload));
        }
    }
}

struct SendId {
    id: u16,
    state: Arc<Datagrams>,
}

impl Drop for SendId {
    fn drop(&mut self) {
        self.state
            .send_ids
            .lock()
            .expect("ShadowQUIC send ID lock")
            .active
            .remove(&self.id);
    }
}

struct ReceiveRoutes {
    state: Arc<Datagrams>,
    sender: mpsc::Sender<Packet>,
    ids: HashSet<u16>,
}

impl ReceiveRoutes {
    async fn read_control(mut self, mut control: RecvStream) -> io::Result<()> {
        loop {
            let address = SocksAddr::read_async(&mut control).await?;
            let id = control.read_u16().await?;
            self.ids.insert(id);
            let recipient = Recipient {
                sender: self.sender.clone(),
                address,
            };
            let mut routes = self.state.routes.lock().expect("ShadowQUIC route lock");
            let slot = routes.entry(id).or_default();
            for payload in slot.pending.drain(..) {
                recipient.deliver(payload);
            }
            slot.recipient = Some(recipient);
            self.state.routes_changed.notify_waiters();
        }
    }
}

impl Drop for ReceiveRoutes {
    fn drop(&mut self) {
        let mut routes = self.state.routes.lock().expect("ShadowQUIC route lock");
        for id in &self.ids {
            if routes
                .get(id)
                .and_then(|slot| slot.recipient.as_ref())
                .is_some_and(|recipient| recipient.sender.same_channel(&self.sender))
            {
                routes.remove(id);
            }
        }
    }
}

/// One UDP association on the multiplexed connection, using DATAGRAM or unidirectional streams.
pub struct Association {
    requests: mpsc::Sender<SendRequest>,
    incoming: AsyncMutex<mpsc::Receiver<Packet>>,
}

struct SendRequest {
    target: SocketAddr,
    payload: Bytes,
    complete: oneshot::Sender<io::Result<()>>,
}

struct SendRoute {
    id: SendId,
    stream: Option<SendStream>,
}

impl Association {
    pub(super) fn new(
        session: &Arc<Session>,
        send: SendStream,
        receive: RecvStream,
        over_stream: bool,
    ) -> Self {
        let (requests, outgoing) = mpsc::channel(ASSOCIATION_QUEUE);
        let (sender, incoming) = mpsc::channel(ASSOCIATION_QUEUE);
        let routes = ReceiveRoutes {
            state: session.datagrams.clone(),
            sender,
            ids: HashSet::new(),
        };
        let session = session.clone();
        tokio::spawn(async move {
            // One task owns writes to each control stream so cancellation cannot split its frames.
            let read_control = async {
                if session.early && receive.is_0rtt() {
                    super::verify_early_peer(&session.connection).await?;
                }
                routes.read_control(receive).await
            };
            tokio::select! {
                () = send_packets(&session, outgoing, send, over_stream) => {},
                _ = read_control => {},
            }
        });
        Self {
            requests,
            incoming: AsyncMutex::new(incoming),
        }
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        if payload.len() > u16::MAX.into() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowquic: packet too large",
            ));
        }
        let (complete, result) = oneshot::channel();
        let payload_len = payload.len();
        self.requests
            .send(SendRequest {
                target,
                payload: Bytes::copy_from_slice(payload),
                complete,
            })
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        result.await.map_err(|_| io::ErrorKind::BrokenPipe)??;
        Ok(payload_len)
    }

    pub async fn recv(&self) -> io::Result<Packet> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or(io::ErrorKind::UnexpectedEof.into())
    }
}

async fn send_packets(
    session: &Session,
    mut requests: mpsc::Receiver<SendRequest>,
    mut control: SendStream,
    over_stream: bool,
) {
    let mut targets = HashMap::new();
    while let Some(request) = requests.recv().await {
        let route = match targets.entry(request.target) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let Ok(id) = session.datagrams.allocate() else {
                    let _ = request
                        .complete
                        .send(Err(io::Error::other("shadowquic: too many udp contexts")));
                    continue;
                };
                // A SocketAddr encodes as a fixed-size SOCKS address.
                let mut header = SocksAddr::from_socket_addr(request.target)
                    .to_bytes()
                    .expect("socket address");
                header.put_u16(id.id);
                if let Err(error) = control.write_all(&header).await {
                    let _ = request.complete.send(Err(io::Error::other(error)));
                    break;
                }
                entry.insert(SendRoute { id, stream: None })
            }
        };
        let result = if over_stream {
            send_on_stream(&session.connection, route, &request.payload).await
        } else {
            let mut packet = BytesMut::with_capacity(2 + request.payload.len());
            packet.put_u16(route.id.id);
            packet.extend_from_slice(&request.payload);
            session
                .connection
                .send_datagram(packet.freeze())
                .map_err(io::Error::other)
        };
        let stream_failed = over_stream && result.is_err();
        let _ = request.complete.send(result);
        if stream_failed {
            break;
        }
    }
}

async fn send_on_stream(
    connection: &Connection,
    route: &mut SendRoute,
    payload: &[u8],
) -> io::Result<()> {
    let stream = match &mut route.stream {
        Some(stream) => stream,
        empty => {
            let mut stream = connection.open_uni().await.map_err(io::Error::other)?;
            stream
                .write_all(&route.id.id.to_be_bytes())
                .await
                .map_err(io::Error::other)?;
            empty.insert(stream)
        }
    };
    stream
        .write_all(&(payload.len() as u16).to_be_bytes())
        .await
        .map_err(io::Error::other)?;
    stream.write_all(payload).await.map_err(io::Error::other)
}
