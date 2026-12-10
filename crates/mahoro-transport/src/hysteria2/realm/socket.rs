use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, SocketAddrV6};
use std::sync::{Arc, Mutex};

use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, mpsc};

use super::{Datagram, PunchMetadata, PunchResult, discover, punch, stun};

const EVENT_BUFFER: usize = 16;
type Packet = (Box<[u8]>, SocketAddr);

/// The Realm side of a listener socket whose receive loop is driven by QUIC.
pub struct RealmSocket {
    pub(crate) udp: Arc<UdpSocket>,
    pub(crate) packets: Arc<RealmPackets>,
    discovery: AsyncMutex<()>,
    dual_stack: bool,
}

impl RealmSocket {
    pub(crate) fn new(udp: UdpSocket) -> io::Result<Self> {
        let local = udp.local_addr()?;
        Ok(Self {
            udp: Arc::new(udp),
            packets: Arc::default(),
            discovery: AsyncMutex::new(()),
            dual_stack: local.is_ipv6() && local.ip().is_unspecified(),
        })
    }

    pub async fn discover(&self, targets: &[SocketAddr]) -> io::Result<Vec<SocketAddr>> {
        let _guard = self.discovery.lock().await;
        let (sender, receiver) = mpsc::channel(EVENT_BUFFER);
        self.packets.0.lock().expect("Realm packet registry").stun = Some(sender);
        let path = PacketPath {
            socket: self,
            channel: AsyncMutex::new(receiver),
            attempt: None,
        };
        discover(&path, targets).await
    }

    pub async fn respond(
        &self,
        peers: &[SocketAddr],
        metadata: PunchMetadata,
    ) -> io::Result<PunchResult> {
        let (sender, receiver) = mpsc::channel(EVENT_BUFFER);
        let id = {
            let mut registry = self.packets.0.lock().expect("Realm packet registry");
            let id = registry.next_attempt;
            registry.next_attempt += 1;
            registry.punches.insert(id, (metadata, sender));
            id
        };
        let path = PacketPath {
            socket: self,
            channel: AsyncMutex::new(receiver),
            attempt: Some(id),
        };
        punch(&path, peers, metadata).await
    }
}

#[derive(Default)]
pub(crate) struct RealmPackets(Mutex<Registry>);

#[derive(Default)]
struct Registry {
    stun: Option<mpsc::Sender<Packet>>,
    punches: HashMap<u64, (PunchMetadata, mpsc::Sender<Packet>)>,
    next_attempt: u64,
}

impl RealmPackets {
    /// Returns whether this datagram belongs to Realm, before QUIC obfuscation is decoded.
    pub(crate) fn receive(&self, packet: &[u8], addr: SocketAddr) -> bool {
        let registry = self.0.lock().expect("Realm packet registry");
        let deliver = |sender: &mpsc::Sender<Packet>| {
            if let Ok(permit) = sender.try_reserve() {
                let addr = match addr {
                    SocketAddr::V6(v6) => v6
                        .ip()
                        .to_ipv4_mapped()
                        .map_or(addr, |ip| SocketAddr::from((ip, v6.port()))),
                    SocketAddr::V4(_) => addr,
                };
                permit.send((packet.into(), addr));
            }
        };
        if stun::is_message(packet) {
            if let Some(sender) = &registry.stun {
                deliver(sender);
            }
            return true;
        }
        if let Some((_, sender)) = registry
            .punches
            .values()
            .find(|(metadata, _)| metadata.decode(packet).is_some())
        {
            deliver(sender);
            return true;
        }
        false
    }
}

struct PacketPath<'a> {
    socket: &'a RealmSocket,
    channel: AsyncMutex<mpsc::Receiver<Packet>>,
    attempt: Option<u64>,
}

impl Datagram for PacketPath<'_> {
    async fn send_to(&self, packet: &[u8], mut target: SocketAddr) -> io::Result<usize> {
        if self.socket.dual_stack
            && let SocketAddr::V4(v4) = target
        {
            target = SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0).into();
        }
        self.socket.udp.send_to(packet, target).await
    }

    async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (packet, addr) = self
            .channel
            .lock()
            .await
            .recv()
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?;
        let len = output.len().min(packet.len());
        output[..len].copy_from_slice(&packet[..len]);
        Ok((len, addr))
    }
}

impl Drop for PacketPath<'_> {
    fn drop(&mut self) {
        let mut registry = self.socket.packets.0.lock().expect("Realm packet registry");
        if let Some(id) = self.attempt {
            registry.punches.remove(&id);
        } else {
            registry.stun = None;
        }
    }
}
