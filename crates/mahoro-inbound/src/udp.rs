//! UDP source NAT shared by the daemon's ingress listeners.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use mahoro_common::metadata::{InboundType, Network};
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::UdpPacket;
use mahoro_transport::socks5::{self, SocksAddr};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

use crate::socks::socks_addr_to_metadata;

#[derive(Clone, Copy)]
pub(crate) enum UdpReplyFormat {
    Raw,
    Socks5,
}

pub(crate) struct UdpIngress<'a> {
    pub target: SocksAddr,
    pub payload: &'a [u8],
    pub inbound_type: InboundType,
    pub name: String,
    pub proxy: String,
    pub rule: String,
    pub tunnel: Arc<Tunnel>,
    pub reply_format: UdpReplyFormat,
}

type UdpResponse = (SocketAddr, Vec<u8>, oneshot::Sender<io::Result<()>>);

#[derive(Clone)]
struct Reply {
    peer: SocketAddr,
    listener: mpsc::Sender<UdpResponse>,
    format: UdpReplyFormat,
}

/// Reuses the chosen outbound by client source address, even across UDP listeners.
#[derive(Clone, Default)]
pub struct UdpSessions {
    senders: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<UdpPacket<Reply>>>>>,
}

impl UdpSessions {
    pub(crate) async fn serve_datagrams(
        self,
        socket: UdpSocket,
        inbound: impl for<'a> Fn(SocketAddr, &'a [u8]) -> Option<UdpIngress<'a>>,
    ) -> io::Result<()> {
        let local = socket.local_addr()?;
        let mut buffer = vec![0; u16::MAX as usize];
        let (replies, mut outgoing) = mpsc::channel::<UdpResponse>(128);

        loop {
            let (size, peer) = tokio::select! {
                packet = socket.recv_from(&mut buffer) => packet?,
                Some((peer, payload, result)) = outgoing.recv() => {
                    let _ = result.send(socket.send_to(&payload, peer).await.map(|_| ()));
                    continue;
                }
            };
            let Some(ingress) = inbound(peer, &buffer[..size]) else {
                continue;
            };
            if !ingress.tunnel.accepts_udp_target(&ingress.target) {
                continue;
            }
            let source = match peer.ip().to_canonical() {
                IpAddr::V4(ip) => SocketAddr::new(ip.into(), peer.port()),
                IpAddr::V6(_) => peer,
            };
            let packet = UdpPacket {
                target: ingress.target,
                payload: ingress.payload.to_vec(),
                resolver: ingress.tunnel.resolver().clone(),
                reply: Reply {
                    peer,
                    listener: replies.clone(),
                    format: ingress.reply_format,
                },
            };
            let mut senders = self.senders.lock().expect("UDP sessions");
            let packet = if let Some(sender) = senders.get(&source) {
                match sender.try_send(packet) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                    Err(mpsc::error::TrySendError::Closed(packet)) => packet,
                }
            } else {
                packet
            };
            let mut metadata = socks_addr_to_metadata(
                &packet.target,
                ingress.inbound_type,
                source,
                local,
                &ingress.name,
                String::new(),
            );
            metadata.network = Network::Udp;
            metadata.special_proxy = ingress.proxy;
            metadata.special_rules = ingress.rule;
            let (sender, packets) = mpsc::channel(128);
            senders.insert(source, sender);
            drop(senders);

            let sessions = Arc::downgrade(&self.senders);
            tokio::spawn(async move {
                let _ = ingress
                    .tunnel
                    .handle_udp(
                        metadata,
                        packet,
                        packets,
                        |reply, origin, payload| async move {
                            let payload = match reply.format {
                                UdpReplyFormat::Raw => payload,
                                UdpReplyFormat::Socks5 => socks5::encode_udp_packet(
                                    &SocksAddr::from_socket_addr(origin),
                                    &payload,
                                )?,
                            };
                            let (result, sent) = oneshot::channel();
                            reply
                                .listener
                                .send((reply.peer, payload, result))
                                .await
                                .map_err(io::Error::other)?;
                            sent.await.map_err(io::Error::other)?
                        },
                    )
                    .await;
                if let Some(sessions) = sessions.upgrade() {
                    let mut senders = sessions.lock().expect("UDP sessions");
                    if senders.get(&source).is_some_and(mpsc::Sender::is_closed) {
                        senders.remove(&source);
                    }
                }
            });
        }
    }
}
