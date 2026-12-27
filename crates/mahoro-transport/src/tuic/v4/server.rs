//! TUIC v4 server handler (`transport/tuic/v4/server.go`).

use std::sync::Arc;

use quinn_jls::{Connection, RecvStream};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;

use crate::tuic::UdpRelayMode;
use crate::tuic::server::{self, AssocVersion, Request};

use super::{AUTHENTICATE, Address, DISSOCIATE, PACKET, Packet};

/// v4 uses token hashes, 32-bit association IDs and no fragmentation.
pub(in crate::tuic) type Handler = server::Handler<Arc<[[u8; 32]]>, u32, ()>;

impl Handler {
    /// Handles one unidirectional command stream after the version byte has been read.
    pub(in crate::tuic) async fn handle_uni_stream(
        &self,
        recv: &mut RecvStream,
        connection: &Connection,
        requests: &mpsc::Sender<Request>,
    ) {
        let mut kind = [0u8; 1];
        if recv.read_exact(&mut kind).await.is_err() {
            return;
        }
        match kind[0] {
            AUTHENTICATE => {
                let mut token = [0u8; 32];
                if recv.read_exact(&mut token).await.is_err() {
                    return;
                }
                let ok = self
                    .credentials
                    .iter()
                    .any(|expected| bool::from(expected.ct_eq(&token)));
                self.auth
                    .authenticate(ok.then(|| Arc::from("")), connection);
            }
            PACKET => {
                let Ok(packet) = read_packet_body(recv).await else {
                    return;
                };
                self.parse_packet(packet, UdpRelayMode::Quic, connection, requests)
                    .await;
            }
            DISSOCIATE => {
                let mut id = [0u8; 4];
                if recv.read_exact(&mut id).await.is_err() {
                    return;
                }
                self.dissociate(u32::from_be_bytes(id));
            }
            _ => {}
        }
    }

    /// Synchronous datagram fast path when already authenticated.
    pub(in crate::tuic) fn handle_datagram_fast(
        &self,
        message: &[u8],
        connection: &Connection,
    ) -> Option<Request> {
        let user = self.auth.current_user()?;
        let (packet, _) = Packet::decode(message).ok()?;
        self.deliver_packet(packet, UdpRelayMode::Native, user, connection)
    }

    /// Asynchronous datagram path used while authentication is still pending.
    pub(in crate::tuic) async fn handle_datagram(
        &self,
        message: &[u8],
        connection: &Connection,
        requests: &mpsc::Sender<Request>,
    ) {
        let Ok((packet, _)) = Packet::decode(message) else {
            return;
        };
        self.parse_packet(packet, UdpRelayMode::Native, connection, requests)
            .await;
    }

    async fn parse_packet(
        &self,
        packet: Packet,
        mode: UdpRelayMode,
        connection: &Connection,
        requests: &mpsc::Sender<Request>,
    ) {
        let Some(user) = self.auth.wait().await else {
            return;
        };
        if let Some(request) = self.deliver_packet(packet, mode, user, connection) {
            let _ = requests.send(request).await;
        }
    }

    fn deliver_packet(
        &self,
        packet: Packet,
        mode: UdpRelayMode,
        user: Arc<str>,
        connection: &Connection,
    ) -> Option<Request> {
        let target = packet.address.to_socks_addr()?;
        self.deliver(
            packet.assoc_id,
            AssocVersion::V4(packet.assoc_id),
            mode,
            user,
            connection,
            |()| Some((target, packet.data)),
        )
    }
}

async fn read_packet_body(recv: &mut RecvStream) -> Result<Packet, ()> {
    let mut head = [0u8; 6];
    recv.read_exact(&mut head).await.map_err(|_| ())?;
    let assoc_id = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    let len = u16::from_be_bytes([head[4], head[5]]);
    let address = Address::read_stream(recv, false).await.map_err(|_| ())?;
    let mut data = vec![0u8; usize::from(len)];
    recv.read_exact(&mut data).await.map_err(|_| ())?;
    Ok(Packet {
        version: super::VERSION,
        assoc_id,
        len,
        address,
        data,
    })
}
