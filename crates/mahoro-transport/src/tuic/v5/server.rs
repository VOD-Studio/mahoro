//! TUIC v5 server handler (`transport/tuic/v5/server.go`).

use std::collections::HashMap;
use std::sync::Arc;

use quinn_jls::{Connection, RecvStream};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::tuic::UdpRelayMode;
use crate::tuic::server::{self, AssocVersion, Request};

use super::frag::Defragger;
use super::{AUTHENTICATE, Address, DISSOCIATE, PACKET, Packet};

/// v5 uses UUID credentials and reassembles fragments per 16-bit association.
pub(in crate::tuic) type Handler = server::Handler<Arc<HashMap<[u8; 16], String>>, u16, Defragger>;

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
                let mut payload = [0u8; 16 + 32];
                if recv.read_exact(&mut payload).await.is_err() {
                    return;
                }
                let uuid: [u8; 16] = payload[..16]
                    .try_into()
                    .expect("INFALLIBLE: fixed 16-byte slice");
                let token: [u8; 32] = payload[16..]
                    .try_into()
                    .expect("INFALLIBLE: fixed 32-byte slice");

                let mut matched_user = None;
                if let Some(password) = self.credentials.get(&uuid) {
                    let mut expected = [0u8; 32];
                    let exported = match connection.export_keying_material(
                        &mut expected,
                        &uuid,
                        password.as_bytes(),
                    ) {
                        Ok(()) => Ok(()),
                        Err(_) => {
                            let _ = connection.authenticated().await;
                            connection.export_keying_material(
                                &mut expected,
                                &uuid,
                                password.as_bytes(),
                            )
                        }
                    };
                    if exported.is_err() {
                        return;
                    }
                    if bool::from(expected.ct_eq(&token)) {
                        matched_user =
                            Some(Arc::from(Uuid::from_bytes(uuid).hyphenated().to_string()));
                    }
                }
                self.auth.authenticate(matched_user, connection);
            }
            PACKET => {
                let Ok(packet) = read_packet_body(recv).await else {
                    return;
                };
                self.parse_packet(packet, UdpRelayMode::Quic, connection, requests)
                    .await;
            }
            DISSOCIATE => {
                let mut id = [0u8; 2];
                if recv.read_exact(&mut id).await.is_err() {
                    return;
                }
                self.dissociate(u16::from_be_bytes(id));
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
        self.deliver(
            packet.assoc_id,
            AssocVersion::V5(packet.assoc_id),
            mode,
            user,
            connection,
            |defragger| {
                let whole = defragger.feed(packet)?;
                Some((whole.address.to_socks_addr()?, whole.data))
            },
        )
    }
}

async fn read_packet_body(recv: &mut RecvStream) -> Result<Packet, ()> {
    let mut head = [0u8; 8];
    recv.read_exact(&mut head).await.map_err(|_| ())?;
    let assoc_id = u16::from_be_bytes([head[0], head[1]]);
    let packet_id = u16::from_be_bytes([head[2], head[3]]);
    let frag_total = head[4];
    let frag_id = head[5];
    let size = u16::from_be_bytes([head[6], head[7]]);
    let address = Address::read_stream(recv, true).await.map_err(|_| ())?;
    let mut data = vec![0u8; usize::from(size)];
    recv.read_exact(&mut data).await.map_err(|_| ())?;
    Ok(Packet {
        version: super::VERSION,
        assoc_id,
        packet_id,
        frag_total,
        frag_id,
        size,
        address,
        data,
    })
}
