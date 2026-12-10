//! TUIC v5 server handler (`transport/tuic/v5/server.go`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use quinn_jls::{Connection, RecvStream, SendStream, VarInt};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::socks5::SocksAddr;
use crate::tuic::UdpRelayMode;
use crate::tuic::server::{
    AssocVersion, AuthGate, Request, ServerAssociation, TcpRequest, UDP_ASSOCIATION_QUEUE,
    UdpRequest, close_stream, encode_mode,
};
use crate::tuic::types::lock;

use super::frag::Defragger;
use super::{
    AUTHENTICATE, AUTHENTICATION_FAILED, AUTHENTICATION_TIMEOUT, Address, CONNECT, DISSOCIATE,
    HEARTBEAT, PACKET, Packet, command_head,
};

struct ActiveAssoc {
    sender: mpsc::Sender<(SocksAddr, Vec<u8>)>,
    mode: Arc<AtomicU8>,
}

struct AssocSlot {
    write_closed: Arc<AtomicBool>,
    defragger: Defragger,
    active: Option<ActiveAssoc>,
}

/// Per-connection TUIC v5 server state (`v5.serverHandler`).
pub(crate) struct Handler {
    users: Arc<HashMap<[u8; 16], String>>,
    max_udp_relay_packet_size: usize,
    auth: AuthGate,
    udp_inputs: Arc<Mutex<HashMap<u16, AssocSlot>>>,
}

impl Handler {
    pub(crate) fn new(
        users: Arc<HashMap<[u8; 16], String>>,
        max_udp_relay_packet_size: usize,
    ) -> Self {
        Self {
            users,
            max_udp_relay_packet_size,
            auth: AuthGate::new(),
            udp_inputs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn auth_ok(&self) -> bool {
        self.auth.is_ok()
    }

    pub(crate) fn auth_pending(&self) -> bool {
        self.auth.is_pending()
    }

    pub(crate) fn handle_timeout(&self, connection: &Connection) {
        if self.auth.settle(None) {
            connection.close(
                VarInt::from_u32(AUTHENTICATION_TIMEOUT),
                b"AuthenticationTimeout",
            );
        }
    }

    pub(crate) fn close_all(&self) {
        self.auth.reject_if_pending();
        let mut map = lock(&self.udp_inputs);
        for (_, slot) in map.drain() {
            slot.write_closed.store(true, Ordering::SeqCst);
        }
    }

    /// Handles a `Connect` bidirectional stream after the version byte has been read.
    pub(crate) async fn handle_stream(
        &self,
        mut send: SendStream,
        mut recv: RecvStream,
        connection: &Connection,
        requests: &mpsc::Sender<Request>,
    ) {
        let mut kind = [0u8; 1];
        if recv.read_exact(&mut kind).await.is_err() || kind[0] != CONNECT {
            close_stream(&mut send, &mut recv);
            return;
        }
        let Ok(address) = Address::read_stream(&mut recv, true).await else {
            close_stream(&mut send, &mut recv);
            return;
        };
        let Some(user) = self.auth.wait().await else {
            close_stream(&mut send, &mut recv);
            return;
        };
        let Some(target) = address.to_socks_addr() else {
            close_stream(&mut send, &mut recv);
            return;
        };
        let request = TcpRequest::new(
            connection.remote_address(),
            connection.local_ip(),
            user,
            target,
            send,
            recv,
            false,
        );
        let _ = requests.send(Request::Tcp(request)).await;
    }

    /// Handles one unidirectional command stream after the version byte has been read.
    pub(crate) async fn handle_uni_stream(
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
                if let Some(password) = self.users.get(&uuid) {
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
                let ok = matched_user.is_some();
                if self.auth.settle(matched_user) && !ok {
                    connection.close(
                        VarInt::from_u32(AUTHENTICATION_FAILED),
                        b"AuthenticationFailed",
                    );
                }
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
                let assoc_id = u16::from_be_bytes(id);
                if let Some(slot) = lock(&self.udp_inputs).remove(&assoc_id) {
                    slot.write_closed.store(true, Ordering::SeqCst);
                }
            }
            _ => {}
        }
    }

    /// Synchronous datagram fast path when already authenticated.
    pub(crate) fn handle_datagram_fast(
        &self,
        message: &[u8],
        connection: &Connection,
    ) -> Option<Request> {
        let user = self.auth.current_user()?;
        let (_, kind) = command_head(message).ok()?;
        match kind {
            PACKET => {
                let (packet, _) = Packet::decode(message).ok()?;
                self.deliver_packet(packet, UdpRelayMode::Native, user, connection)
            }
            HEARTBEAT => None,
            _ => None,
        }
    }

    /// Asynchronous datagram path used while authentication is still pending.
    pub(crate) async fn handle_datagram(
        &self,
        message: &[u8],
        connection: &Connection,
        requests: &mpsc::Sender<Request>,
    ) {
        let Ok((_, kind)) = command_head(message) else {
            return;
        };
        if kind != PACKET {
            return;
        }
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
        let assoc_id = packet.assoc_id;
        let encoded_mode = encode_mode(mode);
        let mut map = lock(&self.udp_inputs);
        let slot = map.entry(assoc_id).or_insert_with(|| AssocSlot {
            write_closed: Arc::new(AtomicBool::new(false)),
            defragger: Defragger::default(),
            active: None,
        });
        if slot.write_closed.load(Ordering::SeqCst) {
            return None;
        }
        let whole = slot.defragger.feed(packet)?;
        let target = whole.address.to_socks_addr()?;
        if let Some(active) = &slot.active
            && !active.sender.is_closed()
        {
            active.mode.store(encoded_mode, Ordering::Relaxed);
            let _ = active.sender.try_send((target, whole.data));
            return None;
        }
        let (sender, receiver) = mpsc::channel(UDP_ASSOCIATION_QUEUE);
        let _ = sender.try_send((target, whole.data));
        let mode_cell = Arc::new(AtomicU8::new(encoded_mode));
        slot.active = Some(ActiveAssoc {
            sender,
            mode: mode_cell.clone(),
        });
        let write_closed = slot.write_closed.clone();
        drop(map);

        let inputs = self.udp_inputs.clone();
        let marker = write_closed.clone();
        let on_drop = Box::new(move || {
            let mut map = lock(&inputs);
            if map
                .get(&assoc_id)
                .is_some_and(|slot| Arc::ptr_eq(&slot.write_closed, &marker))
            {
                map.remove(&assoc_id);
            }
        });
        let association = ServerAssociation::new(
            AssocVersion::V5(assoc_id),
            connection.clone(),
            mode_cell,
            self.max_udp_relay_packet_size,
            write_closed,
            receiver,
            on_drop,
        );
        Some(Request::Udp(UdpRequest {
            peer: connection.remote_address(),
            local_ip: connection.local_ip(),
            user,
            association,
        }))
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
