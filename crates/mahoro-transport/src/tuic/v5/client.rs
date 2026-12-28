//! TUIC v5 client (`transport/tuic/v5/client.go` and `packet.go`).
//!
//! Connection handling shared with v4 is in [`crate::tuic::types`]. A v5 server sends no reply to
//! `Connect`, and every client reads the server's datagrams.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::time::Instant;

#[cfg(test)]
use quinn_jls::{ReadError, VarInt};

use super::frag::{Defragger, send_native};
use super::{Address, DecodeError, Packet, authenticate, connect};
use crate::tuic::UdpRelayMode;
pub use crate::tuic::types::QuicStream as TcpStream;
use crate::tuic::types::{Connected, Dialed, Failure, Frame, Handle, UdpAssociation, send_uni};

#[derive(Clone, Debug)]
pub struct ClientOptions {
    pub uuid: [u8; 16],
    pub password: String,
    pub udp_relay_mode: UdpRelayMode,
    pub max_udp_relay_packet_size: usize,
    pub max_open_streams: i64,
}

/// One TUIC v5 client (`v5.Client`). Dropping the last clone closes its connection, as the
/// reference finalizer does; open streams and associations keep it alive.
#[derive(Clone)]
pub struct Client {
    options: Arc<ClientOptions>,
    udp: bool,
    handle: Arc<Handle<u16>>,
}

impl Client {
    #[must_use]
    pub fn new(options: Arc<ClientOptions>, udp: bool) -> Self {
        Self {
            handle: Handle::new(options.max_open_streams),
            options,
            udp,
        }
    }

    #[must_use]
    pub fn open_streams(&self) -> i64 {
        self.handle.0.open_streams()
    }

    #[must_use]
    pub fn last_visited(&self) -> Instant {
        self.handle.0.last_visited()
    }

    pub fn set_last_visited(&self, at: Instant) {
        self.handle.0.set_last_visited(at);
    }

    #[must_use]
    pub fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.handle, &other.handle)
    }

    /// `Close`: closes now when idle, otherwise after the last stream is released.
    pub async fn close(&self) {
        self.handle.0.close().await;
    }

    /// Opens a stream and writes the `Connect` command. The server sends no reply.
    pub async fn open_tcp<D, F>(&self, target: &Address, dial: &D) -> io::Result<TcpStream>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let conn = self.connection(dial).await?;
        self.handle.open_tcp(conn, || connect(target)).await
    }

    /// Starts a UDP association with an unused random ID.
    pub async fn associate<D, F>(&self, dial: &D) -> io::Result<Association>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let conn = self.connection(dial).await?;
        Ok(Association {
            state: UdpAssociation::new(&self.handle, conn, rand::random_range(0..u16::MAX))?,
            options: self.options.clone(),
        })
    }

    #[cfg(test)]
    async fn connected(&self) -> bool {
        self.handle.0.connected().await
    }

    async fn connection<D, F>(&self, dial: &D) -> io::Result<Connected<'_, u16>>
    where
        D: Fn() -> F,
        F: Future<Output = io::Result<Dialed>>,
    {
        let session = &self.handle.0;
        session
            .connection(dial, |conn| {
                let options = self.options.clone();
                session.authenticate(conn, move |connection| {
                    let mut token = [0; 32];
                    connection
                        .export_keying_material(
                            &mut token,
                            &options.uuid,
                            options.password.as_bytes(),
                        )
                        .map_err(|_| Failure::Other(io::Error::other("export keying material")))?;
                    Ok(authenticate(options.uuid, token))
                });
                if self.udp && self.options.udp_relay_mode == UdpRelayMode::Quic {
                    tokio::spawn(session.clone().uni_streams(conn.clone(), decode_frame));
                }
                // Always drain datagrams, even for TCP: v5 servers may send heartbeats.
                let native = self.udp && self.options.udp_relay_mode == UdpRelayMode::Native;
                tokio::spawn(session.clone().datagrams(conn.clone(), move |message| {
                    if !native {
                        return None;
                    }
                    Some(Packet::decode(message).ok()?.0.assoc_id)
                }));
            })
            .await
    }
}

fn decode_frame(buffer: &[u8]) -> Frame<u16> {
    match Packet::decode(buffer) {
        Ok((packet, _)) => Frame::Packet(packet.assoc_id, packet.to_bytes()),
        Err(error) if error.is_incomplete() => Frame::Incomplete,
        Err(_) => Frame::Invalid,
    }
}

/// A UDP association (`quicStreamPacketConn`). Received packets travel through a byte stream, as
/// the reference pipe does, before they are decoded and reassembled.
pub struct Association {
    options: Arc<ClientOptions>,
    state: UdpAssociation<u16, Defragger>,
}

impl Association {
    #[must_use]
    pub fn id(&self) -> u16 {
        self.state.id
    }

    /// The server's UDP address.
    #[must_use]
    pub fn remote_address(&self) -> SocketAddr {
        self.state.conn.connection.remote_address()
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        if payload.len() > 0xffff {
            return Err(io::Error::other(format!(
                "DATAGRAM frame too large (max: {} bytes)",
                0xffff
            )));
        }
        let connection = self.state.connection()?;
        let packet = Packet::new(
            self.state.id,
            rand::random::<u32>() as u16,
            Address::from_socket_addr(target),
            payload.to_vec(),
        );
        let result = match self.options.udp_relay_mode {
            UdpRelayMode::Quic => send_uni(connection, &packet.to_bytes()).await,
            UdpRelayMode::Native => {
                send_native(connection, &packet, self.options.max_udp_relay_packet_size).await
            }
        };
        match result {
            Ok(()) => Ok(payload.len()),
            Err(failure) => Err(self.state.settle(failure).await),
        }
    }

    /// Returns the next whole packet's payload and source address.
    /// `WouldBlock` marks packet loss after the association's receive queue filled.
    pub async fn recv_from(&self) -> io::Result<(Vec<u8>, Address)> {
        let mut input = self.state.input.lock().await;
        loop {
            let packet = input
                .read(Packet::decode, DecodeError::is_incomplete)
                .await?;
            if let Some(whole) = input.defragger.feed(packet) {
                return Ok((whole.data, whole.address));
            }
        }
    }

    /// Sends `Dissociate` once; the association stops counting five seconds later.
    pub async fn close(&self) {
        self.state.close().await;
    }
}

#[cfg(test)]
mod tests;
