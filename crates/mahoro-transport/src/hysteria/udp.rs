use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use quinn_jls::udp::{RecvMeta, Transmit};
use quinn_jls::{AsyncUdpSocket, UdpSender};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

use crate::hysteria2::salamander::{SALT_LEN as SALAMANDER_SALT_LEN, Salamander};

use super::obfs::{Dummy, XPLUS_SALT_LEN, XPlus};
use super::wechat::{HEADER_LEN, Sequence};

const MAX_WIRE_PACKET: usize = u16::MAX as usize;

/// Quinn socket for Hysteria's framed UDP transports.
pub struct ObfuscatedSocket {
    inner: Arc<Socket>,
    packet: Vec<u8>,
}

impl ObfuscatedSocket {
    pub fn xplus(socket: UdpSocket, key: &[u8]) -> Self {
        Self::new(socket, PacketCodec::xplus(key))
    }

    pub fn wechat(socket: UdpSocket, key: Option<&[u8]>) -> Self {
        Self::new(socket, PacketCodec::wechat(key))
    }

    pub fn new(socket: UdpSocket, codec: PacketCodec) -> Self {
        Self {
            inner: Arc::new(Socket { udp: socket, codec }),
            packet: vec![0; MAX_WIRE_PACKET],
        }
    }
}

struct Socket {
    udp: UdpSocket,
    codec: PacketCodec,
}

/// Hysteria UDP framing for both direct and proxied datagrams.
pub struct PacketCodec {
    payload: PayloadCodec,
    wechat: Option<Sequence>,
}

enum PayloadCodec {
    Plain,
    XPlus(XPlus),
    Salamander(Salamander),
}

impl PacketCodec {
    pub fn xplus(key: &[u8]) -> Self {
        Self {
            payload: PayloadCodec::XPlus(XPlus::new(key)),
            wechat: None,
        }
    }

    pub fn wechat(key: Option<&[u8]>) -> Self {
        Self {
            payload: key.map_or(PayloadCodec::Plain, |key| {
                PayloadCodec::XPlus(XPlus::new(key))
            }),
            wechat: Some(Sequence::new()),
        }
    }

    pub fn salamander(password: &[u8]) -> Self {
        Self {
            payload: PayloadCodec::Salamander(Salamander::new(password)),
            wechat: None,
        }
    }

    fn overhead(&self) -> usize {
        let salt = match &self.payload {
            PayloadCodec::Plain => 0,
            PayloadCodec::XPlus(_) => XPLUS_SALT_LEN,
            PayloadCodec::Salamander(_) => SALAMANDER_SALT_LEN,
        };
        salt + self.wechat.as_ref().map_or(0, |_| HEADER_LEN)
    }

    pub fn encode(&self, payload: &[u8], packet: &mut Vec<u8>) -> io::Result<()> {
        let overhead = self.overhead();
        if payload.len() > MAX_WIRE_PACKET - overhead {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria datagram is too large",
            ));
        }
        packet.resize(payload.len() + overhead, 0);
        let mut output = packet.as_mut_slice();
        if let Some(sequence) = &self.wechat {
            let (header, body) = output.split_at_mut(HEADER_LEN);
            header.copy_from_slice(&sequence.header());
            output = body;
        }
        match &self.payload {
            PayloadCodec::Plain => {
                Dummy::encode(payload, output);
            }
            PayloadCodec::XPlus(codec) => {
                codec.encode(payload, output).expect("sized packet");
            }
            PayloadCodec::Salamander(codec) => codec.encode(payload, output),
        }
        Ok(())
    }

    pub fn decode<'a>(&self, mut packet: &'a mut [u8]) -> Option<&'a [u8]> {
        if self.wechat.is_some() {
            packet = packet.get_mut(HEADER_LEN..)?;
        }
        let packet = match &self.payload {
            PayloadCodec::Plain => packet,
            PayloadCodec::XPlus(codec) => codec.decode_in_place(packet)?,
            PayloadCodec::Salamander(codec) => codec.decode_in_place(packet),
        };
        (!packet.is_empty()).then_some(packet)
    }
}

impl fmt::Debug for ObfuscatedSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ObfuscatedSocket")
            .field("socket", &self.inner.udp)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for ObfuscatedSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(ObfuscatedSender {
            socket: self.inner.clone(),
            packet: Vec::new(),
            writable: None,
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(output), Some(meta)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        // Yield after a burst of discarded packets so the endpoint can service other work.
        for _ in 0..32 {
            let mut buffer = ReadBuf::new(&mut self.packet);
            let addr = ready!(self.inner.udp.poll_recv_from(cx, &mut buffer))?;
            if let Some(payload) = self.inner.codec.decode(buffer.filled_mut())
                && let Some(output) = output.get_mut(..payload.len())
            {
                output.copy_from_slice(payload);
                meta.addr = addr;
                meta.len = payload.len();
                meta.stride = payload.len();
                meta.ecn = None;
                meta.dst_ip = None;
                return Poll::Ready(Ok(1));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.udp.local_addr()
    }
}

struct ObfuscatedSender {
    socket: Arc<Socket>,
    packet: Vec<u8>,
    writable: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for ObfuscatedSender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ObfuscatedSender")
            .field("socket", &self.socket.udp)
            .finish_non_exhaustive()
    }
}

impl UdpSender for ObfuscatedSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let payload = transmit.contents;
        if transmit
            .segment_size
            .is_some_and(|size| size < payload.len())
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria transmit must fit in one UDP datagram",
            )));
        }

        loop {
            if let Some(writable) = this.writable.as_mut() {
                let result = ready!(writable.as_mut().poll(cx));
                this.writable = None;
                result?;
            }
            this.socket.codec.encode(payload, &mut this.packet)?;
            match this
                .socket
                .udp
                .try_send_to(&this.packet, transmit.destination)
            {
                Ok(_) => return Poll::Ready(Ok(())),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let socket = this.socket.clone();
                    this.writable = Some(Box::pin(async move { socket.udp.writable().await }));
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use tokio::time::timeout;

    use crate::hysteria::test_peer::GoPeer;

    #[tokio::test]
    #[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
    async fn quic_over_xplus_exchanges_with_the_pinned_go_socket() {
        exchange_with_go("udp-xplus").await;
    }

    #[tokio::test]
    #[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
    async fn quic_over_wechat_exchanges_with_the_pinned_go_socket() {
        exchange_with_go("wechat").await;
        exchange_with_go("wechat-xplus").await;
    }

    #[tokio::test]
    #[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
    async fn quic_over_salamander_exchanges_with_the_pinned_go_socket() {
        exchange_with_go("salamander").await;
    }

    async fn exchange_with_go(mode: &str) {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let mut peer = GoPeer::start(bind, mode, "transport");
            timeout(Duration::from_secs(8), async {
                let (endpoint, connection) = peer.connect(bind, mode).await;
                let (mut send, mut recv) = connection.open_bi().await.unwrap();
                let payload: Vec<u8> = (0_u32..128 * 1024)
                    .map(|index| (index ^ (index >> 8)) as u8)
                    .collect();
                let ((), reply) = tokio::join!(
                    async {
                        send.write_all(&payload).await.unwrap();
                        send.finish().unwrap();
                    },
                    async { recv.read_to_end(payload.len()).await.unwrap() },
                );
                assert_eq!(reply, payload);

                let datagram = Bytes::copy_from_slice(&payload[..1024]);
                connection.send_datagram(datagram.clone()).unwrap();
                assert_eq!(connection.read_datagram().await.unwrap(), datagram);
                connection.close(0u32.into(), b"finished");
                endpoint.wait_idle().await;
            })
            .await
            .unwrap();
            peer.wait();
            println!(
                "{}: TLS QUIC stream and datagram over {mode} passed",
                peer.address
            );
        }
    }
}
