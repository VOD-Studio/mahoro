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

use crate::hysteria2::gecko::{Gecko, GeckoPacketSize, MAX_FRAGMENTS};
use crate::hysteria2::realm::{RealmPackets, RealmSocket};
use crate::hysteria2::salamander::{SALT_LEN as SALAMANDER_SALT_LEN, Salamander};

use super::obfs::{Dummy, XPLUS_SALT_LEN, XPlus};
use super::wechat::{HEADER_LEN, Sequence};

const MAX_WIRE_PACKET: usize = u16::MAX as usize;

/// Quinn socket for Hysteria's framed UDP transports.
pub struct ObfuscatedSocket {
    inner: Arc<Socket>,
    realm: Option<Arc<RealmPackets>>,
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
            inner: Arc::new(Socket {
                udp: Arc::new(socket),
                codec,
            }),
            realm: None,
            packet: vec![0; MAX_WIRE_PACKET],
        }
    }

    pub(crate) fn with_realm(socket: &RealmSocket, codec: Option<PacketCodec>) -> Self {
        Self {
            inner: Arc::new(Socket {
                udp: Arc::clone(&socket.udp),
                codec: codec.unwrap_or(PacketCodec {
                    payload: PayloadCodec::Plain,
                    wechat: None,
                }),
            }),
            realm: Some(Arc::clone(&socket.packets)),
            packet: vec![0; MAX_WIRE_PACKET],
        }
    }
}

struct Socket {
    udp: Arc<UdpSocket>,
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
    Gecko(Gecko),
}

/// Encoded datagrams belonging to a single QUIC transmit.
#[derive(Default)]
pub struct PacketBatch {
    buffers: [Vec<u8>; MAX_FRAGMENTS],
    next: usize,
    end: usize,
}

impl PacketBatch {
    pub(crate) fn add(&mut self, len: usize) -> &mut [u8] {
        let packet = &mut self.buffers[self.end];
        self.end += 1;
        packet.resize(len, 0);
        packet
    }

    fn clear(&mut self) {
        self.next = 0;
        self.end = 0;
    }

    pub fn current(&self) -> Option<&[u8]> {
        (self.next < self.end).then(|| self.buffers[self.next].as_slice())
    }

    pub fn advance(&mut self) {
        self.next += 1;
    }

    pub fn take_current(&mut self) -> Vec<u8> {
        let packet = std::mem::take(&mut self.buffers[self.next]);
        self.advance();
        packet
    }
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

    pub fn gecko(password: &[u8], size: GeckoPacketSize) -> Self {
        Self {
            payload: PayloadCodec::Gecko(Gecko::new(password, size)),
            wechat: None,
        }
    }

    fn overhead(&self) -> usize {
        let salt = match &self.payload {
            PayloadCodec::Plain => 0,
            PayloadCodec::XPlus(_) => XPLUS_SALT_LEN,
            PayloadCodec::Salamander(_) | PayloadCodec::Gecko(_) => SALAMANDER_SALT_LEN,
        };
        salt + self.wechat.as_ref().map_or(0, |_| HEADER_LEN)
    }

    pub fn encode(&self, payload: &[u8], batch: &mut PacketBatch) -> io::Result<()> {
        batch.clear();
        let overhead = self.overhead();
        if payload.len() > MAX_WIRE_PACKET - overhead {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria datagram is too large",
            ));
        }
        if let PayloadCodec::Gecko(codec) = &self.payload {
            codec.encode(payload, batch);
            return Ok(());
        }
        let mut output = batch.add(payload.len() + overhead);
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
            PayloadCodec::Gecko(_) => unreachable!(),
        }
        Ok(())
    }

    pub fn decode(
        &self,
        mut packet: &mut [u8],
        source: SocketAddr,
        output: &mut [u8],
    ) -> Option<usize> {
        if self.wechat.is_some() {
            packet = packet.get_mut(HEADER_LEN..)?;
        }
        let packet = match &self.payload {
            PayloadCodec::Plain => packet,
            PayloadCodec::XPlus(codec) => codec.decode_in_place(packet)?,
            PayloadCodec::Salamander(codec) => codec.decode_in_place(packet),
            PayloadCodec::Gecko(codec) => return codec.decode(packet, source, output),
        };
        if packet.is_empty() {
            return None;
        }
        output.get_mut(..packet.len())?.copy_from_slice(packet);
        Some(packet.len())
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
            batch: PacketBatch::default(),
            pending: None,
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
            if self
                .realm
                .as_ref()
                .is_some_and(|realm| realm.receive(buffer.filled(), addr))
            {
                continue;
            }
            if let Some(len) = self.inner.codec.decode(buffer.filled_mut(), addr, output) {
                meta.addr = addr;
                meta.len = len;
                meta.stride = len;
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
    batch: PacketBatch,
    pending: Option<(SocketAddr, Vec<u8>)>,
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

        if this.pending.as_ref().is_none_or(|(destination, bytes)| {
            *destination != transmit.destination || bytes.as_slice() != payload
        }) {
            this.pending = None;
            this.socket.codec.encode(payload, &mut this.batch)?;
        }
        while let Some(packet) = this.batch.current() {
            if let Some(writable) = this.writable.as_mut() {
                let result = ready!(writable.as_mut().poll(cx));
                this.writable = None;
                if result.is_err() {
                    this.pending = None;
                }
                result?;
            }
            match this.socket.udp.try_send_to(packet, transmit.destination) {
                Ok(_) => this.batch.advance(),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    this.pending
                        .get_or_insert_with(|| (transmit.destination, payload.to_vec()));
                    let socket = this.socket.clone();
                    this.writable = Some(Box::pin(async move { socket.udp.writable().await }));
                }
                Err(error) => {
                    this.pending = None;
                    return Poll::Ready(Err(error));
                }
            }
        }
        this.pending = None;
        Poll::Ready(Ok(()))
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

    #[tokio::test]
    #[ignore = "requires the pinned Go Hysteria peer executable in MAHORO_HYSTERIA_UDP_PEER"]
    async fn quic_over_gecko_exchanges_with_the_pinned_go_socket() {
        exchange_with_go("gecko").await;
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
