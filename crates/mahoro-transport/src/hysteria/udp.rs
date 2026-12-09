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

use super::obfs::{Dummy, XPLUS_SALT_LEN, XPlus};
use super::wechat::{HEADER_LEN, Sequence};

const MAX_WIRE_PACKET: usize = u16::MAX as usize;

/// Quinn socket for Hysteria 1's framed UDP transports.
pub struct ObfuscatedSocket {
    inner: Arc<Socket>,
    packet: Vec<u8>,
}

impl ObfuscatedSocket {
    pub fn xplus(socket: UdpSocket, key: &[u8]) -> Self {
        Self::new(socket, Some(key), None)
    }

    pub fn wechat(socket: UdpSocket, key: Option<&[u8]>) -> Self {
        Self::new(socket, key, Some(Sequence::new()))
    }

    fn new(socket: UdpSocket, key: Option<&[u8]>, wechat: Option<Sequence>) -> Self {
        Self {
            inner: Arc::new(Socket {
                udp: socket,
                xplus: key.map(XPlus::new),
                wechat,
            }),
            packet: vec![0; MAX_WIRE_PACKET],
        }
    }
}

struct Socket {
    udp: UdpSocket,
    xplus: Option<XPlus>,
    wechat: Option<Sequence>,
}

impl Socket {
    fn overhead(&self) -> usize {
        self.wechat.as_ref().map_or(0, |_| HEADER_LEN)
            + self.xplus.as_ref().map_or(0, |_| XPLUS_SALT_LEN)
    }

    fn encode(&self, payload: &[u8], mut output: &mut [u8]) {
        if let Some(sequence) = &self.wechat {
            let (header, body) = output.split_at_mut(HEADER_LEN);
            header.copy_from_slice(&sequence.header());
            output = body;
        }
        if let Some(codec) = &self.xplus {
            codec.encode(payload, output).expect("sized packet");
        } else {
            Dummy::encode(payload, output);
        }
    }

    fn decode<'a>(&self, mut packet: &'a mut [u8]) -> Option<&'a [u8]> {
        if self.wechat.is_some() {
            packet = packet.get_mut(HEADER_LEN..)?;
        }
        if let Some(codec) = &self.xplus {
            packet = codec.decode_in_place(packet)?;
        }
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
            if let Some(payload) = self.inner.decode(buffer.filled_mut())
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
        let overhead = this.socket.overhead();
        if transmit
            .segment_size
            .is_some_and(|size| size < payload.len())
            || payload.len() > MAX_WIRE_PACKET - overhead
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria transmit must fit in one UDP datagram",
            )));
        }

        this.packet.resize(payload.len() + overhead, 0);
        loop {
            if let Some(writable) = this.writable.as_mut() {
                let result = ready!(writable.as_mut().poll(cx));
                this.writable = None;
                result?;
            }
            this.socket.encode(payload, &mut this.packet);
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
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    use bytes::Bytes;
    use quinn_jls::crypto::rustls::{QuicClientConfig, mihomo_quic_provider};
    use quinn_jls::rustls::{self, pki_types::CertificateDer};
    use quinn_jls::{ClientConfig, Endpoint, EndpointConfig, TokioRuntime};
    use tokio::time::timeout;

    use super::*;

    struct GoPeer(Child);

    impl Drop for GoPeer {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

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

    async fn exchange_with_go(mode: &str) {
        let key = b"\0fixture\xff";
        let executable = std::env::var_os("MAHORO_HYSTERIA_UDP_PEER").unwrap();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let mut peer = GoPeer(
                Command::new(&executable)
                    .arg(bind)
                    .arg(mode)
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap(),
            );
            let mut lines = BufReader::new(peer.0.stdout.take().unwrap()).lines();
            let address: SocketAddr = lines.next().unwrap().unwrap().parse().unwrap();
            let certificate = hex::decode(lines.next().unwrap().unwrap()).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(certificate)).unwrap();
            let mut tls = rustls::ClientConfig::builder_with_provider(mihomo_quic_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            tls.alpn_protocols = vec![b"hysteria".to_vec()];
            let client = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
            let socket = UdpSocket::bind(bind).await.unwrap();
            let socket = match mode {
                "udp-xplus" => ObfuscatedSocket::xplus(socket, key),
                "wechat" => ObfuscatedSocket::wechat(socket, None),
                "wechat-xplus" => ObfuscatedSocket::wechat(socket, Some(key)),
                _ => unreachable!(),
            };
            let endpoint = Endpoint::new_with_abstract_socket(
                EndpointConfig::default(),
                None,
                Box::new(socket),
                Arc::new(TokioRuntime),
            )
            .unwrap();
            timeout(Duration::from_secs(8), async {
                let connection = endpoint
                    .connect_with(client, address, "localhost")
                    .unwrap()
                    .await
                    .unwrap();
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
            assert!(peer.0.wait().unwrap().success());
            println!("{address}: TLS QUIC stream and datagram over {mode} passed");
        }
    }
}
