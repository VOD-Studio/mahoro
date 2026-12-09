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

use super::obfs::{XPLUS_SALT_LEN, XPlus};

const MAX_WIRE_PACKET: usize = u16::MAX as usize;

/// Quinn socket for Hysteria 1 UDP with XPlus obfuscation.
pub struct XPlusSocket {
    socket: Arc<UdpSocket>,
    codec: XPlus,
    packet: Vec<u8>,
}

impl XPlusSocket {
    pub fn new(socket: UdpSocket, codec: XPlus) -> Self {
        Self {
            socket: Arc::new(socket),
            codec,
            packet: vec![0; MAX_WIRE_PACKET],
        }
    }
}

impl fmt::Debug for XPlusSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XPlusSocket")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for XPlusSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(XPlusSender {
            socket: self.socket.clone(),
            codec: self.codec.clone(),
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
            let addr = ready!(self.socket.poll_recv_from(cx, &mut buffer))?;
            if let Some(payload) = self.codec.decode_in_place(buffer.filled_mut())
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
        self.socket.local_addr()
    }
}

struct XPlusSender {
    socket: Arc<UdpSocket>,
    codec: XPlus,
    packet: Vec<u8>,
    writable: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for XPlusSender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XPlusSender")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl UdpSender for XPlusSender {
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
            || payload.len() > MAX_WIRE_PACKET - XPLUS_SALT_LEN
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "XPlus transmit must fit in one UDP datagram",
            )));
        }

        this.packet.resize(payload.len() + XPLUS_SALT_LEN, 0);
        let len = this
            .codec
            .encode(payload, &mut this.packet)
            .expect("sized packet");
        loop {
            if let Some(writable) = this.writable.as_mut() {
                let result = ready!(writable.as_mut().poll(cx));
                this.writable = None;
                result?;
            }
            match this
                .socket
                .try_send_to(&this.packet[..len], transmit.destination)
            {
                Ok(_) => return Poll::Ready(Ok(())),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let socket = this.socket.clone();
                    this.writable = Some(Box::pin(async move { socket.writable().await }));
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
        let executable = std::env::var_os("MAHORO_HYSTERIA_UDP_PEER").unwrap();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let mut peer = GoPeer(
                Command::new(&executable)
                    .arg(bind)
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
            let socket = XPlusSocket::new(socket, XPlus::new(b"\0fixture\xff"));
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
            println!("{address}: TLS QUIC stream and datagram over XPlus passed");
        }
    }
}
