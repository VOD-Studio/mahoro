//! Sing UDP-over-TCP negotiation and datagram framing.

use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::{
    packet_stream::{PacketMode, PacketReader, PacketWriter},
    socks5::SocksAddr,
};

#[derive(Debug, Clone, Copy)]
pub enum UotVersion {
    Legacy,
    V2,
}

const LEGACY_HOST: &str = "sp.udp-over-tcp.arpa";
const V2_HOST: &str = "sp.v2.udp-over-tcp.arpa";

impl UotVersion {
    /// Destination passed to the enclosing stream protocol to request UDP-over-TCP.
    pub fn destination(self) -> SocksAddr {
        let host = match self {
            Self::Legacy => LEGACY_HOST,
            Self::V2 => V2_HOST,
        };
        SocksAddr::Domain(host.to_owned(), 0)
    }

    pub fn for_destination(host: &str) -> Option<Self> {
        match host {
            LEGACY_HOST => Some(Self::Legacy),
            V2_HOST => Some(Self::V2),
            _ => None,
        }
    }

    pub async fn accept(
        self,
        io: &mut (impl AsyncRead + Unpin + ?Sized),
    ) -> io::Result<PacketMode> {
        if matches!(self, Self::Legacy) {
            return Ok(PacketMode::UOT);
        }
        let connected = io.read_u8().await? != 0;
        let address = SocksAddr::read_async(io).await?;
        Ok(if connected {
            PacketMode::fixed(address)
        } else {
            PacketMode::uot(&address)
        })
    }
}

pub struct UotClient<IO> {
    initial: SocketAddr,
    reader: Mutex<PacketReader<ReadHalf<IO>>>,
    writer: Mutex<PacketWriter<WriteHalf<IO>>>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> UotClient<IO> {
    pub async fn connect(
        mut stream: IO,
        version: UotVersion,
        initial: SocketAddr,
    ) -> io::Result<Self> {
        if matches!(version, UotVersion::V2) {
            let mut request = vec![0]; // Unconnected mode carries a destination in every frame.
            SocksAddr::from_socket_addr(initial).encode(&mut request)?;
            stream.write_all(&request).await?;
            stream.flush().await?;
        }
        let (reader, writer) = tokio::io::split(stream);
        Ok(Self {
            initial,
            reader: Mutex::new(PacketReader::new(reader)),
            writer: Mutex::new(PacketWriter::new(writer)),
        })
    }

    /// A cancelled partial send is completed by the next send (see [`PacketWriter`]).
    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        if payload.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP-over-TCP payload too large",
            ));
        }
        let target = SocksAddr::from_socket_addr(target);
        self.writer
            .lock()
            .await
            .write(&PacketMode::UOT, &target, payload)
            .await?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (size, source) = self
            .reader
            .lock()
            .await
            .receive(output, |data| PacketMode::UOT.decode(data))
            .await?;
        Ok((size, source.sing_udp_source(self.initial)?))
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;

    use super::*;

    #[tokio::test]
    async fn cancelled_send_preserves_the_address_length_and_payload_on_reuse() {
        let initial = "127.0.0.1:53".parse().unwrap();
        let other = "127.0.0.1:54".parse().unwrap();
        let first = [0, 127, 0, 0, 1, 0, 53, 0, 3, b'd', b'n', b's'];
        let second = [0, 127, 0, 0, 1, 0, 54, 0, 1, b'!'];
        let expected = [first.as_slice(), second.as_slice()].concat();
        for split in [1, 8, 10] {
            let (io, mut peer) = tokio::io::duplex(split);
            let uot = UotClient::connect(io, UotVersion::Legacy, initial)
                .await
                .unwrap();
            assert!(uot.send_to(b"dns", initial).now_or_never().is_none());
            let mut wire = Vec::new();
            let (sent, read) = tokio::join!(
                async move { uot.send_to(b"!", other).await },
                peer.read_to_end(&mut wire)
            );
            assert_eq!(sent.unwrap(), 1);
            read.unwrap();
            assert_eq!(wire, expected, "cancelled after {split} bytes");
        }
    }

    #[tokio::test]
    async fn udp_reply_source_handles_split_domains_and_rejects_invalid_addresses() {
        let initial = "127.0.0.1:53".parse().unwrap();
        for version in [UotVersion::Legacy, UotVersion::V2] {
            let (stream, mut peer) = tokio::io::duplex(256);
            let socket = UotClient::connect(stream, version, initial).await.unwrap();
            let mut output = [0; 8];
            peer.write_all(b"\x02\x09127.").await.unwrap();
            assert!(socket.recv_from(&mut output).now_or_never().is_none());
            peer.write_all(
                b"0.0.2\x00\x36\x00\x01a\
                             \x02\x0areply.test\x00\x37\x00\x01b\
                             \x00\x7f\x00\x00\x02\x00\x36\x00\x01c",
            )
            .await
            .unwrap();
            let other = "127.0.0.2:54".parse().unwrap();
            for (source, byte) in [(other, b'a'), (initial, b'b'), (other, b'c')] {
                assert_eq!(socket.recv_from(&mut output).await.unwrap(), (1, source));
                assert_eq!(output[0], byte);
            }
        }
        for invalid in [
            &b"\x03"[..],
            b"\x02\x01\xff\x00\x35\x00\x00",
            b"\x02\x00\x00\x35\x00\x00",
        ] {
            let (stream, mut peer) = tokio::io::duplex(64);
            let socket = UotClient::connect(stream, UotVersion::Legacy, initial)
                .await
                .unwrap();
            peer.write_all(invalid).await.unwrap();
            peer.shutdown().await.unwrap();
            assert_eq!(
                socket.recv_from(&mut [0; 8]).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[tokio::test]
    async fn resumes_a_partial_frame_after_cancelling_receive() {
        let initial = "127.0.0.1:53".parse().unwrap();
        let (client, mut upstream) = tokio::io::duplex(1024);
        let uot = UotClient::connect(client, UotVersion::V2, initial)
            .await
            .unwrap();
        let mut request = [0; 8];
        upstream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [0, 1, 127, 0, 0, 1, 0, 53]);

        let frame = [0, 127, 0, 0, 1, 0, 53, 0, 3, b'd', b'n', b's'];
        upstream.write_all(&frame[..10]).await.unwrap();
        let mut output = [0; 32];
        tokio::select! {
            biased;
            result = uot.recv_from(&mut output) => panic!("incomplete frame: {result:?}"),
            () = std::future::ready(()) => {}
        }
        upstream.write_all(&frame[10..]).await.unwrap();
        upstream
            .write_all(&[0, 127, 0, 0, 1, 0, 54, 0, 0])
            .await
            .unwrap();
        assert_eq!(uot.recv_from(&mut output).await.unwrap(), (3, initial));
        assert_eq!(&output[..3], b"dns");
        assert_eq!(
            uot.recv_from(&mut output).await.unwrap(),
            (0, "127.0.0.1:54".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn short_receive_buffer_silently_truncates_and_legacy_send_returns_payload_len() {
        let target: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let (client, mut upstream) = tokio::io::duplex(1024);
        let uot = UotClient::connect(client, UotVersion::Legacy, target)
            .await
            .unwrap();

        let written = uot.send_to(b"hello", target).await.unwrap();
        assert_eq!(written, 5);
        let mut wire = [0; 14];
        upstream.read_exact(&mut wire).await.unwrap();
        assert_eq!(&wire[9..], b"hello");

        // Send a 6-byte datagram followed by a 2-byte datagram and read with a 4-byte buffer.
        upstream
            .write_all(&[
                0, 127, 0, 0, 1, 0, 53, 0, 6, b'a', b'b', b'c', b'd', b'e', b'f', 0, 127, 0, 0, 1,
                0, 54, 0, 2, b'o', b'k',
            ])
            .await
            .unwrap();
        let mut small = [0; 4];
        let (n, peer) = uot.recv_from(&mut small).await.unwrap();
        assert_eq!((n, peer), (4, "127.0.0.1:53".parse().unwrap()));
        assert_eq!(&small, b"abcd");

        let (n, peer) = uot.recv_from(&mut small).await.unwrap();
        assert_eq!((n, peer), (2, "127.0.0.1:54".parse().unwrap()));
        assert_eq!(&small[..2], b"ok");
    }
}
