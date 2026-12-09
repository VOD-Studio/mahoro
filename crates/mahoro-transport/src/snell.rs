//! Legacy Snell records, TCP requests and UDP datagrams.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf, split,
};
use tokio::sync::Mutex;

use crate::shadowsocks::{MAX_CHUNK_SIZE, SsCipherKind, SsStream};
use crate::socks5::{ATYP_IPV4, ATYP_IPV6, SocksAddr};

mod pool;
pub use pool::LegacyPool;

const COMMAND_CONNECT: u8 = 1;
const COMMAND_CONNECT_REUSE: u8 = 5;
const COMMAND_UDP: u8 = 6;
const UDP_FORWARD: u8 = 1;
const COMMAND_TUNNEL: u8 = 0;
const COMMAND_ERROR: u8 = 2;
const PROTOCOL_VERSION: u8 = 1;

#[derive(Clone, Copy)]
pub enum LegacyVersion {
    V1,
    V2,
    V3,
}

impl LegacyVersion {
    fn cipher(self) -> SsCipherKind {
        match self {
            Self::V1 => SsCipherKind::Chacha20IetfPoly1305,
            Self::V2 | Self::V3 => SsCipherKind::Aes128Gcm,
        }
    }
}

pub(crate) fn derive_key(psk: &[u8], salt: &[u8]) -> io::Result<[u8; 32]> {
    let params =
        Params::new(8, 3, 1, Some(32)).map_err(|error| io::Error::other(error.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0; 32];
    argon
        .hash_password_into_with_memory(psk, salt, &mut key, [Block::default(); 8])
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok(key)
}

pub struct LegacyClient<IO> {
    stream: SsStream<IO>,
    reply: Option<Vec<u8>>,
}

impl<IO: AsyncWrite + Unpin> LegacyClient<IO> {
    pub async fn connect(
        io: IO,
        version: LegacyVersion,
        psk: Vec<u8>,
        host: &str,
        port: u16,
    ) -> io::Result<Self> {
        let request = connect_request(version, host, port)?;
        Self::start(io, version, psk, &request).await
    }

    async fn start(
        io: IO,
        version: LegacyVersion,
        psk: Vec<u8>,
        request: &[u8],
    ) -> io::Result<Self> {
        let mut stream = SsStream::snell(io, version.cipher(), psk);
        stream.write_all(request).await?;
        stream.flush().await?;
        Ok(Self {
            stream,
            reply: Some(Vec::with_capacity(3)),
        })
    }
}

fn connect_request(version: LegacyVersion, host: &str, port: u16) -> io::Result<Vec<u8>> {
    let host_length = u8::try_from(host.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Snell host exceeds 255 bytes"))?;
    let command = if matches!(version, LegacyVersion::V2) {
        COMMAND_CONNECT_REUSE
    } else {
        COMMAND_CONNECT
    };
    let mut request = Vec::with_capacity(host.len() + 6);
    request.extend_from_slice(&[PROTOCOL_VERSION, command, 0, host_length]);
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

impl<IO: AsyncRead + Unpin> AsyncRead for LegacyClient<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut stream = Pin::new(&mut this.stream);
        while let Some(reply) = &mut this.reply {
            let remaining = match reply.as_slice() {
                [] => 1,
                [COMMAND_TUNNEL] => {
                    this.reply = None;
                    break;
                }
                [COMMAND_ERROR, code, length, message @ ..] => {
                    if message.len() == *length as usize {
                        let error = io::Error::other(format!(
                            "server reported code: {code}, message: {}",
                            String::from_utf8_lossy(message)
                        ));
                        this.reply = None;
                        return Poll::Ready(Err(error));
                    }
                    *length as usize - message.len()
                }
                [COMMAND_ERROR, ..] => 3 - reply.len(),
                _ => {
                    this.reply = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "command not support",
                    )));
                }
            };
            let mut scratch = [0; u8::MAX as usize];
            let mut piece = ReadBuf::new(&mut scratch[..remaining]);
            ready!(stream.as_mut().poll_read(cx, &mut piece))?;
            if piece.filled().is_empty() {
                return Poll::Ready(if reply.is_empty() {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            reply.extend_from_slice(piece.filled());
        }
        stream.poll_read(cx, output)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for LegacyClient<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, payload)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

pub struct LegacyDatagrams<IO> {
    reader: Mutex<LegacyDatagramReader<IO>>,
    writer: Mutex<WriteHalf<LegacyClient<IO>>>,
}

struct LegacyDatagramReader<IO> {
    stream: ReadHalf<LegacyClient<IO>>,
    packet: Vec<u8>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> LegacyDatagrams<IO> {
    pub async fn open(io: IO, psk: Vec<u8>) -> io::Result<Self> {
        let request = [PROTOCOL_VERSION, COMMAND_UDP, 0];
        let stream = LegacyClient::start(io, LegacyVersion::V3, psk, &request).await?;
        let (reader, writer) = split(stream);
        Ok(Self {
            reader: Mutex::new(LegacyDatagramReader {
                stream: reader,
                packet: vec![0; MAX_CHUNK_SIZE],
            }),
            writer: Mutex::new(writer),
        })
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let header_len = if target.is_ipv4() { 9 } else { 21 };
        if payload.len() > MAX_CHUNK_SIZE - header_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snell UDP payload too large",
            ));
        }
        let mut packet = Vec::with_capacity(header_len + payload.len());
        packet.extend_from_slice(&[UDP_FORWARD, 0]);
        match target.ip() {
            IpAddr::V4(ip) => {
                packet.push(4);
                packet.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                packet.push(6);
                packet.extend_from_slice(&ip.octets());
            }
        }
        packet.extend_from_slice(&target.port().to_be_bytes());
        packet.extend_from_slice(payload);
        let mut writer = self.writer.lock().await;
        writer.write_all(&packet).await?;
        writer.flush().await?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut reader = self.reader.lock().await;
        let LegacyDatagramReader { stream, packet } = &mut *reader;
        let n = stream.read(packet).await?;
        let family = match packet[..n].first() {
            Some(4) => ATYP_IPV4,
            Some(6) => ATYP_IPV6,
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ip version invalid",
                ));
            }
            None => return Err(io::ErrorKind::UnexpectedEof.into()),
        };
        let (source, offset) = SocksAddr::decode_slice_with_family(&packet[..n], family)?;
        let source = source
            .to_socket_addr()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "remote address invalid"))?;
        let length = output.len().min(n - offset);
        output[..length].copy_from_slice(&packet[offset..offset + length]);
        Ok((
            length,
            SocketAddr::new(source.ip().to_canonical(), source.port()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn reads_snell_error_across_records_without_relaying_its_bytes() {
        let (client, server) = duplex(11);
        let server = async {
            let mut stream = SsStream::snell(server, LegacyVersion::V3.cipher(), b"test".to_vec());
            let mut request = [0; 15];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"\x01\x01\x00\x09localhost\x01\xbb");
            for piece in [b"\x02".as_slice(), b"\x65\x0aRemote", b" EOF"] {
                stream.write_all(piece).await.unwrap();
            }
            stream.flush().await.unwrap();
        };
        let client = async {
            let mut stream = LegacyClient::connect(
                client,
                LegacyVersion::V3,
                b"test".to_vec(),
                "localhost",
                443,
            )
            .await
            .unwrap();
            let error = stream.read_u8().await.unwrap_err();
            assert_eq!(
                error.to_string(),
                "server reported code: 101, message: Remote EOF"
            );
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        tokio::join!(server, client);
    }

    #[tokio::test]
    async fn datagram_reads_keep_coalesced_records_separate() {
        let (client, server) = duplex(4096);
        let mut server = SsStream::snell(server, LegacyVersion::V3.cipher(), b"test".to_vec());
        let client = LegacyDatagrams::open(client, b"test".to_vec())
            .await
            .unwrap();
        let mut request = [0; 3];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [1, 6, 0]);

        let target = "127.0.0.1:53".parse().unwrap();
        let error = client
            .send_to(&[0; MAX_CHUNK_SIZE - 8], target)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(client.send_to(b"", target).await.unwrap(), 0);
        let mut request = [0; 9];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [1, 0, 4, 127, 0, 0, 1, 0, 53]);

        server.write_all(b"\0").await.unwrap();
        server
            .write_all(b"\x04\x7f\0\0\x01\0\x35first")
            .await
            .unwrap();
        server
            .write_all(b"\x04\x7f\0\0\x01\0\x35next")
            .await
            .unwrap();
        server.flush().await.unwrap();

        let mut small = [0; 2];
        assert_eq!(client.recv_from(&mut small).await.unwrap(), (2, target));
        assert_eq!(&small, b"fi");
        let mut full = [0; 4];
        assert_eq!(client.recv_from(&mut full).await.unwrap(), (4, target));
        assert_eq!(&full, b"next");
    }
}
