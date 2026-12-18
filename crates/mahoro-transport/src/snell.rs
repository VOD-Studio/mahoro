//! Snell records, TCP requests and UDP datagrams.

use std::future::poll_fn;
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

mod framed;
mod pool;
mod server;
mod v4;
mod v6;
mod v6_profile;
pub use pool::SnellPool;
pub use server::{SnellRequest, SnellServer, SnellTcpReply, SnellUdpReader, SnellUdpWriter};
use v4::V4Stream;
use v6::V6Stream;
pub use v6::{V6Mode, validate_v6_psk};

const COMMAND_CONNECT: u8 = 1;
const COMMAND_CONNECT_REUSE: u8 = 5;
const COMMAND_UDP: u8 = 6;
const UDP_FORWARD: u8 = 1;
const COMMAND_TUNNEL: u8 = 0;
const COMMAND_ERROR: u8 = 2;
const PROTOCOL_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnellVersion {
    V1,
    V2,
    V3,
    V4,
    V6(V6Mode),
}

enum Records<IO> {
    Legacy(Box<SsStream<IO>>),
    V4(Box<V4Stream<IO>>),
    V6(Box<V6Stream<IO>>),
}

impl<IO> Records<IO> {
    fn new(io: IO, version: SnellVersion, psk: Vec<u8>) -> Self {
        match version {
            SnellVersion::V1 => Self::Legacy(Box::new(SsStream::snell(
                io,
                SsCipherKind::Chacha20IetfPoly1305,
                psk,
            ))),
            SnellVersion::V2 | SnellVersion::V3 => {
                Self::Legacy(Box::new(SsStream::snell(io, SsCipherKind::Aes128Gcm, psk)))
            }
            SnellVersion::V4 => Self::V4(Box::new(v4::stream(io, psk))),
            SnellVersion::V6(mode) => Self::V6(Box::new(v6::stream(io, mode, psk))),
        }
    }

    fn queue_zero_chunk(&mut self) -> io::Result<()> {
        match self {
            Self::Legacy(io) => io.queue_zero_chunk(),
            Self::V4(io) => io.queue_zero_chunk(),
            Self::V6(io) => io.queue_zero_chunk(),
        }
    }

    fn frame_datagrams(&mut self) {
        match self {
            Self::V4(io) => io.frame_datagrams(),
            Self::V6(io) => io.frame_datagrams(),
            Self::Legacy(_) => {}
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Records<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Legacy(io) => Pin::new(io).poll_read(cx, output),
            Self::V4(io) => Pin::new(io).poll_read(cx, output),
            Self::V6(io) => Pin::new(io).poll_read(cx, output),
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Records<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Legacy(io) => Pin::new(io).poll_write(cx, data),
            Self::V4(io) => Pin::new(io).poll_write(cx, data),
            Self::V6(io) => Pin::new(io).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Legacy(io) => Pin::new(io).poll_flush(cx),
            Self::V4(io) => Pin::new(io).poll_flush(cx),
            Self::V6(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Legacy(io) => Pin::new(io).poll_shutdown(cx),
            Self::V4(io) => Pin::new(io).poll_shutdown(cx),
            Self::V6(io) => Pin::new(io).poll_shutdown(cx),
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

pub const MAX_CLIENT_ID_LENGTH: usize = u8::MAX as usize;

pub struct SnellClient<IO> {
    stream: Records<IO>,
    reply: Option<Vec<u8>>,
}

impl<IO: AsyncWrite + Unpin> SnellClient<IO> {
    pub async fn connect(
        io: IO,
        version: SnellVersion,
        psk: Vec<u8>,
        client_id: &[u8],
        host: &str,
        port: u16,
    ) -> io::Result<Self> {
        let request = connect_request(
            version,
            matches!(version, SnellVersion::V2),
            client_id,
            host,
            port,
        )?;
        Self::start(io, version, psk, &request).await
    }

    async fn start(
        io: IO,
        version: SnellVersion,
        psk: Vec<u8>,
        request: &[u8],
    ) -> io::Result<Self> {
        let mut stream = Records::new(io, version, psk);
        if let Records::Legacy(carrier) = &mut stream {
            carrier.write_initial_salt().await?;
        }
        stream.write_all(request).await?;
        stream.flush().await?;
        Ok(Self {
            stream,
            reply: Some(Vec::with_capacity(3)),
        })
    }
}

fn validate_client_id(version: SnellVersion, client_id: &[u8]) -> io::Result<u8> {
    let length = u8::try_from(client_id.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "snell client ID too long"))?;
    if !client_id.is_empty() && !matches!(version, SnellVersion::V6(_)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snell client ID is only supported on version 6",
        ));
    }
    Ok(length)
}

fn connect_request(
    version: SnellVersion,
    reuse: bool,
    client_id: &[u8],
    host: &str,
    port: u16,
) -> io::Result<Vec<u8>> {
    let client_id_length = validate_client_id(version, client_id)?;
    let host_length = u8::try_from(host.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Snell host exceeds 255 bytes"))?;
    let command = if reuse {
        COMMAND_CONNECT_REUSE
    } else {
        COMMAND_CONNECT
    };
    let mut request = Vec::with_capacity(client_id.len() + host.len() + 6);
    request.extend_from_slice(&[PROTOCOL_VERSION, command, client_id_length]);
    request.extend_from_slice(client_id);
    request.push(host_length);
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

impl<IO: AsyncRead + Unpin> SnellClient<IO> {
    fn poll_reply(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut stream = Pin::new(&mut self.stream);
        while let Some(reply) = &mut self.reply {
            let remaining = match reply.as_slice() {
                [] => 1,
                [COMMAND_TUNNEL] => {
                    self.reply = None;
                    break;
                }
                [COMMAND_ERROR, code, length, message @ ..] => {
                    if message.len() == *length as usize {
                        let error = io::Error::other(format!(
                            "server reported code: {code}, message: {}",
                            String::from_utf8_lossy(message)
                        ));
                        self.reply = None;
                        return Poll::Ready(Err(error));
                    }
                    *length as usize - message.len()
                }
                [COMMAND_ERROR, ..] => 3 - reply.len(),
                _ => {
                    self.reply = None;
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
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            reply.extend_from_slice(piece.filled());
        }
        Poll::Ready(Ok(true))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for SnellClient<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 || !ready!(this.poll_reply(cx))? {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, output)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for SnellClient<IO> {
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

pub struct SnellDatagrams<IO> {
    reader: Mutex<DatagramReader<IO>>,
    writer: Mutex<WriteHalf<SnellClient<IO>>>,
}

struct DatagramReader<IO> {
    stream: ReadHalf<SnellClient<IO>>,
    packet: Vec<u8>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> SnellDatagrams<IO> {
    pub async fn open(
        io: IO,
        version: SnellVersion,
        psk: Vec<u8>,
        client_id: &[u8],
    ) -> io::Result<Self> {
        let client_id_length = validate_client_id(version, client_id)?;
        let mut request = Vec::with_capacity(3 + client_id.len());
        request.extend_from_slice(&[PROTOCOL_VERSION, COMMAND_UDP, client_id_length]);
        request.extend_from_slice(client_id);
        let mut stream = SnellClient::start(io, version, psk, &request).await?;
        if matches!(version, SnellVersion::V4 | SnellVersion::V6(_)) {
            if !poll_fn(|cx| stream.poll_reply(cx)).await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            stream.stream.frame_datagrams();
        }
        let capacity = if matches!(version, SnellVersion::V6(_)) {
            usize::from(u16::MAX)
        } else {
            MAX_CHUNK_SIZE
        };
        let (reader, writer) = split(stream);
        Ok(Self {
            reader: Mutex::new(DatagramReader {
                stream: reader,
                packet: vec![0; capacity],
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
        let DatagramReader { stream, packet } = &mut *reader;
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
            let mut stream = SsStream::snell(server, SsCipherKind::Aes128Gcm, b"test".to_vec());
            let mut request = [0; 15];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"\x01\x01\x00\x09localhost\x01\xbb");
            for piece in [b"\x02".as_slice(), b"\x65\x0aRemote", b" EOF"] {
                stream.write_all(piece).await.unwrap();
            }
            stream.flush().await.unwrap();
        };
        let client = async {
            let mut stream = SnellClient::connect(
                client,
                SnellVersion::V3,
                b"test".to_vec(),
                &[],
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
        let mut server = SsStream::snell(server, SsCipherKind::Aes128Gcm, b"test".to_vec());
        let client = SnellDatagrams::open(client, SnellVersion::V3, b"test".to_vec(), &[])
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

    #[tokio::test]
    async fn snell_v6_client_id_roundtrips_for_tcp_and_udp_and_validates_limits() {
        let max_id = vec![b'k'; MAX_CLIENT_ID_LENGTH];
        let header = connect_request(
            SnellVersion::V6(V6Mode::Default),
            false,
            &max_id,
            "example.com",
            443,
        )
        .unwrap();
        assert_eq!(header[2], 0xff);
        assert_eq!(&header[3..3 + MAX_CLIENT_ID_LENGTH], max_id.as_slice());

        let oversized = vec![b'x'; MAX_CLIENT_ID_LENGTH + 1];
        assert!(
            connect_request(
                SnellVersion::V6(V6Mode::Default),
                false,
                &oversized,
                "example.com",
                443,
            )
            .is_err()
        );
        assert!(connect_request(SnellVersion::V4, false, b"alice", "example.com", 443).is_err());

        let psk = b"0123456789ab".to_vec();
        let (client_io, server_io) = duplex(8192);
        let psk_server = psk.clone();
        let server_task = tokio::spawn(async move {
            let mut server =
                SnellServer::new(server_io, SnellVersion::V6(V6Mode::Default), psk_server);
            let req = server.read_request().await.unwrap();
            match req {
                Some(SnellRequest::Tcp {
                    target,
                    reuse,
                    client_id,
                }) => {
                    assert_eq!(target, SocksAddr::Domain("example.com".to_owned(), 443));
                    assert!(!reuse);
                    assert_eq!(client_id, "alice-key");
                }
                other => panic!("expected TCP request, got {}", other.is_some()),
            }
            let mut reply = server.tcp_reply(false);
            reply.write_all(b"pong").await.unwrap();
            reply.flush().await.unwrap();
        });
        let mut client = SnellClient::connect(
            client_io,
            SnellVersion::V6(V6Mode::Default),
            psk.clone(),
            b"alice-key",
            "example.com",
            443,
        )
        .await
        .unwrap();
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        server_task.await.unwrap();

        let (udp_client_io, udp_server_io) = duplex(8192);
        let psk_udp = psk.clone();
        let udp_server_task = tokio::spawn(async move {
            let mut server =
                SnellServer::new(udp_server_io, SnellVersion::V6(V6Mode::Default), psk_udp);
            let req = server.read_request().await.unwrap();
            match req {
                Some(SnellRequest::Udp { client_id }) => assert_eq!(client_id, "bob-key"),
                other => panic!("expected UDP request, got {}", other.is_some()),
            }
            let _ = server.start_udp().await.unwrap();
        });
        let _udp_client = SnellDatagrams::open(
            udp_client_io,
            SnellVersion::V6(V6Mode::Default),
            psk,
            b"bob-key",
        )
        .await
        .unwrap();
        udp_server_task.await.unwrap();
    }
}
