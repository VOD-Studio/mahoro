//! The server side of Snell's request and response protocol.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};

use super::{
    COMMAND_CONNECT, COMMAND_CONNECT_REUSE, COMMAND_TUNNEL, COMMAND_UDP, PROTOCOL_VERSION, Records,
    SnellVersion, UDP_FORWARD,
};
use crate::shadowsocks::{MAX_CHUNK_SIZE, ZeroChunk};
use crate::socks5::{ATYP_IPV4, ATYP_IPV6, SocksAddr};

const COMMAND_PING: u8 = 0;
const COMMAND_PONG: u8 = 1;
const REMOTE_EOF: &[u8] = b"\x02\x65\x0aRemote EOF";

pub enum SnellRequest {
    Ping,
    Tcp {
        target: SocksAddr,
        client_id: String,
        reuse: bool,
    },
    Udp {
        client_id: String,
    },
}

pub struct SnellServer<IO> {
    stream: Records<IO>,
}

impl<IO> SnellServer<IO> {
    pub fn new(io: IO, version: SnellVersion, psk: Vec<u8>) -> Self {
        Self {
            stream: Records::new(io, version, psk),
        }
    }

    pub fn tcp_reply(&mut self, reuse: bool) -> SnellTcpReply<'_, IO> {
        SnellTcpReply {
            stream: &mut self.stream,
            reuse,
            started: false,
            read_closed: false,
            read_waker: None,
            end: ReplyEnd::Open,
        }
    }
}

impl<IO: AsyncRead + Unpin> SnellServer<IO> {
    pub async fn read_request(&mut self) -> io::Result<Option<SnellRequest>> {
        let stream = &mut self.stream;
        let mut version = [0u8; 1];
        if stream.read(&mut version).await? == 0 {
            return Ok(None);
        }
        if version[0] != PROTOCOL_VERSION {
            return Err(invalid("snell invalid protocol version"));
        }
        let command = stream.read_u8().await?;
        if command == COMMAND_PING {
            return Ok(Some(SnellRequest::Ping));
        }
        let client_id = read_text(stream).await?;
        let request = match command {
            COMMAND_CONNECT | COMMAND_CONNECT_REUSE => {
                let host = read_text(stream).await?;
                if host.is_empty() {
                    return Err(invalid("snell connect host is empty"));
                }
                let port = stream.read_u16().await?;
                SnellRequest::Tcp {
                    target: SocksAddr::parse_host_port(&host, port),
                    client_id,
                    reuse: command == COMMAND_CONNECT_REUSE,
                }
            }
            COMMAND_UDP => SnellRequest::Udp { client_id },
            _ => return Err(invalid("snell unknown command")),
        };
        Ok(Some(request))
    }
}

async fn read_text(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let length = usize::from(stream.read_u8().await?);
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

impl<IO: AsyncWrite + Unpin> SnellServer<IO> {
    pub async fn pong(&mut self) -> io::Result<()> {
        self.stream.write_all(&[COMMAND_PONG]).await?;
        self.stream.flush().await
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> SnellServer<IO> {
    pub async fn start_udp(mut self) -> io::Result<(SnellUdpReader<IO>, SnellUdpWriter<IO>)> {
        self.stream.write_all(&[COMMAND_TUNNEL]).await?;
        self.stream.flush().await?;
        self.stream.frame_datagrams();
        let (reader, writer) = tokio::io::split(self.stream);
        Ok((
            SnellUdpReader {
                reader,
                packet: vec![0; MAX_CHUNK_SIZE],
            },
            SnellUdpWriter { writer },
        ))
    }
}

enum ReplyEnd {
    Open,
    SendingError(usize),
    Flushing,
    Closing,
    Finished,
}

pub struct SnellTcpReply<'a, IO> {
    stream: &'a mut Records<IO>,
    reuse: bool,
    started: bool,
    read_closed: bool,
    read_waker: Option<Waker>,
    end: ReplyEnd,
}

impl<IO: AsyncRead + Unpin> AsyncRead for SnellTcpReply<'_, IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_closed || data.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut *this.stream).poll_read(cx, data) {
            Poll::Pending => {
                if !this.reuse {
                    this.read_waker = Some(cx.waker().clone());
                }
                Poll::Pending
            }
            Poll::Ready(Err(error)) if is_end_record(&error) => {
                this.read_closed = true;
                Poll::Ready(Ok(()))
            }
            result => result,
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for SnellTcpReply<'_, IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !matches!(this.end, ReplyEnd::Open) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let mut stream = Pin::new(&mut *this.stream);
        if !this.started {
            let length = data.len().min(MAX_CHUNK_SIZE - 1);
            let mut reply = Vec::with_capacity(length + 1);
            reply.push(COMMAND_TUNNEL);
            reply.extend_from_slice(&data[..length]);
            let written = ready!(stream.as_mut().poll_write(cx, &reply))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.started = true;
            if written > 1 {
                return Poll::Ready(Ok(written - 1));
            }
        }
        stream.poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.end {
                ReplyEnd::Open => {
                    if !this.reuse {
                        this.read_closed = true;
                        if let Some(waker) = this.read_waker.take() {
                            waker.wake();
                        }
                    }
                    this.end = if this.started {
                        if this.reuse {
                            this.stream.queue_zero_chunk()?;
                        }
                        ReplyEnd::Flushing
                    } else {
                        ReplyEnd::SendingError(0)
                    };
                }
                ReplyEnd::SendingError(offset) => {
                    let n =
                        ready!(Pin::new(&mut *this.stream).poll_write(cx, &REMOTE_EOF[*offset..]))?;
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    *offset += n;
                    if *offset == REMOTE_EOF.len() {
                        this.end = ReplyEnd::Flushing;
                    }
                }
                ReplyEnd::Flushing => {
                    ready!(Pin::new(&mut *this.stream).poll_flush(cx))?;
                    this.end = if this.reuse {
                        ReplyEnd::Finished
                    } else {
                        ReplyEnd::Closing
                    };
                }
                ReplyEnd::Closing => {
                    let result = ready!(Pin::new(&mut *this.stream).poll_shutdown(cx));
                    this.end = ReplyEnd::Finished;
                    return Poll::Ready(result);
                }
                ReplyEnd::Finished => return Poll::Ready(Ok(())),
            }
        }
    }
}

pub struct SnellUdpReader<IO> {
    reader: ReadHalf<Records<IO>>,
    packet: Vec<u8>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> SnellUdpReader<IO> {
    pub async fn receive(&mut self) -> io::Result<(SocksAddr, Vec<u8>)> {
        let n = match self.reader.read(&mut self.packet).await {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Err(error) if is_end_record(&error) => return Err(io::ErrorKind::UnexpectedEof.into()),
            result => result?,
        };
        decode_udp_request(&self.packet[..n])
    }
}

fn decode_udp_request(packet: &[u8]) -> io::Result<(SocksAddr, Vec<u8>)> {
    let [UDP_FORWARD, host_len, ..] = packet else {
        return Err(invalid("snell invalid UDP request"));
    };
    if *host_len != 0 {
        let port_at = 2 + usize::from(*host_len);
        if packet.len() <= port_at + 2 {
            return Err(invalid("snell invalid UDP domain request"));
        }
        let host = String::from_utf8_lossy(&packet[2..port_at]);
        let port = u16::from_be_bytes([packet[port_at], packet[port_at + 1]]);
        return Ok((
            SocksAddr::Domain(host.into_owned(), port),
            packet[port_at + 2..].to_vec(),
        ));
    }
    let address = &packet[2..];
    let family = match address.first() {
        Some(4) => ATYP_IPV4,
        Some(6) => ATYP_IPV6,
        _ => return Err(invalid("snell invalid UDP address type")),
    };
    let (target, offset) = SocksAddr::decode_slice_with_family(address, family)?;
    Ok((target, address[offset..].to_vec()))
}

pub struct SnellUdpWriter<IO> {
    writer: WriteHalf<Records<IO>>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> SnellUdpWriter<IO> {
    pub async fn send(&mut self, source: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let source = SocketAddr::new(source.ip().to_canonical(), source.port());
        let mut packet = SocksAddr::from_socket_addr(source).to_bytes()?;
        packet[0] = if source.is_ipv4() { 4 } else { 6 };
        packet.extend_from_slice(payload);
        self.writer.write_all(&packet).await?;
        self.writer.flush().await
    }
}

fn is_end_record(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|cause| cause.is::<ZeroChunk>())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_client_id_and_replies_to_reused_requests() {
        let (client, server) = tokio::io::duplex(4096);
        let psk = b"snell fixture key".to_vec();
        let mut client = Records::new(client, SnellVersion::V2, psk.clone());
        let mut server = SnellServer::new(server, SnellVersion::V2, psk);
        client
            .write_all(b"\x01\x05\x06client\x04test\x01\xbbupload")
            .await
            .unwrap();
        client.queue_zero_chunk().unwrap();
        client.flush().await.unwrap();

        let Some(SnellRequest::Tcp {
            target,
            client_id,
            reuse,
        }) = server.read_request().await.unwrap()
        else {
            panic!("expected a TCP request");
        };
        assert_eq!(target, SocksAddr::Domain("test".to_owned(), 443));
        assert_eq!(client_id, "client");
        assert!(reuse);
        let mut reply = server.tcp_reply(reuse);
        let mut upload = Vec::new();
        reply.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, b"upload");
        reply.write_all(b"download").await.unwrap();
        reply.shutdown().await.unwrap();
        let mut download = [0; 9];
        client.read_exact(&mut download).await.unwrap();
        assert_eq!(&download, b"\x00download");
        assert!(is_end_record(&client.read_u8().await.unwrap_err()));

        client
            .write_all(&[PROTOCOL_VERSION, COMMAND_PING])
            .await
            .unwrap();
        client.flush().await.unwrap();
        assert!(matches!(
            server.read_request().await.unwrap(),
            Some(SnellRequest::Ping)
        ));
        server.pong().await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), COMMAND_PONG);
    }

    #[test]
    fn decodes_domain_and_empty_ip_datagrams() {
        assert_eq!(
            decode_udp_request(b"\x01\x04test\x00\x35payload").unwrap(),
            (
                SocksAddr::Domain("test".to_owned(), 53),
                b"payload".to_vec()
            )
        );
        assert!(decode_udp_request(b"\x01\x04test\x00\x35").is_err());
        assert_eq!(
            decode_udp_request(b"\x01\x00\x04\x7f\x00\x00\x01\x00\x35").unwrap(),
            (
                SocksAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST, 53),
                Vec::new()
            )
        );
    }
}
