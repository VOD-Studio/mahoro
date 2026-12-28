//! GOST relay v1 CONNECT and connected UDP framing.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::packet_stream::{PacketFrame, PacketMode, PacketReader, PacketWriter};
use crate::socks5::SocksAddr;

const VERSION: u8 = 1;
const CONNECT: u8 = 1;
const UDP_FLAG: u8 = 0x80;
const AUTH_FEATURE: u8 = 1;
const ADDRESS_FEATURE: u8 = 2;
const NETWORK_FEATURE: u8 = 4;

/// Sends a GOST relay v1 CONNECT request and returns a stream that strips the
/// CONNECT response lazily on its first read. With GOST's default `nodelay=false`,
/// the server holds the CONNECT reply until the target sends its first bytes, so
/// awaiting the reply during dial would stall.
pub async fn open<IO: AsyncRead + AsyncWrite + Unpin>(
    mut carrier: IO,
    destination: Option<&SocksAddr>,
    udp: bool,
    username: &str,
    password: &str,
) -> io::Result<RelayStream<IO>> {
    let mut request = vec![VERSION, CONNECT | if udp { UDP_FLAG } else { 0 }, 0, 0];
    if !username.is_empty() || !password.is_empty() {
        let length_error = |_| io::Error::other("gost relay username or password too long");
        let username_len = u8::try_from(username.len()).map_err(length_error)?;
        let password_len = u8::try_from(password.len()).map_err(length_error)?;
        let size = u16::from(username_len) + u16::from(password_len) + 2;
        feature_header(&mut request, AUTH_FEATURE, size);
        request.push(username_len);
        request.extend_from_slice(username.as_bytes());
        request.push(password_len);
        request.extend_from_slice(password.as_bytes());
    }
    if let Some(destination) = destination {
        let address = destination.to_bytes().map_err(|error| {
            if matches!(destination, SocksAddr::Domain(_, _)) {
                io::Error::other("relay target host too long")
            } else {
                error
            }
        })?;
        feature_header(
            &mut request,
            ADDRESS_FEATURE,
            u16::try_from(address.len()).map_err(io::Error::other)?,
        );
        request.extend_from_slice(&address);
    }
    feature_header(&mut request, NETWORK_FEATURE, 2);
    request.extend_from_slice(&u16::from(udp).to_be_bytes());
    let feature_size = u16::try_from(request.len() - 4).map_err(io::Error::other)?;
    request[2..4].copy_from_slice(&feature_size.to_be_bytes());
    carrier.write_all(&request).await?;
    carrier.flush().await?;
    Ok(RelayStream {
        carrier,
        response: ResponseState::Header {
            buf: [0; 4],
            filled: 0,
        },
    })
}

enum ResponseState {
    Header { buf: [u8; 4], filled: usize },
    Skipping(usize),
    Ready,
    Failed(io::ErrorKind, String),
}

/// A GOST relay stream that validates and strips the server's CONNECT response
/// on the first non-empty read while forwarding writes and half-closes directly.
pub struct RelayStream<IO> {
    carrier: IO,
    response: ResponseState,
}

impl<IO: AsyncRead + Unpin> RelayStream<IO> {
    fn poll_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.response {
                ResponseState::Ready => return Poll::Ready(Ok(())),
                ResponseState::Failed(kind, message) => {
                    return Poll::Ready(Err(io::Error::new(*kind, message.clone())));
                }
                ResponseState::Header { buf, filled } => {
                    while *filled < 4 {
                        let mut slice = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut self.carrier).poll_read(cx, &mut slice) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => {
                                let kind = error.kind();
                                let message = error.to_string();
                                self.response = ResponseState::Failed(kind, message);
                                return Poll::Ready(Err(error));
                            }
                            Poll::Ready(Ok(())) => {
                                let n = slice.filled().len();
                                if n == 0 {
                                    let kind = io::ErrorKind::UnexpectedEof;
                                    let error = io::Error::from(kind);
                                    self.response = ResponseState::Failed(kind, error.to_string());
                                    return Poll::Ready(Err(error));
                                }
                                *filled += n;
                            }
                        }
                    }
                    let reply = *buf;
                    if reply[0] != VERSION {
                        let message = format!("gost relay bad version: {}", reply[0]);
                        self.response =
                            ResponseState::Failed(io::ErrorKind::Other, message.clone());
                        return Poll::Ready(Err(io::Error::other(message)));
                    }
                    if reply[1] != 0 {
                        let status = reply[1];
                        let text = match status {
                            1 => "bad request",
                            2 => "unauthorized",
                            3 => "forbidden",
                            4 => "timeout",
                            5 => "service unavailable",
                            6 => "host unreachable",
                            7 => "network unreachable",
                            8 => "internal server error",
                            _ => "unknown",
                        };
                        let message = format!(
                            "gost relay connect failed with status 0x{status:02x} ({text})"
                        );
                        self.response =
                            ResponseState::Failed(io::ErrorKind::Other, message.clone());
                        return Poll::Ready(Err(io::Error::other(message)));
                    }
                    let feature_size = usize::from(u16::from_be_bytes([reply[2], reply[3]]));
                    self.response = if feature_size == 0 {
                        ResponseState::Ready
                    } else {
                        ResponseState::Skipping(feature_size)
                    };
                }
                ResponseState::Skipping(remaining) => {
                    let mut scratch = [0u8; 1024];
                    while *remaining > 0 {
                        let want = (*remaining).min(scratch.len());
                        let mut slice = ReadBuf::new(&mut scratch[..want]);
                        match Pin::new(&mut self.carrier).poll_read(cx, &mut slice) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => {
                                let kind = error.kind();
                                let message = error.to_string();
                                self.response = ResponseState::Failed(kind, message);
                                return Poll::Ready(Err(error));
                            }
                            Poll::Ready(Ok(())) => {
                                let n = slice.filled().len();
                                if n == 0 {
                                    let kind = io::ErrorKind::UnexpectedEof;
                                    let error = io::Error::from(kind);
                                    self.response = ResponseState::Failed(kind, error.to_string());
                                    return Poll::Ready(Err(error));
                                }
                                *remaining -= n;
                            }
                        }
                    }
                    self.response = ResponseState::Ready;
                }
            }
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for RelayStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        ready!(this.poll_response(cx))?;
        Pin::new(&mut this.carrier).poll_read(cx, output)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for RelayStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().carrier).poll_write(cx, payload)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().carrier).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().carrier).poll_shutdown(cx)
    }
}

fn feature_header(request: &mut Vec<u8>, tag: u8, size: u16) {
    request.push(tag);
    request.extend_from_slice(&size.to_be_bytes());
}

/// A connected datagram stream that retains partial packets across cancelled reads and writes.
pub struct Datagrams<IO> {
    destination: SocketAddr,
    mode: PacketMode,
    reader: Mutex<PacketReader<ReadHalf<IO>>>,
    writer: Mutex<PacketWriter<WriteHalf<IO>>>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Datagrams<IO> {
    pub fn new(stream: IO, destination: SocketAddr) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            destination,
            mode: PacketMode::fixed(SocksAddr::from_socket_addr(destination)),
            reader: Mutex::new(PacketReader::new(reader)),
            writer: Mutex::new(PacketWriter::new(writer)),
        }
    }

    /// A cancelled partial send is completed by the next send (see [`PacketWriter`]).
    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        if payload.len() > usize::from(u16::MAX) {
            return Err(io::Error::other(format!(
                "gost relay udp packet too large: {}",
                payload.len()
            )));
        }
        if target != self.destination {
            return Err(io::Error::other(format!(
                "gost relay udp association is bound to {}, got {target}",
                self.destination
            )));
        }
        let target = SocksAddr::from_socket_addr(target);
        self.writer
            .lock()
            .await
            .write(&self.mode, &target, payload)
            .await?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let max_size = output.len();
        self.reader
            .lock()
            .await
            .receive(output, |data| {
                let Some(length) = data.first_chunk::<2>() else {
                    return Ok(None);
                };
                let end = 2 + usize::from(u16::from_be_bytes(*length));
                Ok(data.get(2..end).map(|payload| PacketFrame::Datagram {
                    source: self.destination,
                    payload: &payload[..payload.len().min(max_size)],
                    frame_len: end,
                }))
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn cancelling_again_while_finishing_a_partial_datagram_preserves_framing() {
        let target = "127.0.0.1:53".parse().unwrap();
        let (io, mut peer) = tokio::io::duplex(1);
        let socket = Datagrams::new(io, target);
        assert!(socket.send_to(b"a", target).now_or_never().is_none());
        assert_eq!(peer.read_u8().await.unwrap(), 0);
        assert!(socket.send_to(b"b", target).now_or_never().is_none());

        let mut wire = Vec::new();
        let (sent, read) = tokio::join!(
            async move { socket.send_to(b"c", target).await },
            peer.read_to_end(&mut wire)
        );
        assert_eq!(sent.unwrap(), 1);
        read.unwrap();
        assert_eq!(wire, [1, b'a', 0, 1, b'c']);
    }

    #[tokio::test]
    async fn rejected_connects_report_the_relay_status_on_first_read_without_waiting_for_features()
    {
        for (header, expected) in [
            ([2, 0, 0, 3], "gost relay bad version: 2"),
            (
                [1, 2, 0, 3],
                "gost relay connect failed with status 0x02 (unauthorized)",
            ),
            (
                [1, 33, 0, 3],
                "gost relay connect failed with status 0x21 (unknown)",
            ),
        ] {
            let (client, mut peer) = tokio::io::duplex(64);
            let mut stream = open(client, None, false, "", "").await.unwrap();
            peer.write_all(&header).await.unwrap();
            let mut buf = [0u8; 4];
            let error = stream.read(&mut buf).await.unwrap_err();
            assert_eq!(error.to_string(), expected);
            // Subsequent reads return the cached error.
            let again = stream.read(&mut buf).await.unwrap_err();
            assert_eq!(again.to_string(), expected);
        }
    }

    #[tokio::test]
    async fn deferred_connect_response_allows_client_writes_and_half_close_before_reply() {
        let (client, mut peer) = tokio::io::duplex(128);
        let mut stream = open(client, None, false, "", "").await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.shutdown().await.unwrap();

        let mut req_hdr = [0u8; 4];
        peer.read_exact(&mut req_hdr).await.unwrap();
        let feat_len = usize::from(u16::from_be_bytes([req_hdr[2], req_hdr[3]]));
        let mut feats = vec![0u8; feat_len];
        peer.read_exact(&mut feats).await.unwrap();
        let mut payload = Vec::new();
        peer.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, b"hello");

        // Now send the CONNECT reply with 3 feature bytes followed by target response.
        peer.write_all(&[1, 0, 0, 3, b'e', b'x', b't'])
            .await
            .unwrap();
        peer.write_all(b"world").await.unwrap();
        peer.shutdown().await.unwrap();

        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"world");
    }
}
