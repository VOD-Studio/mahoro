//! VLESS v0 wire protocol framing (`AsyncRead + AsyncWrite` 1-RTT stream & UDP packet codec).
//!
//! Ported from `reference/mihomo/transport/vless/{vless.go,conn.go,packet.go}`.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::task::{Context, Poll};

use mahoro_tls::record_tls::ProxyClose;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use crate::socks5::SocksAddr;
pub use crate::uuid::{map_uuid, map_uuid_bytes};

pub mod encryption;
pub mod vision;

pub const VERSION: u8 = 0;

pub const FLOW_ORIGIN: &str = "xtls-rprx-origin";
pub const FLOW_DIRECT: &str = "xtls-rprx-direct";
pub const FLOW_SPLICE: &str = "xtls-rprx-splice";
pub const FLOW_VISION: &str = "xtls-rprx-vision";

pub const CMD_TCP: u8 = 1;
pub const CMD_UDP: u8 = 2;
pub const CMD_MUX: u8 = 3;

pub const ATYP_IPV4: u8 = 1;
pub const ATYP_DOMAIN: u8 = 2;
pub const ATYP_IPV6: u8 = 3;

/// Optional VLESS protobuf Addons header (`message Addons { string Flow = 1; bytes Seed = 2; }`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VlessAddons {
    pub flow: String,
    pub seed: Vec<u8>,
}

impl VlessAddons {
    /// Encodes `Addons` in protobuf wire format without extra runtime dependency.
    #[must_use]
    pub fn encode_proto(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.flow.is_empty() {
            out.push((1 << 3) | 2);
            encode_varint(self.flow.len() as u64, &mut out);
            out.extend_from_slice(self.flow.as_bytes());
        }
        if !self.seed.is_empty() {
            out.push((2 << 3) | 2);
            encode_varint(self.seed.len() as u64, &mut out);
            out.extend_from_slice(&self.seed);
        }
        out
    }

    /// Decodes protobuf-encoded `Addons` bytes.
    pub fn decode_proto(mut data: &[u8]) -> io::Result<Self> {
        let mut addons = Self::default();
        while !data.is_empty() {
            let tag = decode_varint(&mut data)?;
            let field = tag >> 3;
            let wire = tag & 0x07;
            if wire != 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected VLESS addons wire type",
                ));
            }
            let len = usize::try_from(decode_varint(&mut data)?)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "addons len overflow"))?;
            if data.len() < len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated VLESS addons field",
                ));
            }
            let val = &data[..len];
            data = &data[len..];
            match field {
                1 => addons.flow = String::from_utf8_lossy(val).into_owned(),
                2 => addons.seed = val.to_vec(),
                _ => {}
            }
        }
        Ok(addons)
    }
}

pub(crate) fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn decode_varint(data: &mut &[u8]) -> io::Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while !data.is_empty() {
        let b = data[0];
        *data = &data[1..];
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "varint overflow",
            ));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "truncated varint",
    ))
}

/// Encodes a VLESS v0 request header into bytes.
pub fn encode_request_header(
    uuid: Uuid,
    command: u8,
    target: Option<&SocksAddr>,
    addons: Option<&VlessAddons>,
) -> io::Result<Vec<u8>> {
    let addons_bytes = addons.map(VlessAddons::encode_proto).unwrap_or_default();
    let addons_len = u8::try_from(addons_bytes.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "VLESS addons exceeds 255 bytes",
        )
    })?;

    let mut out = Vec::with_capacity(1 + 16 + 1 + addons_bytes.len() + 1 + 32);
    out.push(VERSION);
    out.extend_from_slice(uuid.as_bytes());
    out.push(addons_len);
    out.extend_from_slice(&addons_bytes);
    out.push(command);

    if command != CMD_MUX {
        let addr = target.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "VLESS non-mux command requires target",
            )
        })?;
        // VLESS wire order: port (u16be) BEFORE atyp + addr
        out.extend_from_slice(&addr.port().to_be_bytes());
        match addr {
            SocksAddr::Ipv4(ip, _) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
            }
            SocksAddr::Domain(host, _) => {
                let bytes = host.as_bytes();
                let len = u8::try_from(bytes.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "VLESS domain exceeds 255 bytes",
                    )
                })?;
                out.push(ATYP_DOMAIN);
                out.push(len);
                out.extend_from_slice(bytes);
            }
            SocksAddr::Ipv6(ip, _) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
            }
        }
    }
    Ok(out)
}

/// Parsed VLESS v0 client request header (used by VLESS inbound server).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessRequest {
    pub uuid: Uuid,
    pub addons: VlessAddons,
    pub command: u8,
    pub target: Option<SocksAddr>,
}

/// Reads and parses a VLESS v0 request header from an async stream.
pub async fn read_request_header<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<VlessRequest> {
    let mut head = [0u8; 18]; // ver(1) + uuid(16) + addons_len(1)
    r.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported VLESS version: {}", head[0]),
        ));
    }
    let uuid = Uuid::from_bytes(head[1..17].try_into().expect("16 bytes"));
    let addons_len = usize::from(head[17]);
    let addons = if addons_len > 0 {
        let mut abuf = vec![0u8; addons_len];
        r.read_exact(&mut abuf).await?;
        VlessAddons::decode_proto(&abuf)?
    } else {
        VlessAddons::default()
    };

    let mut cmd_buf = [0u8; 1];
    r.read_exact(&mut cmd_buf).await?;
    let command = cmd_buf[0];

    let target = if command == CMD_MUX {
        None
    } else {
        let mut pbuf = [0u8; 3]; // port(2) + atyp(1)
        r.read_exact(&mut pbuf).await?;
        let port = u16::from_be_bytes([pbuf[0], pbuf[1]]);
        let addr = match pbuf[2] {
            ATYP_IPV4 => {
                let mut ip = [0u8; 4];
                r.read_exact(&mut ip).await?;
                SocksAddr::Ipv4(Ipv4Addr::from(ip), port)
            }
            ATYP_DOMAIN => {
                let mut dlen = [0u8; 1];
                r.read_exact(&mut dlen).await?;
                let mut host = vec![0u8; usize::from(dlen[0])];
                r.read_exact(&mut host).await?;
                SocksAddr::Domain(String::from_utf8_lossy(&host).into_owned(), port)
            }
            ATYP_IPV6 => {
                let mut ip = [0u8; 16];
                r.read_exact(&mut ip).await?;
                SocksAddr::Ipv6(Ipv6Addr::from(ip), port)
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported VLESS address type: {other:#x}"),
                ));
            }
        };
        Some(addr)
    };

    Ok(VlessRequest {
        uuid,
        addons,
        command,
        target,
    })
}

/// Writes a VLESS v0 server response header (`[0, addons_len, ...addons]`).
pub async fn write_response_header<W: AsyncWrite + Unpin>(
    w: &mut W,
    addons: Option<&VlessAddons>,
) -> io::Result<()> {
    let addons_bytes = addons.map(VlessAddons::encode_proto).unwrap_or_default();
    let len = u8::try_from(addons_bytes.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "VLESS addons exceeds 255 bytes",
        )
    })?;
    let mut out = Vec::with_capacity(2 + addons_bytes.len());
    out.push(VERSION);
    out.push(len);
    out.extend_from_slice(&addons_bytes);
    w.write_all(&out).await
}

/// Writes a single VLESS UDP payload packet (`u16be len + payload`).
pub async fn write_udp_packet<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "VLESS UDP packet too large"))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(payload).await
}

/// Reads a single VLESS UDP payload packet (`u16be len + payload`).
pub async fn read_udp_packet<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    r.read_exact(&mut hdr).await?;
    let len = usize::from(u16::from_be_bytes(hdr));
    let mut data = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut data).await?;
    }
    Ok(data)
}

enum RespState {
    NeedHeader { buf: [u8; 2], read: usize },
    SkipAddons { remaining: usize },
    Ready,
}

/// Async VLESS v0 client stream: piggybacks request header onto first write (1-RTT) and
/// strips the 2-byte (+ optional addons) server response header on first read.
pub struct VlessStream<IO> {
    io: IO,
    pending_write: Vec<u8>,
    write_pos: usize,
    header_sent: bool,
    raw_tcp: bool,
    resp_state: RespState,
}

impl<IO> VlessStream<IO> {
    /// Creates a new VLESS v0 client stream for `(uuid, command, target, addons)`.
    pub fn new(
        io: IO,
        uuid: Uuid,
        command: u8,
        target: Option<&SocksAddr>,
        addons: Option<&VlessAddons>,
    ) -> io::Result<Self> {
        let header = encode_request_header(uuid, command, target, addons)?;
        Ok(Self {
            io,
            pending_write: header,
            write_pos: 0,
            header_sent: false,
            raw_tcp: false,
            resp_state: RespState::NeedHeader {
                buf: [0u8; 2],
                read: 0,
            },
        })
    }

    /// 仅在确认没有 TLS、复用或其他帧包装时，才能把零字节读取归为底层 EOF。
    pub fn with_raw_tcp(mut self, raw_tcp: bool) -> Self {
        self.raw_tcp = raw_tcp;
        self
    }

    /// Returns a shared reference to the underlying stream.
    pub fn get_ref(&self) -> &IO {
        &self.io
    }

    /// Reports whether the VLESS request header (and any piggybacked initial write) has been flushed.
    pub fn is_request_flushed(&self) -> bool {
        self.header_sent && self.pending_write.is_empty()
    }

    /// Reports whether the VLESS server response header has already been consumed.
    pub fn is_response_ready(&self) -> bool {
        matches!(self.resp_state, RespState::Ready)
    }

    /// Reports whether no bytes of the VLESS server response header have been read yet.
    pub fn response_header_unstarted(&self) -> bool {
        matches!(self.resp_state, RespState::NeedHeader { read: 0, .. })
    }
}

async fn read_exact_tcp(
    stream: &tokio::net::TcpStream,
    buf: &mut [u8],
    eof: impl Fn(usize) -> io::Error,
) -> io::Result<()> {
    let mut read = 0;
    while read < buf.len() {
        match stream.try_read(&mut buf[read..]) {
            Ok(0) => return Err(eof(read)),
            Ok(n) => read += n,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                std::future::poll_fn(|cx| stream.poll_read_ready(cx)).await?;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn header_eof(raw_tcp: bool, read: usize) -> io::Error {
    if raw_tcp && read == 0 {
        io::Error::new(io::ErrorKind::UnexpectedEof, ProxyClose::Eof)
    } else {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "EOF reading VLESS response header",
        )
    }
}

/// Consumes and validates the VLESS v0 server response header directly from a raw [`TcpStream`]
/// so the remaining download stream can be relayed via zero-copy `splice(2)`.
pub async fn consume_tcp_response_header(stream: &tokio::net::TcpStream) -> io::Result<()> {
    let mut hdr = [0u8; 2];
    read_exact_tcp(stream, &mut hdr, |read| header_eof(true, read)).await?;
    if hdr[0] != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected VLESS response version",
        ));
    }
    let len = usize::from(hdr[1]);
    if len == 0 {
        return Ok(());
    }
    let mut discard = [0u8; u8::MAX as usize];
    read_exact_tcp(stream, &mut discard[..len], |_| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "EOF skipping VLESS response addons",
        )
    })
    .await
}

impl<IO: AsyncRead + Unpin> AsyncRead for VlessStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.resp_state {
                RespState::NeedHeader {
                    buf: hdr,
                    read: pos,
                } => {
                    let mut rbuf = ReadBuf::new(&mut hdr[*pos..]);
                    match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(header_eof(this.raw_tcp, *pos)));
                            }
                            *pos += n;
                            if *pos == 2 {
                                if hdr[0] != VERSION {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "unexpected VLESS response version",
                                    )));
                                }
                                let addons_len = usize::from(hdr[1]);
                                this.resp_state = if addons_len == 0 {
                                    RespState::Ready
                                } else {
                                    RespState::SkipAddons {
                                        remaining: addons_len,
                                    }
                                };
                            }
                        }
                    }
                }
                RespState::SkipAddons { remaining } => {
                    let mut discard = [0u8; 256];
                    let to_read = (*remaining).min(discard.len());
                    let mut rbuf = ReadBuf::new(&mut discard[..to_read]);
                    match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "EOF skipping VLESS response addons",
                                )));
                            }
                            *remaining -= n;
                            if *remaining == 0 {
                                this.resp_state = RespState::Ready;
                            }
                        }
                    }
                }
                RespState::Ready => return Pin::new(&mut this.io).poll_read(cx, buf),
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for VlessStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.header_sent {
            // Piggyback first payload with header for 1-RTT handshake
            if this.write_pos == 0 && !buf.is_empty() {
                this.pending_write.extend_from_slice(buf);
                while this.write_pos < this.pending_write.len() {
                    match Pin::new(&mut this.io)
                        .poll_write(cx, &this.pending_write[this.write_pos..])
                    {
                        Poll::Pending => {
                            this.header_sent = true;
                            return Poll::Ready(Ok(buf.len()));
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "VLESS underlying write closed",
                            )));
                        }
                        Poll::Ready(Ok(n)) => this.write_pos += n,
                    }
                }
                this.pending_write.clear();
                this.write_pos = 0;
                this.header_sent = true;
                return Poll::Ready(Ok(buf.len()));
            }
        }

        // Flush any remaining buffered bytes from initial piggyback
        while this.write_pos < this.pending_write.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.pending_write[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS underlying write closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.pending_write.clear();
        this.write_pos = 0;
        this.header_sent = true;
        Pin::new(&mut this.io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.write_pos < this.pending_write.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.pending_write[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS underlying write closed",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.pending_write.clear();
        this.write_pos = 0;
        this.header_sent = true;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.pending_write.len()
            && let Poll::Pending = Pin::new(&mut *this).poll_flush(cx)?
        {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;

    use crate::socks5::SocksAddr;
    use crate::vless::{
        CMD_TCP, FLOW_VISION, VlessAddons, VlessStream, read_request_header, read_udp_packet,
        write_response_header, write_udp_packet,
    };

    #[tokio::test]
    async fn vless_stream_and_udp_roundtrip() {
        let uid = Uuid::new_v4();
        let target = SocksAddr::Domain("example.com".to_string(), 443);
        let addons = VlessAddons {
            flow: FLOW_VISION.to_string(),
            seed: vec![],
        };

        let (c, mut s) = tokio::io::duplex(4096);
        let target_clone = target.clone();
        let srv = tokio::spawn(async move {
            let req = read_request_header(&mut s).await.unwrap();
            assert_eq!(req.uuid, uid);
            assert_eq!(req.command, CMD_TCP);
            assert_eq!(req.target, Some(target_clone));
            assert_eq!(req.addons.flow, FLOW_VISION);

            let mut msg = [0u8; 11];
            s.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"hello vless");

            write_response_header(&mut s, None).await.unwrap();
            s.write_all(b"world vless").await.unwrap();
            s.flush().await.unwrap();
        });

        let mut client = VlessStream::new(c, uid, CMD_TCP, Some(&target), Some(&addons)).unwrap();
        client.write_all(b"hello vless").await.unwrap();
        client.flush().await.unwrap();
        let mut resp = [0u8; 11];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"world vless");
        srv.await.unwrap();

        // UDP framing test
        let (mut u1, mut u2) = tokio::io::duplex(512);
        write_udp_packet(&mut u1, b"vless-udp").await.unwrap();
        assert_eq!(read_udp_packet(&mut u2).await.unwrap(), b"vless-udp");
    }

    #[tokio::test]
    async fn unclassified_transport_eof_does_not_imply_a_proxy_close() {
        let target = SocksAddr::Domain("example.test".to_owned(), 443);
        let mut client = VlessStream::new(
            tokio::io::empty(),
            Uuid::nil(),
            CMD_TCP,
            Some(&target),
            None,
        )
        .unwrap();
        let err = client.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(super::ProxyClose::from_error(&err), None);
    }

    #[tokio::test]
    async fn consume_tcp_response_header_handles_coalesced_addons_and_errors() {
        use tokio::net::{TcpListener, TcpStream};

        use super::consume_tcp_response_header;

        // Valid response header with 3 addon bytes coalesced with payload
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = c.unwrap();
        let (mut server, _) = s.unwrap();
        server
            .write_all(&[0, 3, 1, 2, 3, b'O', b'K'])
            .await
            .unwrap();
        server.shutdown().await.unwrap();

        consume_tcp_response_header(&client).await.unwrap();
        let mut tail = Vec::new();
        client.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"OK");

        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = c.unwrap();
        let (mut server, _) = s.unwrap();
        server.write_all(&[0, u8::MAX]).await.unwrap();
        server.write_all(&[7; 255]).await.unwrap();
        server.write_all(b"body").await.unwrap();
        consume_tcp_response_header(&client).await.unwrap();
        let mut body = [0; 4];
        client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"body");

        // Invalid response version
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let client = c.unwrap();
        let (mut server, _) = s.unwrap();
        server.write_all(&[9, 0]).await.unwrap();
        let err = consume_tcp_response_header(&client).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        for response in [&[][..], &[0], &[0, 1]] {
            let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
            let client = c.unwrap();
            let (mut server, _) = s.unwrap();
            server.write_all(response).await.unwrap();
            server.shutdown().await.unwrap();
            let err = consume_tcp_response_header(&client).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
            assert_eq!(
                super::ProxyClose::from_error(&err),
                response.is_empty().then_some(super::ProxyClose::Eof)
            );
        }
    }
}
