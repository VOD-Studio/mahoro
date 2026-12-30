//! XUDP datagrams carried on one VMess or VLESS multiplexed stream.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::packet_stream::{PacketFrame, PacketReader};

const NEW: u8 = 1;
const KEEP: u8 = 2;
const END: u8 = 3;
const KEEP_ALIVE: u8 = 4;
const DATA: u8 = 1;
const ERROR: u8 = 2;
const UDP: u8 = 2;

pub struct Xudp<IO> {
    initial: SocketAddr,
    global_id: Option<[u8; 8]>,
    reader: Mutex<PacketReader<ReadHalf<IO>>>,
    writer: Mutex<XudpWriter<IO>>,
}

struct XudpWriter<IO> {
    stream: WriteHalf<IO>,
    started: bool,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Xudp<IO> {
    pub fn new(stream: IO, initial: SocketAddr, client: Option<SocketAddr>) -> Self {
        static SEED: OnceLock<RandomState> = OnceLock::new();
        let global_id = client.map(|peer| {
            SEED.get_or_init(RandomState::new)
                .hash_one(peer)
                .to_ne_bytes()
        });
        let (reader, writer) = tokio::io::split(stream);
        Self {
            initial,
            global_id,
            reader: Mutex::new(PacketReader::new(reader)),
            writer: Mutex::new(XudpWriter {
                stream: writer,
                started: false,
            }),
        }
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let size = u16::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "XUDP datagram too large"))?;
        let mut writer = self.writer.lock().await;
        let id = if writer.started { None } else { self.global_id };
        let addr_len = if target.is_ipv4() { 7 } else { 19 };
        let header_len = 5 + addr_len + id.as_ref().map_or(0, |id| id.len());
        let mut frame = Vec::with_capacity(4 + header_len + payload.len());
        frame.extend_from_slice(&(header_len as u16).to_be_bytes());
        frame.extend_from_slice(&[0, 0, if writer.started { KEEP } else { NEW }, DATA, UDP]);
        frame.extend_from_slice(&target.port().to_be_bytes());
        match target {
            SocketAddr::V4(addr) => {
                frame.push(1);
                frame.extend_from_slice(&addr.ip().octets());
            }
            SocketAddr::V6(addr) => {
                frame.push(3);
                frame.extend_from_slice(&addr.ip().octets());
            }
        }
        if let Some(id) = id {
            frame.extend_from_slice(&id);
        }
        frame.extend_from_slice(&size.to_be_bytes());
        frame.extend_from_slice(payload);
        writer.stream.write_all(&frame).await?;
        writer.started = true;
        writer.stream.flush().await?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.reader
            .lock()
            .await
            .receive(output, |buffer| decode(buffer, self.initial))
            .await
    }
}

fn decode(buffer: &[u8], initial: SocketAddr) -> io::Result<Option<PacketFrame<'_>>> {
    let Some(size) = buffer.first_chunk::<2>() else {
        return Ok(None);
    };
    let header_end = 2 + usize::from(u16::from_be_bytes(*size));
    let Some(header) = buffer.get(2..header_end) else {
        return Ok(None);
    };
    if header.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short XUDP frame header",
        ));
    }
    let status = header[2];
    let option = header[3];
    if status == END || option & ERROR != 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "XUDP association closed",
        ));
    }
    if !matches!(status, KEEP | KEEP_ALIVE) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected XUDP frame status",
        ));
    }
    if option & DATA == 0 {
        return Ok(Some(PacketFrame::Skip(header_end)));
    }
    let Some(size) = buffer[header_end..].first_chunk::<2>() else {
        return Ok(None);
    };
    let frame_len = header_end + 2 + usize::from(u16::from_be_bytes(*size));
    let Some(payload) = buffer.get(header_end + 2..frame_len) else {
        return Ok(None);
    };
    let source = if header.len() == 4 {
        initial
    } else {
        decode_source(&header[4..], initial)?
    };
    Ok(Some(PacketFrame::Datagram {
        source,
        payload,
        frame_len,
    }))
}

fn decode_source(header: &[u8], initial: SocketAddr) -> io::Result<SocketAddr> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "invalid XUDP source address");
    let (fixed, address) = header.split_first_chunk::<4>().ok_or_else(malformed)?;
    if fixed[0] != UDP {
        return Err(malformed());
    }
    let port = u16::from_be_bytes([fixed[1], fixed[2]]);
    let ip: IpAddr = match fixed[3] {
        1 => Ipv4Addr::from(*address.first_chunk::<4>().ok_or_else(malformed)?).into(),
        3 => Ipv6Addr::from(*address.first_chunk::<16>().ok_or_else(malformed)?).into(),
        2 => {
            let (&len, rest) = address.split_first().ok_or_else(malformed)?;
            let bytes = rest.get(..usize::from(len)).ok_or_else(malformed)?;
            let host = std::str::from_utf8(bytes).map_err(|_| malformed())?;
            return crate::socks5::sing_domain_source(host, port, initial);
        }
        _ => return Err(malformed()),
    };
    Ok(SocketAddr::new(ip.to_canonical(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_reply_source_respects_the_domain_length_and_header_boundary() {
        let initial = "127.0.0.1:53".parse().unwrap();
        let expected = "[::1]:54".parse().unwrap();
        for (domain, source) in [
            (&b"\x03::1"[..], Some(expected)),
            (b"\x05[::1]", Some(expected)),
            (b"\x0areply.test", Some(initial)),
            (b"\x04::1", None), // The payload length must not complete the domain.
            (b"\x00", None),
            (b"\x01\xff", None),
            (b"\x03a b", None),
        ] {
            let (stream, mut peer) = tokio::io::duplex(128);
            let socket = Xudp::new(stream, initial, None);
            peer.write_u16(8 + domain.len() as u16).await.unwrap();
            peer.write_all(&[0, 0, KEEP, DATA, UDP, 0, 54, 2])
                .await
                .unwrap();
            peer.write_all(domain).await.unwrap();
            peer.write_all(b"\x00\x02ok").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut output = [0; 2];
            let result = socket.recv_from(&mut output).await;
            if let Some(source) = source {
                assert_eq!(result.unwrap(), (2, source));
                assert_eq!(output, *b"ok");
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            }
        }
    }

    #[tokio::test]
    async fn skips_control_frames_and_resumes_a_partial_datagram() {
        let initial = "127.0.0.1:53".parse().unwrap();
        let (stream, mut upstream) = tokio::io::duplex(1024);
        let socket = Xudp::new(stream, initial, None);
        upstream
            .write_all(&[0, 4, 0, 0, KEEP_ALIVE, 0])
            .await
            .unwrap();
        upstream
            .write_all(&[0, 4, 0, 0, KEEP, DATA, 0, 3, b'd'])
            .await
            .unwrap();
        let mut result = [0; 32];
        tokio::select! {
            biased;
            packet = socket.recv_from(&mut result) => panic!("incomplete packet: {packet:?}"),
            () = std::future::ready(()) => {}
        }
        upstream.write_all(b"ns").await.unwrap();
        assert_eq!(socket.recv_from(&mut result).await.unwrap(), (3, initial));
        assert_eq!(&result[..3], b"dns");
        upstream.write_all(&[0, 4, 0, 0, END, 0]).await.unwrap();
        assert_eq!(
            socket.recv_from(&mut result).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof,
        );
    }
}
