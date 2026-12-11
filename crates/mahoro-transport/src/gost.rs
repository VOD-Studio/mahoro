//! GOST relay v1 CONNECT and connected UDP framing.

use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::packet_stream::{PacketFrame, PacketMode, PacketReader};
use crate::socks5::SocksAddr;

const VERSION: u8 = 1;
const CONNECT: u8 = 1;
const UDP_FLAG: u8 = 0x80;
const AUTH_FEATURE: u8 = 1;
const ADDRESS_FEATURE: u8 = 2;
const NETWORK_FEATURE: u8 = 4;

/// Establishes a relay stream. Leaving the destination empty requests forward mode.
pub async fn connect(
    carrier: &mut (impl AsyncRead + AsyncWrite + Unpin),
    destination: Option<&SocksAddr>,
    udp: bool,
    username: &str,
    password: &str,
) -> io::Result<()> {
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

    let mut reply = [0; 4];
    carrier.read_exact(&mut reply).await?;
    if reply[0] != VERSION {
        return Err(io::Error::other(format!(
            "gost relay bad version: {}",
            reply[0]
        )));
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
        return Err(io::Error::other(format!(
            "gost relay connect failed with status 0x{status:02x} ({text})"
        )));
    }
    let size = u64::from(u16::from_be_bytes([reply[2], reply[3]]));
    let skipped = tokio::io::copy(&mut carrier.take(size), &mut tokio::io::sink()).await?;
    if skipped != size {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

fn feature_header(request: &mut Vec<u8>, tag: u8, size: u16) {
    request.push(tag);
    request.extend_from_slice(&size.to_be_bytes());
}

/// A connected datagram stream that retains partial packets across cancelled reads.
pub struct Datagrams<IO> {
    destination: SocketAddr,
    mode: PacketMode,
    reader: Mutex<PacketReader<ReadHalf<IO>>>,
    writer: Mutex<WriteHalf<IO>>,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> Datagrams<IO> {
    pub fn new(stream: IO, destination: SocketAddr) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            destination,
            mode: PacketMode::fixed(SocksAddr::from_socket_addr(destination)),
            reader: Mutex::new(PacketReader::new(reader)),
            writer: Mutex::new(writer),
        }
    }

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
        let mut writer = self.writer.lock().await;
        self.mode
            .write(&mut *writer, &SocksAddr::from_socket_addr(target), payload)
            .await?;
        writer.flush().await?;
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
    use super::*;

    #[tokio::test]
    async fn rejected_connects_report_the_relay_status_without_waiting_for_features() {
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
            let (mut client, mut peer) = tokio::io::duplex(16);
            peer.write_all(&header).await.unwrap();
            let error = connect(&mut client, None, false, "", "").await.unwrap_err();
            assert_eq!(error.to_string(), expected);
        }
    }
}
