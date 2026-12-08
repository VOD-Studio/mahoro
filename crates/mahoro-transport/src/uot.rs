//! Sing UDP-over-TCP client framing for multiple destinations.

use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::socks5::SocksAddr;

#[derive(Debug, Clone, Copy)]
pub enum UotVersion {
    Legacy,
    V2,
}

impl UotVersion {
    /// Destination passed to the enclosing stream protocol to request UDP-over-TCP.
    pub fn destination(self) -> SocksAddr {
        let host = match self {
            Self::Legacy => "sp.udp-over-tcp.arpa",
            Self::V2 => "sp.v2.udp-over-tcp.arpa",
        };
        SocksAddr::Domain(host.to_owned(), 0)
    }
}

pub struct UotClient<IO> {
    version: UotVersion,
    reader: Mutex<UotReader<IO>>,
    writer: Mutex<WriteHalf<IO>>,
}

struct UotReader<IO> {
    stream: ReadHalf<IO>,
    buffer: Vec<u8>,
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
            version,
            reader: Mutex::new(UotReader {
                stream: reader,
                buffer: Vec::with_capacity(4096),
            }),
            writer: Mutex::new(writer),
        })
    }

    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> io::Result<usize> {
        let size = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP-over-TCP payload too large",
            )
        })?;
        let mut frame = Vec::with_capacity(payload.len() + 21);
        SocksAddr::from_socket_addr(target).encode(&mut frame)?;
        frame[0] = u8::from(target.is_ipv6());
        frame.extend_from_slice(&size.to_be_bytes());
        frame.extend_from_slice(payload);

        let mut writer = self.writer.lock().await;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        // Match the legacy unvectored writer's statistics.
        Ok(match self.version {
            UotVersion::Legacy => frame.len(),
            UotVersion::V2 => payload.len(),
        })
    }

    pub async fn recv_from(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut reader = self.reader.lock().await;
        let UotReader { stream, buffer } = &mut *reader;
        loop {
            if let Some((source, payload, frame_len)) = decode(buffer)? {
                let size = payload.len();
                output
                    .get_mut(..size)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "UDP-over-TCP read buffer too small",
                        )
                    })?
                    .copy_from_slice(payload);
                buffer.drain(..frame_len);
                return Ok((size, source));
            }
            // Preserve incomplete frames if the tunnel cancels a pending receive.
            if stream.read_buf(buffer).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "UDP-over-TCP stream closed",
                ));
            }
        }
    }
}

fn decode(buffer: &[u8]) -> io::Result<Option<(SocketAddr, &[u8], usize)>> {
    let Some(&family) = buffer.first() else {
        return Ok(None);
    };
    let (address_len, atyp) = match family {
        0 => (7, 1),
        1 => (19, 4),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UDP-over-TCP source address",
            ));
        }
    };
    let header_len = address_len + 2;
    let Some(header) = buffer.get(..header_len) else {
        return Ok(None);
    };
    let size = u16::from_be_bytes([header[address_len], header[address_len + 1]]) as usize;
    let frame_len = header_len + size;
    let Some(payload) = buffer.get(header_len..frame_len) else {
        return Ok(None);
    };
    let mut address = [0; 19];
    address[..address_len].copy_from_slice(&header[..address_len]);
    address[0] = atyp;
    let (source, _) = SocksAddr::decode_slice(&address[..address_len])?;
    let source = source.to_socket_addr().expect("UDP-over-TCP IP source");
    Ok(Some((source, payload, frame_len)))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
