//! Legacy Snell records and TCP requests.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::shadowsocks::{SsCipherKind, SsStream};

const COMMAND_CONNECT: u8 = 1;
const COMMAND_TUNNEL: u8 = 0;
const COMMAND_ERROR: u8 = 2;
const PROTOCOL_VERSION: u8 = 1;

#[derive(Clone, Copy)]
pub enum LegacyVersion {
    V1,
    V3,
}

impl LegacyVersion {
    fn cipher(self) -> SsCipherKind {
        match self {
            Self::V1 => SsCipherKind::Chacha20IetfPoly1305,
            Self::V3 => SsCipherKind::Aes128Gcm,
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
        let host_length = u8::try_from(host.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Snell host exceeds 255 bytes")
        })?;
        let mut request = Vec::with_capacity(host.len() + 6);
        request.extend_from_slice(&[PROTOCOL_VERSION, COMMAND_CONNECT, 0, host_length]);
        request.extend_from_slice(host.as_bytes());
        request.extend_from_slice(&port.to_be_bytes());
        let mut stream = SsStream::snell(io, version.cipher(), psk);
        stream.write_all(&request).await?;
        stream.flush().await?;
        Ok(Self {
            stream,
            reply: Some(Vec::with_capacity(3)),
        })
    }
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
}
