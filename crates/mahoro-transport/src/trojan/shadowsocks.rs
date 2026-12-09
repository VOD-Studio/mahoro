//! The optional Shadowsocks cipher layer around a Trojan byte stream.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::shadowsocks::SsStream;
use crate::shadowsocks::embedded::EmbeddedCipher;
use crate::shadowsocks::shadowstream::LegacyStream;

pub struct TrojanCipher(EmbeddedCipher);

pub enum TrojanEncryption {
    Aead,
    Legacy,
}

impl fmt::Debug for TrojanCipher {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = output.debug_tuple("TrojanCipher");
        match &self.0 {
            EmbeddedCipher::Plain => debug.field(&"DUMMY"),
            EmbeddedCipher::Aead(kind, _) => debug.field(kind),
            EmbeddedCipher::Legacy(cipher) => debug.field(cipher),
        }
        .finish()
    }
}

impl TrojanCipher {
    pub fn encryption(&self) -> Option<TrojanEncryption> {
        match self.0 {
            EmbeddedCipher::Plain => None,
            EmbeddedCipher::Aead(..) => Some(TrojanEncryption::Aead),
            EmbeddedCipher::Legacy(_) => Some(TrojanEncryption::Legacy),
        }
    }

    pub fn new(method: &str, password: &str) -> Result<Self, String> {
        if password.is_empty() {
            return Err("empty password".to_owned());
        }
        let method = if method.is_empty() {
            "aes-128-gcm"
        } else {
            method
        };
        EmbeddedCipher::pick(method, &[], password.as_bytes())
            .map(Self)
            .map_err(|error| error.to_string())
    }

    pub fn wrap<IO>(&self, io: IO) -> TrojanStream<IO> {
        TrojanStream(match &self.0 {
            EmbeddedCipher::Plain => Stream::Plain(io),
            EmbeddedCipher::Aead(cipher, key) => {
                Stream::Aead(Box::new(SsStream::embedded(io, *cipher, key.clone())))
            }
            EmbeddedCipher::Legacy(cipher) => Stream::Legacy(Box::new(cipher.wrap(io))),
        })
    }
}

pub struct TrojanStream<IO>(Stream<IO>);

enum Stream<IO> {
    Plain(IO),
    Aead(Box<SsStream<IO>>),
    Legacy(Box<LegacyStream<IO>>),
}

impl<IO> TrojanStream<IO> {
    pub fn plain(io: IO) -> Self {
        Self(Stream::Plain(io))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for TrojanStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            Stream::Plain(io) => Pin::new(io).poll_read(cx, output),
            Stream::Aead(io) => Pin::new(io).poll_read(cx, output),
            Stream::Legacy(io) => Pin::new(io).poll_read(cx, output),
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for TrojanStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().0 {
            Stream::Plain(io) => Pin::new(io).poll_write(cx, input),
            Stream::Aead(io) => Pin::new(io).poll_write(cx, input),
            Stream::Legacy(io) => Pin::new(io).poll_write(cx, input),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            Stream::Plain(io) => Pin::new(io).poll_flush(cx),
            Stream::Aead(io) => Pin::new(io).poll_flush(cx),
            Stream::Legacy(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().0 {
            Stream::Plain(io) => Pin::new(io).poll_shutdown(cx),
            Stream::Aead(io) => Pin::new(io).poll_shutdown(cx),
            Stream::Legacy(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}
