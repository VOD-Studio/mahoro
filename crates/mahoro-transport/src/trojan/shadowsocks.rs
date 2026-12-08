//! The optional Shadowsocks cipher layer around a Trojan byte stream.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::shadowsocks::{SsCipherKind, SsStream};

pub struct TrojanCipher(Option<(SsCipherKind, Vec<u8>)>);

impl fmt::Debug for TrojanCipher {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output
            .debug_tuple("TrojanCipher")
            .field(&self.0.as_ref().map(|(kind, _)| kind))
            .finish()
    }
}

impl TrojanCipher {
    pub fn new(method: &str, password: &str) -> Result<Self, String> {
        if password.is_empty() {
            return Err("empty password".to_owned());
        }
        let method = if method.is_empty() {
            "aes-128-gcm"
        } else {
            method
        };
        if method.eq_ignore_ascii_case("dummy") {
            return Ok(Self(None));
        }
        let cipher = SsCipherKind::parse(method)
            .ok()
            .filter(|kind| !kind.is_ss2022() && method == method.trim())
            .ok_or_else(|| "cipher not supported".to_owned())?;
        let key = cipher
            .derive_master_key(password)
            .map_err(|error| error.to_string())?;
        Ok(Self(Some((cipher, key))))
    }

    pub fn wrap<IO>(&self, io: IO) -> TrojanStream<IO> {
        match &self.0 {
            Some((cipher, key)) => {
                TrojanStream::Aead(Box::new(SsStream::new(io, *cipher, key.clone())))
            }
            None => TrojanStream::Plain(io),
        }
    }
}

pub enum TrojanStream<IO> {
    Plain(IO),
    Aead(Box<SsStream<IO>>),
}

impl<IO: AsyncRead + Unpin> AsyncRead for TrojanStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_read(cx, output),
            Self::Aead(io) => Pin::new(io).poll_read(cx, output),
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for TrojanStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_write(cx, input),
            Self::Aead(io) => Pin::new(io).poll_write(cx, input),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_flush(cx),
            Self::Aead(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(io) => Pin::new(io).poll_shutdown(cx),
            Self::Aead(io) => Pin::new(io).poll_shutdown(cx),
        }
    }
}
