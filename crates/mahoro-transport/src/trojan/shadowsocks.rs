//! The optional Shadowsocks cipher layer around a Trojan byte stream.

mod legacy;

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::shadowsocks::{SsCipherKind, SsStream};
use legacy::{LegacyCipher, LegacyStream};

pub struct TrojanCipher(Cipher);

pub enum TrojanEncryption {
    Aead,
    Legacy,
}

enum Cipher {
    Plain,
    Aead(SsCipherKind, Vec<u8>),
    Legacy(LegacyCipher),
}

impl fmt::Debug for TrojanCipher {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = output.debug_tuple("TrojanCipher");
        match &self.0 {
            Cipher::Plain => debug.field(&"DUMMY"),
            Cipher::Aead(kind, _) => debug.field(kind),
            Cipher::Legacy(cipher) => debug.field(cipher),
        }
        .finish()
    }
}

impl TrojanCipher {
    pub fn encryption(&self) -> Option<TrojanEncryption> {
        match self.0 {
            Cipher::Plain => None,
            Cipher::Aead(..) => Some(TrojanEncryption::Aead),
            Cipher::Legacy(_) => Some(TrojanEncryption::Legacy),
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
        if method.eq_ignore_ascii_case("dummy") {
            return Ok(Self(Cipher::Plain));
        }
        if method == method.trim() {
            if let Ok(cipher) = SsCipherKind::parse(method)
                && !cipher.is_ss2022()
            {
                // The embedded mihomo cipher registry uses 20 rounds for this alias.
                let cipher = match cipher {
                    SsCipherKind::Xchacha8IetfPoly1305 => SsCipherKind::Xchacha20IetfPoly1305,
                    cipher => cipher,
                };
                let key = cipher
                    .derive_master_key(password)
                    .map_err(|error| error.to_string())?;
                return Ok(Self(Cipher::Aead(cipher, key)));
            }
            if let Some(cipher) = LegacyCipher::parse(method, password) {
                return Ok(Self(Cipher::Legacy(cipher)));
            }
        }
        Err("cipher not supported".to_owned())
    }

    pub fn wrap<IO>(&self, io: IO) -> TrojanStream<IO> {
        TrojanStream(match &self.0 {
            Cipher::Plain => Stream::Plain(io),
            Cipher::Aead(cipher, key) => {
                Stream::Aead(Box::new(SsStream::new(io, *cipher, key.clone())))
            }
            Cipher::Legacy(cipher) => {
                Stream::Legacy(Box::new(LegacyStream::new(io, cipher.clone())))
            }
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
