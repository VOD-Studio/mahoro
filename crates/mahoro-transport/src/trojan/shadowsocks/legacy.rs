use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use aes::cipher::{BlockCipherEncrypt, KeyInit, KeyIvInit, StreamCipher};
use aes::{Aes128, Aes192, Aes256};
use cfb_mode::{BufDecryptor, BufEncryptor};
use chacha20::{ChaCha20Legacy, ChaCha20LegacyCore, R20, hchacha};
use ctr::Ctr128BE;
use md5::{Digest, Md5};
use rand::RngExt;
use rc4::Rc4;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::shadowsocks::evp_bytes_to_key_md5;

const MAX_IV_LEN: usize = 24;
const WRITE_CHUNK_LEN: usize = 16 * 1024;

#[derive(Clone, Copy, Debug)]
enum AesSize {
    Aes128,
    Aes192,
    Aes256,
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    AesCtr(AesSize),
    AesCfb(AesSize),
    Rc4Md5,
    ChaCha20Legacy,
    ChaCha20Ietf,
    XChaCha20,
}

type Transform = Box<dyn FnMut(&mut [u8]) -> io::Result<()> + Send + Sync>;

#[derive(Clone)]
pub(super) struct LegacyCipher {
    kind: Kind,
    key: Vec<u8>,
}

impl fmt::Debug for LegacyCipher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(formatter)
    }
}

impl LegacyCipher {
    pub(super) fn parse(method: &str, password: &str) -> Option<Self> {
        let kind = match method.to_ascii_uppercase().as_str() {
            "AES-128-CTR" => Kind::AesCtr(AesSize::Aes128),
            "AES-192-CTR" => Kind::AesCtr(AesSize::Aes192),
            "AES-256-CTR" => Kind::AesCtr(AesSize::Aes256),
            "AES-128-CFB" => Kind::AesCfb(AesSize::Aes128),
            "AES-192-CFB" => Kind::AesCfb(AesSize::Aes192),
            "AES-256-CFB" => Kind::AesCfb(AesSize::Aes256),
            "RC4-MD5" => Kind::Rc4Md5,
            "CHACHA20" => Kind::ChaCha20Legacy,
            "CHACHA20-IETF" => Kind::ChaCha20Ietf,
            "XCHACHA20" => Kind::XChaCha20,
            _ => return None,
        };
        let key_len = match kind {
            Kind::AesCtr(AesSize::Aes128) | Kind::AesCfb(AesSize::Aes128) | Kind::Rc4Md5 => 16,
            Kind::AesCtr(AesSize::Aes192) | Kind::AesCfb(AesSize::Aes192) => 24,
            _ => 32,
        };
        let key = evp_bytes_to_key_md5(password.as_bytes(), key_len);
        Some(Self { kind, key })
    }

    fn iv_len(&self) -> usize {
        match self.kind {
            Kind::AesCtr(_) | Kind::AesCfb(_) | Kind::Rc4Md5 => 16,
            Kind::ChaCha20Legacy => 8,
            Kind::ChaCha20Ietf => 12,
            Kind::XChaCha20 => 24,
        }
    }

    fn transform(&self, iv: &[u8], encrypt: bool) -> Transform {
        let key = self.key.as_slice();
        match self.kind {
            Kind::AesCtr(AesSize::Aes128) => stream_with_iv::<Ctr128BE<Aes128>>(key, iv),
            Kind::AesCtr(AesSize::Aes192) => stream_with_iv::<Ctr128BE<Aes192>>(key, iv),
            Kind::AesCtr(AesSize::Aes256) => stream_with_iv::<Ctr128BE<Aes256>>(key, iv),
            Kind::AesCfb(AesSize::Aes128) => cfb::<Aes128>(key, iv, encrypt),
            Kind::AesCfb(AesSize::Aes192) => cfb::<Aes192>(key, iv, encrypt),
            Kind::AesCfb(AesSize::Aes256) => cfb::<Aes256>(key, iv, encrypt),
            Kind::ChaCha20Legacy => stream_with_iv::<ChaCha20Legacy>(key, iv),
            Kind::ChaCha20Ietf => {
                // Mihomo carries the low counter into the first four IV bytes.
                let high = u32::from_le_bytes(iv[..4].try_into().expect("valid IETF IV"));
                let mut cipher = ChaCha20LegacyCore::new_from_slices(key, &iv[4..])
                    .expect("Trojan-SS key and IV match the cipher");
                cipher.set_block_pos(u64::from(high) << 32);
                stream_transform(ChaCha20Legacy::from_core(cipher))
            }
            Kind::XChaCha20 => {
                let key = key.try_into().expect("valid XChaCha20 key");
                let prefix = iv[..16].try_into().expect("valid XChaCha20 IV");
                let subkey = hchacha::<R20>(key, prefix);
                stream_with_iv::<ChaCha20Legacy>(&subkey, &iv[16..])
            }
            Kind::Rc4Md5 => {
                let digest = Md5::new().chain_update(key).chain_update(iv).finalize();
                let cipher = Rc4::new_from_slice(&digest).expect("MD5 is a valid RC4 key size");
                stream_transform(cipher)
            }
        }
    }
}

fn stream_with_iv<C: KeyIvInit + StreamCipher + Send + Sync + 'static>(
    key: &[u8],
    iv: &[u8],
) -> Transform {
    stream_transform(C::new_from_slices(key, iv).expect("Trojan-SS key and IV match the cipher"))
}

fn stream_transform(mut cipher: impl StreamCipher + Send + Sync + 'static) -> Transform {
    Box::new(move |data| {
        cipher
            .try_apply_keystream(data)
            .map_err(|_| io::Error::other("Trojan-SS stream cipher exhausted"))
    })
}

fn cfb<C: BlockCipherEncrypt + KeyInit + Send + Sync + 'static>(
    key: &[u8],
    iv: &[u8],
    encrypt: bool,
) -> Transform {
    if encrypt {
        let mut cipher = BufEncryptor::<C>::new_from_slices(key, iv)
            .expect("Trojan-SS key and IV match AES-CFB");
        Box::new(move |data| {
            cipher.encrypt(data);
            Ok(())
        })
    } else {
        let mut cipher = BufDecryptor::<C>::new_from_slices(key, iv)
            .expect("Trojan-SS key and IV match AES-CFB");
        Box::new(move |data| {
            cipher.decrypt(data);
            Ok(())
        })
    }
}

pub(super) struct LegacyStream<IO> {
    io: IO,
    cipher: LegacyCipher,
    read_iv: [u8; MAX_IV_LEN],
    read_iv_len: usize,
    reader: Option<Transform>,
    writer: Option<Transform>,
    pending: Vec<u8>,
    sent: usize,
}

impl<IO> LegacyStream<IO> {
    pub(super) fn new(io: IO, cipher: LegacyCipher) -> Self {
        Self {
            io,
            cipher,
            read_iv: [0; MAX_IV_LEN],
            read_iv_len: 0,
            reader: None,
            writer: None,
            pending: Vec::new(),
            sent: 0,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for LegacyStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if stream.reader.is_none() {
            let iv_len = stream.cipher.iv_len();
            while stream.read_iv_len < iv_len {
                let mut iv = ReadBuf::new(&mut stream.read_iv[stream.read_iv_len..iv_len]);
                ready!(Pin::new(&mut stream.io).poll_read(cx, &mut iv))?;
                if iv.filled().is_empty() {
                    return Poll::Ready(if stream.read_iv_len == 0 {
                        Ok(())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "partial Trojan-SS IV",
                        ))
                    });
                }
                stream.read_iv_len += iv.filled().len();
            }
            stream.reader = Some(stream.cipher.transform(&stream.read_iv[..iv_len], false));
        }
        let offset = output.filled().len();
        ready!(Pin::new(&mut stream.io).poll_read(cx, output))?;
        let transform = stream
            .reader
            .as_mut()
            .expect("Trojan-SS reader initialized");
        Poll::Ready(transform(&mut output.filled_mut()[offset..]))
    }
}

impl<IO: AsyncWrite + Unpin> LegacyStream<IO> {
    fn poll_send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.pending.len() {
            let sent = ready!(Pin::new(&mut self.io).poll_write(cx, &self.pending[self.sent..]))?;
            if sent == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += sent;
        }
        self.pending.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for LegacyStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = self.get_mut();
        ready!(stream.poll_send_pending(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if stream.writer.is_none() {
            stream.pending.resize(stream.cipher.iv_len(), 0);
            rand::rng().fill(stream.pending.as_mut_slice());
            stream.writer = Some(stream.cipher.transform(&stream.pending, true));
        }
        let offset = stream.pending.len();
        let len = input.len().min(WRITE_CHUNK_LEN);
        stream.pending.extend_from_slice(&input[..len]);
        let transform = stream
            .writer
            .as_mut()
            .expect("Trojan-SS writer initialized");
        if let Err(error) = transform(&mut stream.pending[offset..]) {
            stream.pending.clear();
            return Poll::Ready(Err(error));
        }
        if let Poll::Ready(sent) = stream.poll_send_pending(cx) {
            sent?;
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send_pending(cx))?;
        Pin::new(&mut stream.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.get_mut();
        ready!(stream.poll_send_pending(cx))?;
        Pin::new(&mut stream.io).poll_shutdown(cx)
    }
}
