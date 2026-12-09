//! Legacy Shadowsocks stream ciphers use an independent IV in each TCP
//! direction and a fresh cipher for each UDP datagram.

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
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::socks5::SocksAddr;

use super::evp_bytes_to_key_md5;

const MAX_IV_LEN: usize = 24;
const MAX_PACKET_LEN: usize = 64 * 1024;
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

impl Kind {
    fn parse(method: &str) -> Option<Self> {
        match method.to_ascii_uppercase().as_str() {
            "AES-128-CTR" => Some(Self::AesCtr(AesSize::Aes128)),
            "AES-192-CTR" => Some(Self::AesCtr(AesSize::Aes192)),
            "AES-256-CTR" => Some(Self::AesCtr(AesSize::Aes256)),
            "AES-128-CFB" => Some(Self::AesCfb(AesSize::Aes128)),
            "AES-192-CFB" => Some(Self::AesCfb(AesSize::Aes192)),
            "AES-256-CFB" => Some(Self::AesCfb(AesSize::Aes256)),
            "RC4-MD5" => Some(Self::Rc4Md5),
            "CHACHA20" => Some(Self::ChaCha20Legacy),
            "CHACHA20-IETF" => Some(Self::ChaCha20Ietf),
            "XCHACHA20" => Some(Self::XChaCha20),
            _ => None,
        }
    }
}

type Transform = Box<dyn FnMut(&mut [u8]) -> io::Result<()> + Send + Sync>;

/// A legacy Shadowsocks method and its password-derived key.
#[derive(Clone)]
pub struct LegacyCipher {
    kind: Kind,
    key: Vec<u8>,
}

impl fmt::Debug for LegacyCipher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(formatter)
    }
}

impl LegacyCipher {
    #[must_use]
    pub fn supports(method: &str) -> bool {
        Kind::parse(method).is_some()
    }

    #[must_use]
    pub fn parse(method: &str, password: impl AsRef<[u8]>) -> Option<Self> {
        let kind = Kind::parse(method)?;
        let key_len = match kind {
            Kind::AesCtr(AesSize::Aes128) | Kind::AesCfb(AesSize::Aes128) | Kind::Rc4Md5 => 16,
            Kind::AesCtr(AesSize::Aes192) | Kind::AesCfb(AesSize::Aes192) => 24,
            _ => 32,
        };
        let key = evp_bytes_to_key_md5(password.as_ref(), key_len);
        Some(Self { kind, key })
    }

    pub(super) fn with_key(method: &str, key: Vec<u8>) -> Option<Self> {
        let kind = Kind::parse(method)?;
        Some(Self { kind, key })
    }

    pub fn wrap<IO>(&self, io: IO) -> LegacyStream<IO> {
        LegacyStream::new(io, self.clone())
    }

    pub(crate) fn key(&self) -> &[u8] {
        &self.key
    }

    /// Writes the encrypted Shadowsocks destination and returns the connected stream.
    pub async fn connect<IO: AsyncWrite + Unpin>(
        &self,
        io: IO,
        target: &SocksAddr,
    ) -> io::Result<LegacyStream<IO>> {
        let mut stream = self.wrap(io);
        stream.write_all(&target.to_bytes()?).await?;
        stream.flush().await?;
        Ok(stream)
    }

    /// Reads the encrypted Shadowsocks destination and returns the accepted stream.
    pub async fn accept<IO: AsyncRead + Unpin>(
        &self,
        io: IO,
    ) -> io::Result<(LegacyStream<IO>, SocksAddr)> {
        let mut stream = self.wrap(io);
        let target = SocksAddr::read_async(&mut stream).await?;
        Ok((stream, target))
    }

    pub fn encrypt_udp(&self, target: &SocksAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut packet = self.udp_iv();
        target.encode(&mut packet)?;
        packet.extend_from_slice(payload);
        self.seal_udp(packet)
    }

    /// Encrypts an already framed SSR datagram.
    pub fn encrypt_udp_bytes(&self, body: &[u8]) -> io::Result<Vec<u8>> {
        let mut packet = self.udp_iv();
        packet.extend_from_slice(body);
        self.seal_udp(packet)
    }

    fn udp_iv(&self) -> Vec<u8> {
        let mut packet = vec![0; self.iv_len()];
        rand::rng().fill(packet.as_mut_slice());
        packet
    }

    fn seal_udp(&self, mut packet: Vec<u8>) -> io::Result<Vec<u8>> {
        if packet.len() > MAX_PACKET_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "short buffer"));
        }
        let iv_len = self.iv_len();
        let (iv, plaintext) = packet.split_at_mut(iv_len);
        self.transform(iv, true)(plaintext)?;
        Ok(packet)
    }

    pub fn decrypt_udp(&self, packet: &[u8]) -> io::Result<(SocksAddr, Vec<u8>)> {
        let mut body = self.decrypt_udp_bytes(packet)?;
        let (target, consumed) = SocksAddr::decode_slice(&body)?;
        body.drain(..consumed);
        Ok((target, body))
    }

    /// Decrypts the complete datagram body for SSR authentication.
    pub fn decrypt_udp_bytes(&self, packet: &[u8]) -> io::Result<Vec<u8>> {
        let (iv, ciphertext) = packet.split_at_checked(self.iv_len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short Shadowsocks stream UDP IV",
            )
        })?;
        let mut body = ciphertext.to_vec();
        self.transform(iv, false)(&mut body)?;
        Ok(body)
    }

    /// Decrypts into the socket's receive buffer and returns the plaintext after the IV.
    pub fn decrypt_udp_in_place<'a>(&self, packet: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        let (iv, body) = packet.split_at_mut_checked(self.iv_len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short Shadowsocks stream UDP IV",
            )
        })?;
        self.transform(iv, false)(body)?;
        Ok(body)
    }

    pub(crate) fn iv_len(&self) -> usize {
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
                    .expect("Shadowsocks key and IV match the cipher");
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
    stream_transform(C::new_from_slices(key, iv).expect("Shadowsocks key and IV match the cipher"))
}

fn stream_transform(mut cipher: impl StreamCipher + Send + Sync + 'static) -> Transform {
    Box::new(move |data| {
        cipher
            .try_apply_keystream(data)
            .map_err(|_| io::Error::other("Shadowsocks stream cipher exhausted"))
    })
}

fn cfb<C: BlockCipherEncrypt + KeyInit + Send + Sync + 'static>(
    key: &[u8],
    iv: &[u8],
    encrypt: bool,
) -> Transform {
    if encrypt {
        let mut cipher = BufEncryptor::<C>::new_from_slices(key, iv)
            .expect("Shadowsocks key and IV match AES-CFB");
        Box::new(move |data| {
            cipher.encrypt(data);
            Ok(())
        })
    } else {
        let mut cipher = BufDecryptor::<C>::new_from_slices(key, iv)
            .expect("Shadowsocks key and IV match AES-CFB");
        Box::new(move |data| {
            cipher.decrypt(data);
            Ok(())
        })
    }
}

/// A byte stream with independent read and write cipher state.
pub struct LegacyStream<IO> {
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
    fn new(io: IO, cipher: LegacyCipher) -> Self {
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

    // SSR authenticates the same IV queued for the first encrypted write.
    pub(crate) fn prepare_write_iv(&mut self) -> &[u8] {
        debug_assert!(self.writer.is_none() && self.pending.is_empty());
        self.pending.resize(self.cipher.iv_len(), 0);
        rand::rng().fill(self.pending.as_mut_slice());
        self.writer = Some(self.cipher.transform(&self.pending, true));
        &self.pending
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
                            "partial Shadowsocks stream IV",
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
            .expect("Shadowsocks stream reader initialized");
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
        if stream.writer.is_none() {
            stream.prepare_write_iv();
        }
        if input.is_empty() {
            // An explicit first zero-length write still sends the IV in the original.
            ready!(stream.poll_send_pending(cx))?;
            return Poll::Ready(Ok(0));
        }
        let offset = stream.pending.len();
        let len = input.len().min(WRITE_CHUNK_LEN);
        stream.pending.extend_from_slice(&input[..len]);
        let transform = stream
            .writer
            .as_mut()
            .expect("Shadowsocks stream writer initialized");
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

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use sha2::Sha256;
    use tokio::io::AsyncReadExt;

    use super::*;

    const VECTORS: &str =
        include_str!("../../../../rust/app-cases/fixtures/shadowstream-vectors.txt");
    const STREAM_WRITES: [usize; 11] = [0, 1, 15, 16, 17, 63, 64, 65, 2047, 2048, 16385];

    fn pattern(size: usize, seed: usize) -> Vec<u8> {
        (0..size).map(|index| (index * 67 + seed) as u8).collect()
    }

    #[tokio::test]
    async fn stream_matches_go_after_short_io_cancelled_read_and_half_close() {
        let mut count = 0;
        for row in VECTORS
            .lines()
            .filter_map(|line| line.strip_prefix("stream "))
        {
            let mut fields = row.split_whitespace();
            let method = fields.next().unwrap();
            let password = hex::decode(fields.next().unwrap()).unwrap();
            let iv = hex::decode(fields.next().unwrap()).unwrap();
            let fingerprint = fields.next().unwrap();
            let cipher = LegacyCipher::parse(method, password).unwrap();
            let (sender, mut capture) = tokio::io::duplex(31);
            let mut writer = cipher.wrap(sender);
            writer.pending.extend_from_slice(&iv);
            writer.writer = Some(cipher.transform(&iv, true));
            let payloads: Vec<_> = STREAM_WRITES
                .into_iter()
                .enumerate()
                .map(|(index, len)| pattern(len, index))
                .collect();
            let send = async {
                for payload in &payloads {
                    writer.write_all(payload).await.unwrap();
                }
                writer.shutdown().await.unwrap();
            };
            let mut wire = Vec::new();
            let ((), read) = tokio::join!(send, capture.read_to_end(&mut wire));
            read.unwrap();
            assert_eq!(hex::encode(Sha256::digest(&wire)), fingerprint, "{method}");

            let (mut peer, receiver) = tokio::io::duplex(19);
            let mut reader = cipher.wrap(receiver);
            peer.write_all(&wire[..3]).await.unwrap();
            let first = poll_fn(|cx| {
                let mut byte = [0];
                Poll::Ready(Pin::new(&mut reader).poll_read(cx, &mut ReadBuf::new(&mut byte)))
            })
            .await;
            assert!(first.is_pending(), "{method}");
            let forward = async {
                peer.write_all(&wire[3..]).await.unwrap();
                peer.shutdown().await.unwrap();
            };
            let mut plain = Vec::new();
            let ((), read) = tokio::join!(forward, reader.read_to_end(&mut plain));
            read.unwrap();
            assert_eq!(plain, payloads.concat(), "{method}");
            count += 1;
        }
        assert_eq!(count, 10);
    }

    #[test]
    fn datagrams_match_go_and_decrypt_in_the_receive_buffer() {
        let mut count = 0;
        for row in VECTORS
            .lines()
            .filter_map(|line| line.strip_prefix("datagram "))
        {
            let mut fields = row.split_whitespace();
            let method = fields.next().unwrap();
            let password = hex::decode(fields.next().unwrap()).unwrap();
            let iv = hex::decode(fields.next().unwrap()).unwrap();
            let payload = pattern(fields.next().unwrap().parse().unwrap(), 91);
            let fingerprint = fields.next().unwrap();
            let cipher = LegacyCipher::parse(method, password).unwrap();
            let mut packet = iv.clone();
            packet.extend_from_slice(&payload);
            let mut wire = cipher.seal_udp(packet).unwrap();
            assert_eq!(hex::encode(Sha256::digest(&wire)), fingerprint, "{method}");
            assert_eq!(
                cipher.decrypt_udp_in_place(&mut wire).unwrap(),
                payload,
                "{method}"
            );
            assert_eq!(&wire[..iv.len()], &iv, "{method}");
            count += 1;
        }
        assert_eq!(count, 60);
    }

    #[tokio::test]
    async fn explicit_empty_first_write_sends_the_iv_once() {
        let cipher = LegacyCipher::parse("AES-128-CFB", "secret").unwrap();
        let (client, mut peer) = tokio::io::duplex(32);
        let mut stream = cipher.wrap(client);
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        assert_eq!(stream.write(&[]).await.unwrap(), 0);
        stream.shutdown().await.unwrap();
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire.len(), cipher.iv_len());
    }

    #[tokio::test]
    async fn stream_wrappers_preserve_data_across_fragmented_io() {
        let cipher = LegacyCipher::parse("aes-192-cfb", "secret").unwrap();
        let target = SocksAddr::parse_host_port("localhost", 8080);
        let (left, right) = tokio::io::duplex(5);

        let client = async {
            let mut stream = cipher.connect(left, &target).await.unwrap();
            stream.write_all(b"request").await.unwrap();
            stream.flush().await.unwrap();
            let mut response = [0; 8];
            stream.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"response");
        };
        let server = async {
            let (mut stream, address) = cipher.accept(right).await.unwrap();
            assert_eq!(address, target);
            let mut request = [0; 7];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"request");
            stream.write_all(b"response").await.unwrap();
            stream.flush().await.unwrap();
        };
        tokio::join!(client, server);
    }

    #[test]
    fn datagrams_use_independent_ivs_and_keep_empty_payloads() {
        let cipher = LegacyCipher::parse("CHACHA20-IETF", "secret").unwrap();
        let target = SocksAddr::parse_host_port("::1", 53);
        let first = cipher.encrypt_udp(&target, &[]).unwrap();
        let second = cipher.encrypt_udp(&target, &[]).unwrap();
        assert_ne!(&first[..12], &second[..12]);
        assert_eq!(
            cipher.decrypt_udp(&first).unwrap(),
            (target.clone(), vec![])
        );
        assert_eq!(cipher.decrypt_udp(&second).unwrap(), (target, vec![]));
        assert!(cipher.decrypt_udp(&first[..11]).is_err());
        assert_eq!(
            cipher
                .encrypt_udp_bytes(&vec![0; MAX_PACKET_LEN])
                .unwrap_err()
                .to_string(),
            "short buffer",
        );
    }
}
