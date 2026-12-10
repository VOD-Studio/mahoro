use std::fmt;
use std::io;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use aes::cipher::StreamCipher;
use ml_kem::ml_kem_768::{Ciphertext, EncapsulationKey};
use ml_kem::{Decapsulate, Encapsulate, Kem, KeyExport, MlKem768, TryKeyInit};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

use super::factory::{PaddingSpec, XorMode};
use super::kdf::{
    AeadCipher, Aes256Ctr, MAX_NONCE, XorStream, decode_length, encode_length,
    has_aes_gcm_hardware_support, new_ctr,
};
use super::stream::{EncryptionStream, StreamTransport};
use super::{MLKEM768_CIPHERTEXT_LEN, MLKEM768_CLIENT_LEN, X25519_PASSWORD_SIZE};

enum NfsPublicKey {
    X25519(PublicKey),
    MlKem768(Box<EncapsulationKey>),
}

struct CachedSession {
    expire: Instant,
    pfs_key: [u8; 64],
    ticket: [u8; 16],
}

/// Reusable VLESS encryption client configuration and 0-RTT session ticket cache.
pub struct ClientInstance {
    nfs_pkeys: Vec<NfsPublicKey>,
    nfs_pkeys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: XorMode,
    seconds: u32,
    padding: PaddingSpec,
    session: RwLock<Option<CachedSession>>,
}

impl fmt::Debug for ClientInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientInstance")
            .field("relays", &self.nfs_pkeys.len())
            .field("relays_length", &self.relays_length)
            .field("xor_mode", &self.xor_mode)
            .field("seconds", &self.seconds)
            .finish_non_exhaustive()
    }
}

impl ClientInstance {
    /// Parses a VLESS `encryption` string into an optional client instance.
    pub fn parse(encryption: &str) -> Result<Option<Self>, String> {
        super::parse_client(encryption)
    }

    pub(crate) fn init(
        nfs_pkeys_bytes: Vec<Vec<u8>>,
        xor_mode: XorMode,
        seconds: u32,
        padding: &str,
    ) -> Result<Self, String> {
        if nfs_pkeys_bytes.is_empty() {
            return Err("empty nfsPKeysBytes".to_owned());
        }
        let mut nfs_pkeys = Vec::with_capacity(nfs_pkeys_bytes.len());
        let mut hash32s = Vec::with_capacity(nfs_pkeys_bytes.len());
        let mut relays_length = 0usize;
        for key_bytes in &nfs_pkeys_bytes {
            if key_bytes.len() == X25519_PASSWORD_SIZE {
                let raw: [u8; 32] = key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid X25519 public key length".to_owned())?;
                nfs_pkeys.push(NfsPublicKey::X25519(PublicKey::from(raw)));
                relays_length += 32 + 32;
            } else {
                let ek = EncapsulationKey::new_from_slice(key_bytes)
                    .map_err(|err| format!("invalid ML-KEM-768 encapsulation key: {err:?}"))?;
                nfs_pkeys.push(NfsPublicKey::MlKem768(Box::new(ek)));
                relays_length += MLKEM768_CIPHERTEXT_LEN + 32;
            }
            hash32s.push(*blake3::hash(key_bytes).as_bytes());
        }
        relays_length -= 32;
        let padding = PaddingSpec::parse(padding)?;
        Ok(Self {
            nfs_pkeys,
            nfs_pkeys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds,
            padding,
            session: RwLock::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn metadata(&self) -> (XorMode, u32, usize, usize, usize) {
        (
            self.xor_mode,
            self.seconds,
            self.relays_length,
            self.padding.lens.len(),
            self.padding.gaps.len(),
        )
    }

    pub(crate) fn invalidate_ticket(&self, united_key: &[u8]) {
        if let Ok(mut guard) = self.session.write()
            && let Some(cached) = guard.as_ref()
            && united_key.starts_with(&cached.pfs_key)
        {
            *guard = None;
        }
    }

    /// Performs the client VLESS encryption handshake (0-RTT if a valid ticket is cached, else 1-RTT).
    pub async fn handshake<IO: AsyncRead + AsyncWrite + Unpin + Send>(
        self: &Arc<Self>,
        io: IO,
    ) -> io::Result<EncryptionStream<IO>> {
        self.handshake_with_aes(io, has_aes_gcm_hardware_support())
            .await
    }

    /// Performs the client handshake with an explicit AEAD backend choice (`true` = AES-256-GCM, `false` = ChaCha20-Poly1305).
    pub async fn handshake_with_aes<IO: AsyncRead + AsyncWrite + Unpin + Send>(
        self: &Arc<Self>,
        mut io: IO,
        use_aes: bool,
    ) -> io::Result<EncryptionStream<IO>> {
        let iv_and_relays_len = 16 + self.relays_length;
        let pfs_kex_len = 18 + MLKEM768_CLIENT_LEN + 32 + 16;
        let (padding_length, mut padding_lens, padding_gaps) = self.padding.create();
        let mut client_hello = vec![0u8; iv_and_relays_len + pfs_kex_len + padding_length];

        let mut iv = [0u8; 16];
        getrandom::fill(&mut iv).map_err(|err| io::Error::other(err.to_string()))?;
        client_hello[..16].copy_from_slice(&iv);

        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut offset = 16usize;
        for (j, key) in self.nfs_pkeys.iter().enumerate() {
            let index = match key {
                NfsPublicKey::X25519(peer_pub) => {
                    let mut secret_bytes = [0u8; 32];
                    getrandom::fill(&mut secret_bytes)
                        .map_err(|err| io::Error::other(err.to_string()))?;
                    let secret = StaticSecret::from(secret_bytes);
                    let public = PublicKey::from(&secret);
                    client_hello[offset..offset + 32].copy_from_slice(public.as_bytes());
                    let shared = secret.diffie_hellman(peer_pub);
                    if !shared.was_contributory() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "crypto/ecdh: bad X25519 remote ECDH input: low order point",
                        ));
                    }
                    nfs_key = *shared.as_bytes();
                    32
                }
                NfsPublicKey::MlKem768(ek) => {
                    let (ct, ss) = ek.encapsulate();
                    client_hello[offset..offset + MLKEM768_CIPHERTEXT_LEN]
                        .copy_from_slice(ct.as_slice());
                    nfs_key.copy_from_slice(ss.as_slice());
                    MLKEM768_CIPHERTEXT_LEN
                }
            };
            if self.xor_mode != XorMode::Native {
                let mut ctr = new_ctr(&self.nfs_pkeys_bytes[j], &iv);
                ctr.apply_keystream(&mut client_hello[offset..offset + index]);
            }
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.apply_keystream(&mut client_hello[offset..offset + 32]);
            }
            if j + 1 == self.nfs_pkeys.len() {
                break;
            }
            let mut next_ctr = new_ctr(&nfs_key, &iv);
            let hash_slice = &mut client_hello[offset + index..offset + index + 32];
            hash_slice.copy_from_slice(&self.hash32s[j + 1]);
            next_ctr.apply_keystream(hash_slice);
            last_ctr = Some(next_ctr);
            offset += index + 32;
        }

        let mut nfs_aead = AeadCipher::new(&iv, &nfs_key, use_aes);

        // 0-RTT path when enabled and a non-expired ticket is cached.
        if self.seconds > 0 {
            let cached = self.session.read().ok().and_then(|guard| {
                guard.as_ref().and_then(|session| {
                    (Instant::now() < session.expire).then_some((session.pfs_key, session.ticket))
                })
            });
            if let Some((pfs_key, ticket)) = cached {
                let mut united_key = [0u8; 96];
                united_key[..64].copy_from_slice(&pfs_key);
                united_key[64..].copy_from_slice(&nfs_key);

                let enc_len = nfs_aead.seal(None, &encode_length(32), &[])?;
                let enc_ticket = nfs_aead.seal(None, &ticket, &[])?;

                let mut pre_write = Vec::with_capacity(iv_and_relays_len + 18 + 32);
                pre_write.extend_from_slice(&client_hello[..iv_and_relays_len]);
                pre_write.extend_from_slice(&enc_len);
                pre_write.extend_from_slice(&enc_ticket);

                let aead = AeadCipher::new(&enc_ticket, &united_key, use_aes);
                let transport = if self.xor_mode == XorMode::Random {
                    StreamTransport::Xor(Box::new(XorStream::new(
                        io,
                        new_ctr(&united_key, &iv),
                        None,
                        pre_write.len(),
                        16,
                    )))
                } else {
                    StreamTransport::Raw(io)
                };
                return Ok(EncryptionStream::new_client_0rtt(
                    transport,
                    use_aes,
                    Arc::clone(self),
                    united_key,
                    pre_write,
                    aead,
                ));
            }
        }

        // 1-RTT handshake
        let enc_pfs_len = nfs_aead.seal(None, &encode_length(pfs_kex_len - 18), &[])?;
        let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
        let mut x25519_secret_bytes = [0u8; 32];
        getrandom::fill(&mut x25519_secret_bytes)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let x25519_sk = StaticSecret::from(x25519_secret_bytes);
        let x25519_pk = PublicKey::from(&x25519_sk);

        let mut pfs_public_key = Vec::with_capacity(MLKEM768_CLIENT_LEN + 32);
        pfs_public_key.extend_from_slice(mlkem_ek.to_bytes().as_slice());
        pfs_public_key.extend_from_slice(x25519_pk.as_bytes());
        let enc_pfs_pub = nfs_aead.seal(None, &pfs_public_key, &[])?;

        let pfs_start = iv_and_relays_len;
        client_hello[pfs_start..pfs_start + 18].copy_from_slice(&enc_pfs_len);
        client_hello[pfs_start + 18..pfs_start + pfs_kex_len].copy_from_slice(&enc_pfs_pub);

        let pad_start = pfs_start + pfs_kex_len;
        let enc_pad_len = nfs_aead.seal(None, &encode_length(padding_length - 18), &[])?;
        let pad_zeros = vec![0u8; padding_length - 34];
        let enc_pad = nfs_aead.seal(None, &pad_zeros, &[])?;
        client_hello[pad_start..pad_start + 18].copy_from_slice(&enc_pad_len);
        client_hello[pad_start + 18..pad_start + padding_length].copy_from_slice(&enc_pad);

        // Send ClientHello in fragmented chunks with optional timing gaps.
        padding_lens[0] += iv_and_relays_len + pfs_kex_len;
        let mut written = 0usize;
        for (idx, chunk_len) in padding_lens.iter().copied().enumerate() {
            if chunk_len > 0 {
                let end = (written + chunk_len).min(client_hello.len());
                io.write_all(&client_hello[written..end]).await?;
                io.flush().await?;
                written = end;
            }
            if let Some(&gap) = padding_gaps.get(idx)
                && !gap.is_zero()
            {
                tokio::time::sleep(gap).await;
            }
        }
        if written < client_hello.len() {
            io.write_all(&client_hello[written..]).await?;
            io.flush().await?;
        }

        // Receive ServerHello PFS key exchange (1088 + 32 + 16 = 1136 bytes).
        let mut enc_server_pfs = vec![0u8; MLKEM768_CIPHERTEXT_LEN + 32 + 16];
        io.read_exact(&mut enc_server_pfs).await?;
        let server_pfs = nfs_aead.open(Some(MAX_NONCE), &enc_server_pfs, &[])?;
        let ct: &Ciphertext = server_pfs[..MLKEM768_CIPHERTEXT_LEN]
            .try_into()
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "short ML-KEM-768 ciphertext")
            })?;
        let mlkem_ss = mlkem_dk.decapsulate(ct);
        let peer_x25519_bytes: [u8; 32] = server_pfs
            [MLKEM768_CIPHERTEXT_LEN..MLKEM768_CIPHERTEXT_LEN + 32]
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "short X25519 public key"))?;
        let peer_x25519 = PublicKey::from(peer_x25519_bytes);
        let x25519_ss = x25519_sk.diffie_hellman(&peer_x25519);
        if !x25519_ss.was_contributory() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "crypto/ecdh: bad X25519 remote ECDH input: low order point",
            ));
        }

        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_ss.as_slice());
        pfs_key[32..].copy_from_slice(x25519_ss.as_bytes());
        let mut united_key = [0u8; 96];
        united_key[..64].copy_from_slice(&pfs_key);
        united_key[64..].copy_from_slice(&nfs_key);

        let aead = AeadCipher::new(&pfs_public_key, &united_key, use_aes);
        let mut peer_aead = AeadCipher::new(
            &server_pfs[..MLKEM768_CIPHERTEXT_LEN + 32],
            &united_key,
            use_aes,
        );

        // Receive encrypted ticket (32 bytes -> 16-byte plaintext).
        let mut enc_ticket = [0u8; 32];
        io.read_exact(&mut enc_ticket).await?;
        let ticket_plain = peer_aead.open(None, &enc_ticket, &[])?;
        let ticket: [u8; 16] = ticket_plain
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ticket length"))?;
        let ticket_seconds = decode_length(&[ticket[0], ticket[1]]);
        if self.seconds > 0
            && ticket_seconds > 0
            && let Ok(mut guard) = self.session.write()
        {
            *guard = Some(CachedSession {
                expire: Instant::now() + Duration::from_secs(ticket_seconds as u64),
                pfs_key,
                ticket,
            });
        }

        // Receive encrypted server padding length (18 bytes -> 2-byte plaintext).
        let mut enc_pad_len = [0u8; 18];
        io.read_exact(&mut enc_pad_len).await?;
        let pad_len_plain = peer_aead.open(None, &enc_pad_len, &[])?;
        let peer_padding_len = decode_length(&[pad_len_plain[0], pad_len_plain[1]]);

        let transport = if self.xor_mode == XorMode::Random {
            StreamTransport::Xor(Box::new(XorStream::new(
                io,
                new_ctr(&united_key, &iv),
                Some(new_ctr(&united_key, &ticket)),
                0,
                peer_padding_len,
            )))
        } else {
            StreamTransport::Raw(io)
        };
        Ok(EncryptionStream::new_client_1rtt(
            transport,
            use_aes,
            united_key,
            aead,
            peer_aead,
            peer_padding_len,
        ))
    }
}
