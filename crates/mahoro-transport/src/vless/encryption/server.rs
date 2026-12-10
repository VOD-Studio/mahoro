use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::StreamCipher;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, Encapsulate, KeyExport, TryKeyInit};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::AbortHandle;
use x25519_dalek::{PublicKey, StaticSecret};

use super::factory::{PaddingSpec, XorMode, rand_between};
use super::kdf::{
    AeadCipher, Aes256Ctr, MAX_NONCE, XorStream, decode_header, decode_length, encode_length,
    new_ctr,
};
use super::stream::{EncryptionStream, StreamTransport};
use super::{
    MLKEM768_CIPHERTEXT_LEN, MLKEM768_CLIENT_LEN, MLKEM768_SEED_LEN, X25519_PRIVATE_KEY_SIZE,
};

enum NfsSecretKey {
    X25519(StaticSecret),
    MlKem768(Box<DecapsulationKey>),
}

struct ServerSession {
    pfs_key: [u8; 64],
    nfs_keys: Mutex<HashSet<[u8; 32]>>,
}

#[derive(Default)]
struct SessionStore {
    lasts: HashMap<i64, [u8; 16]>,
    tickets: VecDeque<[u8; 16]>,
    sessions: HashMap<[u8; 16], Arc<ServerSession>>,
}

impl SessionStore {
    fn evict_minute(&mut self, minute: i64) {
        let last = self.lasts.remove(&minute);
        self.lasts.remove(&(minute - 1));
        if let Some(last_ticket) = last {
            while let Some(ticket) = self.tickets.pop_front() {
                self.sessions.remove(&ticket);
                if ticket == last_ticket {
                    break;
                }
            }
        }
    }
}

/// Reusable VLESS decryption server instance with 0-RTT ticket cache and replay protection.
pub struct ServerInstance {
    nfs_skeys: Vec<NfsSecretKey>,
    nfs_pkeys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: XorMode,
    seconds_from: i64,
    seconds_to: i64,
    padding: PaddingSpec,
    store: Arc<RwLock<SessionStore>>,
    gc_handle: Mutex<Option<AbortHandle>>,
}

impl Drop for ServerInstance {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.gc_handle.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }
}

impl fmt::Debug for ServerInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerInstance")
            .field("relays", &self.nfs_skeys.len())
            .field("relays_length", &self.relays_length)
            .field("xor_mode", &self.xor_mode)
            .field("seconds_from", &self.seconds_from)
            .field("seconds_to", &self.seconds_to)
            .finish_non_exhaustive()
    }
}

impl ServerInstance {
    /// Parses a VLESS `decryption` string into an optional server instance.
    pub fn parse(decryption: &str) -> Result<Option<Self>, String> {
        super::parse_server(decryption)
    }

    pub(crate) fn init(
        nfs_skeys_bytes: Vec<Vec<u8>>,
        xor_mode: XorMode,
        seconds_from: i64,
        seconds_to: i64,
        padding: &str,
    ) -> Result<Self, String> {
        if nfs_skeys_bytes.is_empty() {
            return Err("empty nfsSKeysBytes".to_owned());
        }
        let mut nfs_skeys = Vec::with_capacity(nfs_skeys_bytes.len());
        let mut nfs_pkeys_bytes = Vec::with_capacity(nfs_skeys_bytes.len());
        let mut hash32s = Vec::with_capacity(nfs_skeys_bytes.len());
        let mut relays_length = 0usize;
        for key_bytes in &nfs_skeys_bytes {
            if key_bytes.len() == X25519_PRIVATE_KEY_SIZE {
                let raw: [u8; 32] = key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid X25519 private key length".to_owned())?;
                let secret = StaticSecret::from(raw);
                let public = PublicKey::from(&secret).to_bytes().to_vec();
                hash32s.push(*blake3::hash(&public).as_bytes());
                nfs_pkeys_bytes.push(public);
                nfs_skeys.push(NfsSecretKey::X25519(secret));
                relays_length += 32 + 32;
            } else {
                let seed: [u8; MLKEM768_SEED_LEN] = key_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| "invalid ML-KEM-768 seed length".to_owned())?;
                let dk = DecapsulationKey::from_seed(seed.into());
                let public = dk.encapsulation_key().to_bytes().as_slice().to_vec();
                hash32s.push(*blake3::hash(&public).as_bytes());
                nfs_pkeys_bytes.push(public);
                nfs_skeys.push(NfsSecretKey::MlKem768(Box::new(dk)));
                relays_length += MLKEM768_CIPHERTEXT_LEN + 32;
            }
        }
        relays_length -= 32;
        let padding = PaddingSpec::parse(padding)?;
        Ok(Self {
            nfs_skeys,
            nfs_pkeys_bytes,
            hash32s,
            relays_length,
            xor_mode,
            seconds_from,
            seconds_to,
            padding,
            store: Arc::new(RwLock::new(SessionStore::default())),
            gc_handle: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn metadata(&self) -> (XorMode, i64, i64, usize, usize, usize) {
        (
            self.xor_mode,
            self.seconds_from,
            self.seconds_to,
            self.relays_length,
            self.padding.lens.len(),
            self.padding.gaps.len(),
        )
    }

    #[cfg(test)]
    pub(crate) fn clear_sessions(&self) {
        if let Ok(mut guard) = self.store.write() {
            guard.lasts.clear();
            guard.tickets.clear();
            guard.sessions.clear();
        }
    }

    fn ensure_gc_started(&self) {
        if self.seconds_from <= 0 && self.seconds_to <= 0 {
            return;
        }
        let Ok(mut guard) = self.gc_handle.lock() else {
            return;
        };
        if guard.is_some() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let store = Arc::clone(&self.store);
        let handle = runtime.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let minute = unix_now_secs() / 60;
                if let Ok(mut locked) = store.write() {
                    locked.evict_minute(minute);
                }
            }
        });
        *guard = Some(handle.abort_handle());
    }

    /// Performs the server VLESS decryption handshake (supports both 1-RTT and 0-RTT).
    pub async fn handshake<IO: AsyncRead + AsyncWrite + Unpin + Send>(
        &self,
        mut io: IO,
    ) -> io::Result<EncryptionStream<IO>> {
        self.ensure_gc_started();

        let mut iv_and_relays = vec![0u8; 16 + self.relays_length];
        io.read_exact(&mut iv_and_relays).await?;
        let iv: [u8; 16] = iv_and_relays[..16].try_into().expect("16-byte IV prefix");

        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Aes256Ctr> = None;
        let mut offset = 16usize;
        for (j, key) in self.nfs_skeys.iter().enumerate() {
            if let Some(ctr) = last_ctr.as_mut() {
                ctr.apply_keystream(&mut iv_and_relays[offset..offset + 32]);
            }
            let index = match key {
                NfsSecretKey::X25519(_) => 32,
                NfsSecretKey::MlKem768(_) => MLKEM768_CIPHERTEXT_LEN,
            };
            if self.xor_mode != XorMode::Native {
                let mut ctr = new_ctr(&self.nfs_pkeys_bytes[j], &iv);
                ctr.apply_keystream(&mut iv_and_relays[offset..offset + index]);
            }
            match key {
                NfsSecretKey::X25519(secret) => {
                    let pub_bytes: [u8; 32] = iv_and_relays[offset..offset + 32]
                        .try_into()
                        .expect("32-byte X25519 public key");
                    if pub_bytes[31] > 127 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "the highest bit of the last byte of the peer-sent X25519 public key is not 0",
                        ));
                    }
                    let shared = secret.diffie_hellman(&PublicKey::from(pub_bytes));
                    if !shared.was_contributory() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "crypto/ecdh: bad X25519 remote ECDH input: low order point",
                        ));
                    }
                    nfs_key = *shared.as_bytes();
                }
                NfsSecretKey::MlKem768(dk) => {
                    let ct: &Ciphertext = iv_and_relays[offset..offset + MLKEM768_CIPHERTEXT_LEN]
                        .try_into()
                        .expect("1088-byte ML-KEM-768 ciphertext");
                    let ss = dk.decapsulate(ct);
                    nfs_key.copy_from_slice(ss.as_slice());
                }
            }
            if j + 1 == self.nfs_skeys.len() {
                break;
            }
            offset += index;
            let mut next_ctr = new_ctr(&nfs_key, &iv);
            let hash_slice = &mut iv_and_relays[offset..offset + 32];
            next_ctr.apply_keystream(hash_slice);
            if hash_slice != self.hash32s[j + 1] {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected hash32: {hash_slice:?}"),
                ));
            }
            last_ctr = Some(next_ctr);
            offset += 32;
        }

        // Auto-detect AES-256-GCM vs ChaCha20-Poly1305 from the first encrypted length block.
        let mut use_aes = true;
        let mut nfs_aead = AeadCipher::new(&iv, &nfs_key, use_aes);
        let mut enc_len = [0u8; 18];
        io.read_exact(&mut enc_len).await?;
        let dec_len = match nfs_aead.open(None, &enc_len, &[]) {
            Ok(plain) => plain,
            Err(_) => {
                use_aes = false;
                nfs_aead = AeadCipher::new(&iv, &nfs_key, use_aes);
                nfs_aead.open(None, &enc_len, &[])?
            }
        };
        let length = decode_length(&[dec_len[0], dec_len[1]]);

        // 0-RTT path (`length == 32`).
        if length == 32 {
            if self.seconds_from == 0 && self.seconds_to == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "0-RTT is not allowed",
                ));
            }
            let mut enc_ticket = [0u8; 32];
            io.read_exact(&mut enc_ticket).await?;
            let ticket_plain = nfs_aead.open(None, &enc_ticket, &[])?;
            let ticket: [u8; 16] = ticket_plain
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ticket length"))?;

            let session = self
                .store
                .read()
                .ok()
                .and_then(|guard| guard.sessions.get(&ticket).cloned());
            let Some(session) = session else {
                // Send random noise failing `decode_header` so the client invalidates its ticket.
                let noise_len = rand_between(1279, 2279) as usize;
                let mut noises = vec![0u8; noise_len];
                loop {
                    getrandom::fill(&mut noises)
                        .map_err(|err| io::Error::other(err.to_string()))?;
                    let first_five: [u8; 5] = noises[..5].try_into().expect("noise >= 1279 bytes");
                    if decode_header(&first_five).1.is_err() {
                        break;
                    }
                }
                let _ = io.write_all(&noises).await;
                let _ = io.flush().await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "expired ticket",
                ));
            };

            let inserted = session
                .nfs_keys
                .lock()
                .map(|mut set| set.insert(nfs_key))
                .unwrap_or(false);
            if !inserted {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "replay detected",
                ));
            }

            let mut united_key = [0u8; 96];
            united_key[..64].copy_from_slice(&session.pfs_key);
            united_key[64..].copy_from_slice(&nfs_key);

            let mut server_random = [0u8; 16];
            getrandom::fill(&mut server_random).map_err(|err| io::Error::other(err.to_string()))?;
            let aead = AeadCipher::new(&server_random, &united_key, use_aes);
            let peer_aead = AeadCipher::new(&enc_ticket, &united_key, use_aes);
            let transport = if self.xor_mode == XorMode::Random {
                StreamTransport::Xor(Box::new(XorStream::new(
                    io,
                    new_ctr(&united_key, &server_random),
                    Some(new_ctr(&united_key, &iv)),
                    16,
                    0,
                )))
            } else {
                StreamTransport::Raw(io)
            };
            return Ok(EncryptionStream::new_server(
                transport,
                use_aes,
                united_key,
                Some(server_random.to_vec()),
                aead,
                peer_aead,
            ));
        }

        // 1-RTT path
        if length < MLKEM768_CLIENT_LEN + 32 + 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too short length",
            ));
        }
        let mut enc_client_pfs = vec![0u8; length];
        io.read_exact(&mut enc_client_pfs).await?;
        let client_pfs = nfs_aead.open(None, &enc_client_pfs, &[])?;

        let ek = EncapsulationKey::new_from_slice(&client_pfs[..MLKEM768_CLIENT_LEN]).map_err(
            |err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid ML-KEM-768 encapsulation key: {err:?}"),
                )
            },
        )?;
        let (encap_pfs_ct, mlkem_ss) = ek.encapsulate();

        let peer_x25519_bytes: [u8; 32] = client_pfs[MLKEM768_CLIENT_LEN..MLKEM768_CLIENT_LEN + 32]
            .try_into()
            .expect("32-byte X25519 key");
        let peer_x25519 = PublicKey::from(peer_x25519_bytes);
        let mut x25519_secret_bytes = [0u8; 32];
        getrandom::fill(&mut x25519_secret_bytes)
            .map_err(|err| io::Error::other(err.to_string()))?;
        let x25519_sk = StaticSecret::from(x25519_secret_bytes);
        let x25519_pk = PublicKey::from(&x25519_sk);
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

        let mut server_pfs_pub = Vec::with_capacity(MLKEM768_CIPHERTEXT_LEN + 32);
        server_pfs_pub.extend_from_slice(encap_pfs_ct.as_slice());
        server_pfs_pub.extend_from_slice(x25519_pk.as_bytes());

        let mut aead = AeadCipher::new(&server_pfs_pub, &united_key, use_aes);
        let peer_aead = AeadCipher::new(
            &client_pfs[..MLKEM768_CLIENT_LEN + 32],
            &united_key,
            use_aes,
        );

        let mut ticket = [0u8; 16];
        getrandom::fill(&mut ticket).map_err(|err| io::Error::other(err.to_string()))?;
        let seconds = if self.seconds_to == 0 {
            self.seconds_from * rand_between(50, 100) / 100
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        };
        ticket[..2].copy_from_slice(&encode_length(seconds as usize));
        if seconds > 0
            && let Ok(mut guard) = self.store.write()
        {
            let expiry_minute = (unix_now_secs() + self.seconds_from.max(self.seconds_to)) / 60 + 2;
            guard.lasts.insert(expiry_minute, ticket);
            guard.tickets.push_back(ticket);
            guard.sessions.insert(
                ticket,
                Arc::new(ServerSession {
                    pfs_key,
                    nfs_keys: Mutex::new(HashSet::new()),
                }),
            );
        }

        let pfs_kex_len = MLKEM768_CIPHERTEXT_LEN + 32 + 16;
        let enc_ticket_len = 32usize;
        let (padding_length, mut padding_lens, padding_gaps) = self.padding.create();
        let mut server_hello = vec![0u8; pfs_kex_len + enc_ticket_len + padding_length];

        let enc_pfs = nfs_aead.seal(Some(MAX_NONCE), &server_pfs_pub, &[])?;
        let enc_ticket = aead.seal(None, &ticket, &[])?;
        let enc_pad_len = aead.seal(None, &encode_length(padding_length - 18), &[])?;
        let pad_zeros = vec![0u8; padding_length - 34];
        let enc_pad = aead.seal(None, &pad_zeros, &[])?;

        server_hello[..pfs_kex_len].copy_from_slice(&enc_pfs);
        server_hello[pfs_kex_len..pfs_kex_len + enc_ticket_len].copy_from_slice(&enc_ticket);
        let pad_start = pfs_kex_len + enc_ticket_len;
        server_hello[pad_start..pad_start + 18].copy_from_slice(&enc_pad_len);
        server_hello[pad_start + 18..pad_start + padding_length].copy_from_slice(&enc_pad);

        // Send ServerHello in fragmented chunks with optional timing gaps BEFORE reading client padding.
        padding_lens[0] += pfs_kex_len + enc_ticket_len;
        let mut written = 0usize;
        for (idx, chunk_len) in padding_lens.iter().copied().enumerate() {
            if chunk_len > 0 {
                let end = (written + chunk_len).min(server_hello.len());
                io.write_all(&server_hello[written..end]).await?;
                io.flush().await?;
                written = end;
            }
            if let Some(&gap) = padding_gaps.get(idx)
                && !gap.is_zero()
            {
                tokio::time::sleep(gap).await;
            }
        }
        if written < server_hello.len() {
            io.write_all(&server_hello[written..]).await?;
            io.flush().await?;
        }

        // Now read and verify the client's trailing padding.
        io.read_exact(&mut enc_len).await?;
        let pad_len_plain = nfs_aead.open(None, &enc_len, &[])?;
        let client_pad_len = decode_length(&[pad_len_plain[0], pad_len_plain[1]]);
        let mut enc_client_pad = vec![0u8; client_pad_len];
        io.read_exact(&mut enc_client_pad).await?;
        let _ = nfs_aead.open(None, &enc_client_pad, &[])?;

        let transport = if self.xor_mode == XorMode::Random {
            StreamTransport::Xor(Box::new(XorStream::new(
                io,
                new_ctr(&united_key, &ticket),
                Some(new_ctr(&united_key, &iv)),
                0,
                0,
            )))
        } else {
            StreamTransport::Raw(io)
        };
        Ok(EncryptionStream::new_server(
            transport, use_aes, united_key, None, aead, peer_aead,
        ))
    }
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}
