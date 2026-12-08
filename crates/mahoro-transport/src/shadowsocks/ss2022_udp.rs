//! Client-side Shadowsocks 2022 datagram sessions.

use std::io;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
use chacha20poly1305::XChaCha20Poly1305;
use rand::RngExt;

use super::{Aead, AeadInstance, KeyInit, SsCipherKind};
use crate::socks5::SocksAddr;

const PACKET_HEADER_SIZE: usize = 16;
const XNONCE_SIZE: usize = 24;
const SERVER_HEADER_SIZE: usize = 19;
const TIMESTAMP_TOLERANCE: u64 = 30;
const MAX_PADDING: usize = 900;
const REPLAY_BLOCKS: usize = 128;
const BLOCK_BITS: u64 = u64::BITS as u64;
const REPLAY_WINDOW: u64 = (REPLAY_BLOCKS as u64 - 1) * BLOCK_BITS;

/// Maintains one client session and validates the server sessions replying to it.
pub struct Ss2022Udp {
    session_id: u64,
    packet_id: Mutex<u64>,
    cipher: PacketCipher,
    servers: Mutex<ServerSessions>,
}

impl Ss2022Udp {
    pub fn new(kind: SsCipherKind, key: &[u8], identities: &[Vec<u8>]) -> io::Result<Self> {
        if key.len() != kind.key_len() || identities.iter().any(|key| key.len() != kind.key_len()) {
            return Err(invalid("invalid Shadowsocks 2022 UDP key length"));
        }
        let session_id: u64 = rand::random();
        let cipher = match kind {
            SsCipherKind::Blake3Aes128Gcm | SsCipherKind::Blake3Aes256Gcm => {
                let identity_headers = identities
                    .iter()
                    .zip(identities.iter().skip(1).map(Vec::as_slice).chain([key]))
                    .map(|(identity, next)| {
                        let hash = blake3::hash(next);
                        (
                            AesHeaderCipher::new(identity),
                            hash.as_bytes()[..16].try_into().unwrap(),
                        )
                    })
                    .collect();
                let session_key = kind.derive_subkey(key, &session_id.to_be_bytes());
                PacketCipher::Aes(Box::new(AesSession {
                    kind,
                    key: key.to_vec(),
                    server_header: AesHeaderCipher::new(key),
                    identity_headers,
                    outgoing: AeadInstance::new(kind, &session_key),
                }))
            }
            SsCipherKind::Blake3Chacha20Poly1305 if identities.is_empty() => {
                let key: [u8; 32] = key.try_into().expect("validated ChaCha20 key");
                PacketCipher::ChaCha(Box::new(XChaCha20Poly1305::new(&key.into())))
            }
            _ => {
                return Err(invalid(
                    "unsupported Shadowsocks 2022 UDP cipher or identity",
                ));
            }
        };
        Ok(Self {
            session_id,
            packet_id: Mutex::new(0),
            cipher,
            servers: Mutex::new(ServerSessions::default()),
        })
    }

    pub fn encrypt(&self, target: &SocksAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
        let packet_id = {
            let mut next = self
                .packet_id
                .lock()
                .expect("Shadowsocks 2022 UDP packet ID");
            let packet_id = *next;
            *next = packet_id
                .checked_add(1)
                .ok_or_else(|| io::Error::other("Shadowsocks 2022 UDP packet IDs exhausted"))?;
            packet_id
        };
        let mut header = [0; PACKET_HEADER_SIZE];
        header[..8].copy_from_slice(&self.session_id.to_be_bytes());
        header[8..].copy_from_slice(&packet_id.to_be_bytes());

        let mut rng = rand::rng();
        let padding = if target.port() == 53 && payload.len() < MAX_PADDING {
            rng.random_range(1..=MAX_PADDING - payload.len())
        } else {
            0
        };
        let mut body = Vec::with_capacity(11 + padding + 19 + payload.len());
        body.push(0); // Client header.
        body.extend_from_slice(&now()?.to_be_bytes());
        body.extend_from_slice(&(padding as u16).to_be_bytes());
        body.resize(body.len() + padding, 0);
        target.encode(&mut body)?;
        body.extend_from_slice(payload);

        match &self.cipher {
            PacketCipher::Aes(aes) => Ok(aes.seal(header, &body)),
            PacketCipher::ChaCha(cipher) => {
                let nonce: [u8; XNONCE_SIZE] = rng.random();
                let mut packet = nonce.to_vec();
                let mut plaintext = header.to_vec();
                plaintext.extend_from_slice(&body);
                let ciphertext = cipher
                    .encrypt(&nonce.into(), plaintext.as_slice())
                    .map_err(|_| io::Error::other("Shadowsocks 2022 UDP encryption failed"))?;
                packet.extend_from_slice(&ciphertext);
                Ok(packet)
            }
        }
    }

    pub fn decrypt(&self, packet: &[u8]) -> io::Result<(SocksAddr, Vec<u8>)> {
        let (header, body) = match &self.cipher {
            PacketCipher::Aes(aes) => aes.open(packet)?,
            PacketCipher::ChaCha(cipher) => {
                let (nonce, ciphertext) = packet
                    .split_first_chunk::<XNONCE_SIZE>()
                    .ok_or_else(|| invalid("short Shadowsocks 2022 UDP nonce"))?;
                let mut body = cipher
                    .decrypt(&(*nonce).into(), ciphertext)
                    .map_err(|_| invalid("Shadowsocks 2022 UDP authentication failed"))?;
                let header = *body
                    .first_chunk::<PACKET_HEADER_SIZE>()
                    .ok_or_else(|| invalid("short Shadowsocks 2022 UDP header"))?;
                body.drain(..PACKET_HEADER_SIZE);
                (header, body)
            }
        };
        let (fixed, payload) = body
            .split_first_chunk::<SERVER_HEADER_SIZE>()
            .ok_or_else(|| invalid("short Shadowsocks 2022 UDP response"))?;
        let now = now()?;
        if fixed[0] != 1 || read_u64(&fixed[9..17]) != self.session_id {
            return Err(invalid("invalid Shadowsocks 2022 UDP response session"));
        }
        if read_u64(&fixed[1..9]).abs_diff(now) > TIMESTAMP_TOLERANCE {
            return Err(invalid("invalid Shadowsocks 2022 UDP timestamp"));
        }
        let padding = u16::from_be_bytes([fixed[17], fixed[18]]) as usize;
        let payload = payload
            .get(padding..)
            .ok_or_else(|| invalid("invalid Shadowsocks 2022 UDP padding"))?;
        let (source, consumed) = SocksAddr::decode_slice(payload)?;
        self.servers
            .lock()
            .expect("Shadowsocks 2022 UDP sessions")
            .accept(read_u64(&header[..8]), read_u64(&header[8..]), now)?;
        Ok((source, payload[consumed..].to_vec()))
    }
}

enum PacketCipher {
    Aes(Box<AesSession>),
    ChaCha(Box<XChaCha20Poly1305>),
}

struct AesSession {
    kind: SsCipherKind,
    key: Vec<u8>,
    server_header: AesHeaderCipher,
    identity_headers: Vec<(AesHeaderCipher, [u8; PACKET_HEADER_SIZE])>,
    outgoing: AeadInstance,
}

impl AesSession {
    fn seal(&self, header: [u8; PACKET_HEADER_SIZE], body: &[u8]) -> Vec<u8> {
        let main_header = self
            .identity_headers
            .first()
            .map_or(&self.server_header, |(cipher, _)| cipher);
        let mut packet = Vec::with_capacity(
            PACKET_HEADER_SIZE * (1 + self.identity_headers.len()) + body.len() + super::TAG_SIZE,
        );
        packet.extend_from_slice(&main_header.encrypt(header));
        for (cipher, hash) in &self.identity_headers {
            let identity = std::array::from_fn(|i| header[i] ^ hash[i]);
            packet.extend_from_slice(&cipher.encrypt(identity));
        }
        packet.extend_from_slice(&self.outgoing.seal(header[4..].try_into().unwrap(), body));
        packet
    }

    fn open(&self, packet: &[u8]) -> io::Result<([u8; PACKET_HEADER_SIZE], Vec<u8>)> {
        let (encrypted_header, ciphertext) = packet
            .split_first_chunk::<PACKET_HEADER_SIZE>()
            .ok_or_else(|| invalid("short Shadowsocks 2022 UDP header"))?;
        let header = self.server_header.decrypt(*encrypted_header);
        let key = self.kind.derive_subkey(&self.key, &header[..8]);
        let body = AeadInstance::new(self.kind, &key)
            .open(header[4..].try_into().unwrap(), ciphertext)
            .map_err(io::Error::other)?;
        Ok((header, body))
    }
}

enum AesHeaderCipher {
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
}

impl AesHeaderCipher {
    fn new(key: &[u8]) -> Self {
        if let Ok(key) = <[u8; 16]>::try_from(key) {
            Self::Aes128(Box::new(aes::Aes128::new(&key.into())))
        } else {
            let key: [u8; 32] = key.try_into().expect("validated AES key");
            Self::Aes256(Box::new(aes::Aes256::new(&key.into())))
        }
    }

    fn encrypt(&self, block: [u8; PACKET_HEADER_SIZE]) -> [u8; PACKET_HEADER_SIZE] {
        let mut block = block.into();
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(&mut block),
            Self::Aes256(cipher) => cipher.encrypt_block(&mut block),
        }
        block.into()
    }

    fn decrypt(&self, block: [u8; PACKET_HEADER_SIZE]) -> [u8; PACKET_HEADER_SIZE] {
        let mut block = block.into();
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(&mut block),
            Self::Aes256(cipher) => cipher.decrypt_block(&mut block),
        }
        block.into()
    }
}

#[derive(Default)]
struct ServerSessions {
    current: Option<(u64, ReplayWindow)>,
    previous: Option<(u64, ReplayWindow, u64)>,
}

impl ServerSessions {
    fn accept(&mut self, session: u64, packet: u64, now: u64) -> io::Result<()> {
        if let Some((id, window)) = &mut self.current
            && *id == session
        {
            return window.accept(packet);
        }
        if let Some((id, window, seen)) = &mut self.previous
            && *id == session
        {
            window.accept(packet)?;
            *seen = now;
            return Ok(());
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|(_, _, seen)| now.saturating_sub(*seen) < 60)
        {
            return Err(invalid(
                "Shadowsocks 2022 UDP server session changed too recently",
            ));
        }
        let mut window = ReplayWindow::new();
        window.accept(packet)?;
        self.previous = self
            .current
            .replace((session, window))
            .map(|(id, window)| (id, window, now));
        Ok(())
    }
}

struct ReplayWindow {
    last: u64,
    blocks: [u64; REPLAY_BLOCKS],
}

impl ReplayWindow {
    const fn new() -> Self {
        Self {
            last: 0,
            blocks: [0; REPLAY_BLOCKS],
        }
    }

    fn accept(&mut self, packet: u64) -> io::Result<()> {
        let block = packet / BLOCK_BITS;
        if packet > self.last {
            let last_block = self.last / BLOCK_BITS;
            let blocks = (block - last_block).min(REPLAY_BLOCKS as u64);
            for i in 1..=blocks {
                self.blocks[((last_block + i) % REPLAY_BLOCKS as u64) as usize] = 0;
            }
            self.last = packet;
        } else if self.last - packet > REPLAY_WINDOW {
            return Err(invalid(
                "Shadowsocks 2022 UDP packet is outside the replay window",
            ));
        }
        let bits = &mut self.blocks[(block % REPLAY_BLOCKS as u64) as usize];
        let mask = 1 << (packet % BLOCK_BITS);
        if *bits & mask != 0 {
            return Err(invalid("duplicate Shadowsocks 2022 UDP packet"));
        }
        *bits |= mask;
        Ok(())
    }
}

fn read_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("eight-byte UDP header field"))
}

fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(session: &Ss2022Udp, packet_id: u64, timestamp: u64, client_id: u64) -> Vec<u8> {
        let server_id = 42u64.to_be_bytes();
        let mut header = [0; PACKET_HEADER_SIZE];
        header[..8].copy_from_slice(&server_id);
        header[8..].copy_from_slice(&packet_id.to_be_bytes());
        let mut body = vec![1];
        body.extend_from_slice(&timestamp.to_be_bytes());
        body.extend_from_slice(&client_id.to_be_bytes());
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x11, 0x22]);
        SocksAddr::parse_host_port("127.0.0.1", 53)
            .encode(&mut body)
            .unwrap();
        body.extend_from_slice(b"fixture");
        match &session.cipher {
            PacketCipher::Aes(aes) => {
                let server_key = aes.kind.derive_subkey(&aes.key, &server_id);
                let cipher = AeadInstance::new(aes.kind, &server_key);
                let mut packet = aes.server_header.encrypt(header).to_vec();
                packet.extend_from_slice(&cipher.seal(header[4..].try_into().unwrap(), &body));
                packet
            }
            PacketCipher::ChaCha(cipher) => {
                let nonce: [u8; XNONCE_SIZE] = rand::random();
                let mut plaintext = header.to_vec();
                plaintext.extend(body);
                let mut packet = nonce.to_vec();
                packet.extend(cipher.encrypt(&nonce.into(), plaintext.as_slice()).unwrap());
                packet
            }
        }
    }

    #[test]
    fn authenticates_replies_before_committing_replay_state() {
        for kind in [
            SsCipherKind::Blake3Aes128Gcm,
            SsCipherKind::Blake3Aes256Gcm,
            SsCipherKind::Blake3Chacha20Poly1305,
        ] {
            let session = Ss2022Udp::new(kind, &vec![0x53; kind.key_len()], &[]).unwrap();
            let valid = response(&session, 2, now().unwrap(), session.session_id);
            let wrong_client = response(&session, 2, now().unwrap(), session.session_id ^ 1);
            let stale = response(&session, 2, now().unwrap() - 60, session.session_id);
            let mut altered = valid.clone();
            *altered.last_mut().unwrap() ^= 1;
            assert!(session.decrypt(&wrong_client).is_err());
            assert!(session.decrypt(&stale).is_err());
            assert!(session.decrypt(&altered).is_err());
            let (address, data) = session.decrypt(&valid).unwrap();
            assert_eq!(address, SocksAddr::parse_host_port("127.0.0.1", 53));
            assert_eq!(data, b"fixture");
            assert!(session.decrypt(&valid).is_err());
            assert!(
                session
                    .decrypt(&response(&session, 1, now().unwrap(), session.session_id))
                    .is_ok()
            );
        }
    }

    #[test]
    fn bounds_replay_history_and_server_session_rotation() {
        let mut window = ReplayWindow::new();
        window.accept(0).unwrap();
        window.accept(REPLAY_WINDOW + 128).unwrap();
        window.accept(128).unwrap();
        assert!(window.accept(127).is_err());
        assert!(window.accept(128).is_err());

        let mut servers = ServerSessions::default();
        servers.accept(1, 0, 100).unwrap();
        servers.accept(2, 0, 101).unwrap();
        assert!(servers.accept(1, 0, 120).is_err());
        servers.accept(1, 1, 140).unwrap();
        assert!(servers.accept(3, 0, 199).is_err());
        servers.accept(3, 0, 200).unwrap();
    }
}
