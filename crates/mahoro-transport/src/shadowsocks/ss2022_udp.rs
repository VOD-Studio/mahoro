//! Shadowsocks 2022 datagram sessions.

use std::io;
use std::sync::Mutex;

use rand::RngExt;

use super::{
    AeadInstance, AesHeaderCipher, SS2022_MAX_PADDING, SS2022_TIMESTAMP_TOLERANCE, SsCipherKind,
    unix_timestamp,
};
use crate::socks5::SocksAddr;

mod server;
pub use server::{Ss2022Datagram, Ss2022UdpReply, Ss2022UdpServer};

const PACKET_HEADER_SIZE: usize = 16;
const XNONCE_SIZE: usize = 24;
const CLIENT_HEADER_SIZE: usize = 11;
const SERVER_HEADER_SIZE: usize = 19;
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
            kind if kind.supports_ss2022_identities() => {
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
            SsCipherKind::Blake3Chacha8Poly1305 | SsCipherKind::Blake3Chacha20Poly1305
                if identities.is_empty() =>
            {
                PacketCipher::ChaCha(chacha_packet_cipher(kind, key))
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
        let header = packet_header(self.session_id, next_packet_id(&self.packet_id)?);
        let body = encode_body(target, payload, None)?;

        match &self.cipher {
            PacketCipher::Aes(aes) => Ok(aes.seal(header, &body)),
            PacketCipher::ChaCha(cipher) => Ok(seal_xchacha(cipher, header, &body)),
        }
    }

    pub fn decrypt(&self, packet: &[u8]) -> io::Result<(SocksAddr, Vec<u8>)> {
        let (header, body) = match &self.cipher {
            PacketCipher::Aes(aes) => aes.open(packet)?,
            PacketCipher::ChaCha(cipher) => open_xchacha(cipher, packet)?,
        };
        let (fixed, payload) = body
            .split_first_chunk::<SERVER_HEADER_SIZE>()
            .ok_or_else(|| invalid("short Shadowsocks 2022 UDP response"))?;
        let now = unix_timestamp()?;
        if fixed[0] != 1 || read_u64(&fixed[9..17]) != self.session_id {
            return Err(invalid("invalid Shadowsocks 2022 UDP response session"));
        }
        if read_u64(&fixed[1..9]).abs_diff(now) > SS2022_TIMESTAMP_TOLERANCE {
            return Err(invalid("invalid Shadowsocks 2022 UDP timestamp"));
        }
        let (source, payload) = decode_target(payload, [fixed[17], fixed[18]])?;
        self.servers
            .lock()
            .expect("Shadowsocks 2022 UDP sessions")
            .accept(read_u64(&header[..8]), read_u64(&header[8..]), now)?;
        Ok((source, payload.to_vec()))
    }
}

fn next_packet_id(next: &Mutex<u64>) -> io::Result<u64> {
    let mut next = next.lock().expect("Shadowsocks 2022 UDP packet ID");
    let id = *next;
    *next = id
        .checked_add(1)
        .ok_or_else(|| io::Error::other("Shadowsocks 2022 UDP packet IDs exhausted"))?;
    Ok(id)
}

fn packet_header(session_id: u64, packet_id: u64) -> [u8; PACKET_HEADER_SIZE] {
    let mut header = [0; PACKET_HEADER_SIZE];
    header[..8].copy_from_slice(&session_id.to_be_bytes());
    header[8..].copy_from_slice(&packet_id.to_be_bytes());
    header
}

fn encode_body(target: &SocksAddr, payload: &[u8], reply_to: Option<u64>) -> io::Result<Vec<u8>> {
    let padding = if target.port() == 53 && payload.len() < SS2022_MAX_PADDING {
        rand::rng().random_range(1..=SS2022_MAX_PADDING - payload.len())
    } else {
        0
    };
    let mut body = Vec::with_capacity(SERVER_HEADER_SIZE + padding + 19 + payload.len());
    body.push(u8::from(reply_to.is_some()));
    body.extend_from_slice(&unix_timestamp()?.to_be_bytes());
    if let Some(session_id) = reply_to {
        body.extend_from_slice(&session_id.to_be_bytes());
    }
    body.extend_from_slice(&(padding as u16).to_be_bytes());
    body.resize(body.len() + padding, 0);
    target.encode(&mut body)?;
    body.extend_from_slice(payload);
    Ok(body)
}

fn decode_target(data: &[u8], padding: [u8; 2]) -> io::Result<(SocksAddr, &[u8])> {
    let padding = usize::from(u16::from_be_bytes(padding));
    let data = data
        .get(padding..)
        .ok_or_else(|| invalid("invalid Shadowsocks 2022 UDP padding"))?;
    let (addr, consumed) = SocksAddr::decode_slice(data)?;
    Ok((addr, &data[consumed..]))
}

fn chacha_packet_cipher(kind: SsCipherKind, key: &[u8]) -> AeadInstance {
    let extended = match kind {
        SsCipherKind::Blake3Chacha8Poly1305 => SsCipherKind::Xchacha8IetfPoly1305,
        SsCipherKind::Blake3Chacha20Poly1305 => SsCipherKind::Xchacha20IetfPoly1305,
        _ => unreachable!("Shadowsocks 2022 ChaCha datagrams require a ChaCha cipher"),
    };
    AeadInstance::new(extended, key)
}

fn seal_xchacha(cipher: &AeadInstance, header: [u8; PACKET_HEADER_SIZE], body: &[u8]) -> Vec<u8> {
    let nonce: [u8; XNONCE_SIZE] = rand::random();
    let mut packet = nonce.to_vec();
    let mut plaintext = header.to_vec();
    plaintext.extend_from_slice(body);
    let ciphertext = cipher.seal(&nonce, &plaintext);
    packet.extend_from_slice(&ciphertext);
    packet
}

fn open_xchacha(
    cipher: &AeadInstance,
    packet: &[u8],
) -> io::Result<([u8; PACKET_HEADER_SIZE], Vec<u8>)> {
    let (nonce, ciphertext) = packet
        .split_first_chunk::<XNONCE_SIZE>()
        .ok_or_else(|| invalid("short Shadowsocks 2022 UDP nonce"))?;
    let mut body = cipher
        .open(nonce, ciphertext)
        .map_err(|_| invalid("Shadowsocks 2022 UDP authentication failed"))?;
    let header = *body
        .first_chunk::<PACKET_HEADER_SIZE>()
        .ok_or_else(|| invalid("short Shadowsocks 2022 UDP header"))?;
    body.drain(..PACKET_HEADER_SIZE);
    Ok((header, body))
}

enum PacketCipher {
    Aes(Box<AesSession>),
    ChaCha(AeadInstance),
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
        packet.extend_from_slice(&self.outgoing.seal(&header[4..], body));
        packet
    }

    fn open(&self, packet: &[u8]) -> io::Result<([u8; PACKET_HEADER_SIZE], Vec<u8>)> {
        let (encrypted_header, ciphertext) = packet
            .split_first_chunk::<PACKET_HEADER_SIZE>()
            .ok_or_else(|| invalid("short Shadowsocks 2022 UDP header"))?;
        let header = self.server_header.decrypt(*encrypted_header);
        let key = self.kind.derive_subkey(&self.key, &header[..8]);
        let body = AeadInstance::new(self.kind, &key)
            .open(&header[4..], ciphertext)
            .map_err(io::Error::other)?;
        Ok((header, body))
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
        self.check(packet)?;
        self.add(packet);
        Ok(())
    }

    fn check(&self, packet: u64) -> io::Result<()> {
        if packet > self.last {
            return Ok(());
        }
        if self.last - packet > REPLAY_WINDOW {
            return Err(invalid(
                "Shadowsocks 2022 UDP packet is outside the replay window",
            ));
        }
        let bits = self.blocks[((packet / BLOCK_BITS) % REPLAY_BLOCKS as u64) as usize];
        if bits & (1 << (packet % BLOCK_BITS)) != 0 {
            return Err(invalid("duplicate Shadowsocks 2022 UDP packet"));
        }
        Ok(())
    }

    fn add(&mut self, packet: u64) {
        let block = packet / BLOCK_BITS;
        if packet > self.last {
            let last_block = self.last / BLOCK_BITS;
            let blocks = (block - last_block).min(REPLAY_BLOCKS as u64);
            for i in 1..=blocks {
                self.blocks[((last_block + i) % REPLAY_BLOCKS as u64) as usize] = 0;
            }
            self.last = packet;
        }
        let bits = &mut self.blocks[(block % REPLAY_BLOCKS as u64) as usize];
        *bits |= 1 << (packet % BLOCK_BITS);
    }
}

fn read_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("eight-byte UDP header field"))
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
                packet.extend_from_slice(&cipher.seal(&header[4..], &body));
                packet
            }
            PacketCipher::ChaCha(cipher) => {
                let nonce: [u8; XNONCE_SIZE] = rand::random();
                let mut plaintext = header.to_vec();
                plaintext.extend(body);
                let mut packet = nonce.to_vec();
                packet.extend_from_slice(&cipher.seal(&nonce, &plaintext));
                packet
            }
        }
    }

    #[test]
    fn authenticates_replies_before_committing_replay_state() {
        for kind in [
            SsCipherKind::Blake3Aes128Gcm,
            SsCipherKind::Blake3Aes256Gcm,
            SsCipherKind::Blake3Aes128Ccm,
            SsCipherKind::Blake3Aes256Ccm,
            SsCipherKind::Blake3Chacha8Poly1305,
            SsCipherKind::Blake3Chacha20Poly1305,
        ] {
            let session = Ss2022Udp::new(kind, &vec![0x53; kind.key_len()], &[]).unwrap();
            let now = unix_timestamp().unwrap();
            let valid = response(&session, 2, now, session.session_id);
            let wrong_client = response(&session, 2, now, session.session_id ^ 1);
            let stale = response(&session, 2, now - 60, session.session_id);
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
                    .decrypt(&response(&session, 1, now, session.session_id))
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
