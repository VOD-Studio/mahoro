use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{
    AeadInstance, AesHeaderCipher, CLIENT_HEADER_SIZE, PACKET_HEADER_SIZE, ReplayWindow,
    SS2022_TIMESTAMP_TOLERANCE, SocksAddr, SsCipherKind, XNONCE_SIZE, chacha_packet_cipher,
    decode_target, encode_body, invalid, next_packet_id, open_xchacha, packet_header, read_u64,
    seal_xchacha, unix_timestamp,
};

const MIN_PACKET_SIZE: usize = 30;

/// Authenticated request and the reply state for its Shadowsocks UDP session.
pub struct Ss2022Datagram {
    pub target: SocksAddr,
    pub payload: Vec<u8>,
    pub user: Option<usize>,
    pub reply: Arc<Ss2022UdpReply>,
}

/// Shared receive state for every UDP socket of one Shadowsocks 2022 listener.
pub struct Ss2022UdpServer {
    cipher: RequestCipher,
    sessions: Mutex<Sessions>,
}

enum RequestCipher {
    Aes {
        kind: SsCipherKind,
        header: AesHeaderCipher,
        key: Vec<u8>,
        users: HashMap<[u8; PACKET_HEADER_SIZE], (usize, Vec<u8>)>,
    },
    ChaCha(Arc<AeadInstance>),
}

struct Sessions {
    // The replay window alone is 1 KiB. A sparse table must not retain one
    // window per bucket when only a few clients survive a traffic peak.
    clients: HashMap<u64, Box<ClientSession>>,
    last_cleanup: Instant,
}

impl Sessions {
    fn expire_idle(&mut self, now: Instant) {
        self.clients.retain(|_, entry| !entry.expired(now));
        if self.clients.is_empty() {
            self.clients.shrink_to_fit();
        }
        self.last_cleanup = now;
    }
}

struct ClientSession {
    user: Option<usize>,
    last_seen: Instant,
    incoming: Option<AeadInstance>,
    window: ReplayWindow,
    reply: Arc<Ss2022UdpReply>,
}

impl Ss2022UdpServer {
    /// Lifetime of an inactive client session and its reply affinity.
    pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

    /// Reclaim expired receive state even when the listener has gone quiet.
    pub fn expire_idle_sessions(&self) {
        let mut sessions = self.sessions.lock().expect("Shadowsocks 2022 UDP sessions");
        sessions.expire_idle(Instant::now());
    }

    /// Builds a server from a validated SS2022 cipher and normalized keys.
    pub(in crate::shadowsocks) fn new<'a>(
        kind: SsCipherKind,
        key: &[u8],
        mut users: impl Iterator<Item = ([u8; PACKET_HEADER_SIZE], usize, &'a [u8])>,
    ) -> Self {
        assert_eq!(key.len(), kind.key_len(), "validated SS2022 UDP key");
        let cipher = match kind {
            kind if kind.supports_ss2022_identities() => RequestCipher::Aes {
                kind,
                header: AesHeaderCipher::new(key),
                key: key.to_vec(),
                users: users
                    .map(|(identity, index, key)| {
                        assert_eq!(key.len(), kind.key_len(), "validated SS2022 UDP user key");
                        (identity, (index, key.to_vec()))
                    })
                    .collect(),
            },
            SsCipherKind::Blake3Chacha8Poly1305 | SsCipherKind::Blake3Chacha20Poly1305 => {
                assert!(users.next().is_none(), "SS2022 ChaCha is single-user");
                RequestCipher::ChaCha(Arc::new(chacha_packet_cipher(kind, key)))
            }
            _ => unreachable!("validated SS2022 UDP cipher"),
        };
        Self {
            cipher,
            sessions: Mutex::new(Sessions {
                clients: HashMap::new(),
                last_cleanup: Instant::now(),
            }),
        }
    }

    pub fn decode(&self, packet: &[u8]) -> io::Result<Ss2022Datagram> {
        match &self.cipher {
            RequestCipher::Aes {
                kind,
                header,
                key,
                users,
            } => {
                if packet.len() < MIN_PACKET_SIZE {
                    return Err(invalid("short Shadowsocks 2022 UDP request"));
                }
                let (encrypted, ciphertext) = packet
                    .split_first_chunk::<PACKET_HEADER_SIZE>()
                    .expect("checked packet length");
                let packet_header = header.decrypt(*encrypted);
                let (user, key, ciphertext) = if users.is_empty() {
                    (None, key.as_slice(), ciphertext)
                } else {
                    let (identity, ciphertext) = ciphertext
                        .split_first_chunk::<PACKET_HEADER_SIZE>()
                        .ok_or_else(|| invalid("short Shadowsocks 2022 UDP identity"))?;
                    let identity = header.decrypt(*identity);
                    let fingerprint = std::array::from_fn(|i| identity[i] ^ packet_header[i]);
                    let (index, key) = users
                        .get(&fingerprint)
                        .ok_or_else(|| invalid("unknown Shadowsocks 2022 UDP identity"))?;
                    (Some(*index), key.as_slice(), ciphertext)
                };
                self.decode_packet(
                    packet_header,
                    user,
                    |client| ClientSession::new_aes(client, user, *kind, key),
                    |session| {
                        session
                            .incoming
                            .as_ref()
                            .expect("AES receive cipher")
                            .open(&packet_header[4..], ciphertext)
                            .map_err(|_| invalid("Shadowsocks 2022 UDP authentication failed"))
                    },
                )
            }
            RequestCipher::ChaCha(cipher) => {
                if packet.len() < XNONCE_SIZE + MIN_PACKET_SIZE {
                    return Err(invalid("short Shadowsocks 2022 UDP request"));
                }
                // ChaCha authenticates the packet counter together with its body.
                let (header, body) = open_xchacha(cipher, packet)?;
                self.decode_packet(
                    header,
                    None,
                    |client| ClientSession::new_chacha(client, cipher.clone()),
                    |_| Ok(body),
                )
            }
        }
    }

    fn decode_packet(
        &self,
        header: [u8; PACKET_HEADER_SIZE],
        user: Option<usize>,
        create: impl FnOnce(u64) -> ClientSession,
        open: impl FnOnce(&ClientSession) -> io::Result<Vec<u8>>,
    ) -> io::Result<Ss2022Datagram> {
        let id = read_u64(&header[..8]);
        let packet = read_u64(&header[8..]);
        let mut sessions = self.sessions.lock().expect("Shadowsocks 2022 UDP sessions");
        let now = Instant::now();
        // Standalone transport users may not drive listener maintenance.
        if now.duration_since(sessions.last_cleanup) >= Self::IDLE_TIMEOUT {
            sessions.expire_idle(now);
        }
        if sessions
            .clients
            .get(&id)
            .is_some_and(|entry| entry.expired(now))
        {
            sessions.clients.remove(&id);
        }
        if let Some(session) = sessions.clients.get_mut(&id) {
            session.last_seen = now;
            if session.user != user {
                return Err(invalid("Shadowsocks 2022 UDP session identity changed"));
            }
            return session.decode(packet, open);
        }

        let mut session = create(id);
        let datagram = session.decode(packet, open)?;
        sessions.clients.insert(id, Box::new(session));
        Ok(datagram)
    }
}

impl ClientSession {
    fn new_aes(client: u64, user: Option<usize>, kind: SsCipherKind, key: &[u8]) -> Self {
        let server: u64 = rand::random();
        let incoming = kind.derive_subkey(key, &client.to_be_bytes());
        let incoming = AeadInstance::new(kind, &incoming);
        let outgoing = kind.derive_subkey(key, &server.to_be_bytes());
        let cipher = ReplyCipher::Aes(
            AesHeaderCipher::new(key),
            AeadInstance::new(kind, &outgoing),
        );
        Self::with_ids(client, server, user, Some(incoming), cipher)
    }

    fn new_chacha(client: u64, cipher: Arc<AeadInstance>) -> Self {
        Self::with_ids(
            client,
            rand::random(),
            None,
            None,
            ReplyCipher::ChaCha(cipher),
        )
    }

    fn with_ids(
        client: u64,
        server: u64,
        user: Option<usize>,
        incoming: Option<AeadInstance>,
        cipher: ReplyCipher,
    ) -> Self {
        Self {
            user,
            last_seen: Instant::now(),
            incoming,
            window: ReplayWindow::new(),
            reply: Arc::new(Ss2022UdpReply {
                client,
                server,
                cipher,
                packet_id: Mutex::new(0),
            }),
        }
    }

    fn expired(&self, now: Instant) -> bool {
        now.duration_since(self.last_seen) >= Ss2022UdpServer::IDLE_TIMEOUT
    }

    fn decode(
        &mut self,
        packet: u64,
        open: impl FnOnce(&Self) -> io::Result<Vec<u8>>,
    ) -> io::Result<Ss2022Datagram> {
        self.window.check(packet)?;
        let body = open(self)?;
        // Only an authenticated packet consumes its replay counter, even if its
        // contents are malformed. A new session is installed only after decoding.
        self.window.add(packet);
        let (fixed, data) = body
            .split_first_chunk::<CLIENT_HEADER_SIZE>()
            .ok_or_else(|| invalid("short Shadowsocks 2022 UDP request header"))?;
        if fixed[0] != 0 {
            return Err(invalid("invalid Shadowsocks 2022 UDP header type"));
        }
        if read_u64(&fixed[1..9]).abs_diff(unix_timestamp()?) > SS2022_TIMESTAMP_TOLERANCE {
            return Err(invalid("invalid Shadowsocks 2022 UDP timestamp"));
        }
        let (target, payload) = decode_target(data, [fixed[9], fixed[10]])?;
        Ok(Ss2022Datagram {
            target,
            payload: payload.to_vec(),
            user: self.user,
            reply: self.reply.clone(),
        })
    }
}

enum ReplyCipher {
    Aes(AesHeaderCipher, AeadInstance),
    ChaCha(Arc<AeadInstance>),
}

/// Maintains the server's packet counter and independent cipher for one client session.
pub struct Ss2022UdpReply {
    client: u64,
    server: u64,
    cipher: ReplyCipher,
    packet_id: Mutex<u64>,
}

impl Ss2022UdpReply {
    #[must_use]
    pub fn client_session_id(&self) -> u64 {
        self.client
    }

    pub fn encrypt(&self, source: &SocksAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
        let header = packet_header(self.server, next_packet_id(&self.packet_id)?);
        let body = encode_body(source, payload, Some(self.client))?;
        match &self.cipher {
            ReplyCipher::Aes(header_cipher, cipher) => {
                let mut packet = header_cipher.encrypt(header).to_vec();
                packet.extend_from_slice(&cipher.seal(&header[4..], &body));
                Ok(packet)
            }
            ReplyCipher::ChaCha(cipher) => Ok(seal_xchacha(cipher, header, &body)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{PacketCipher, Ss2022Udp};
    use super::*;

    #[test]
    fn exchanges_udp_with_single_and_multi_user_clients() {
        for (kind, multi) in [
            (SsCipherKind::Blake3Aes128Gcm, false),
            (SsCipherKind::Blake3Aes256Gcm, false),
            (SsCipherKind::Blake3Aes128Gcm, true),
            (SsCipherKind::Blake3Aes256Gcm, true),
            (SsCipherKind::Blake3Aes128Ccm, false),
            (SsCipherKind::Blake3Aes256Ccm, false),
            (SsCipherKind::Blake3Aes128Ccm, true),
            (SsCipherKind::Blake3Aes256Ccm, true),
            (SsCipherKind::Blake3Chacha8Poly1305, false),
            (SsCipherKind::Blake3Chacha20Poly1305, false),
        ] {
            let key = vec![0x42; kind.key_len()];
            let identity = vec![0x26; kind.key_len()];
            let users = multi.then(|| {
                (
                    blake3::hash(&key).as_bytes()[..16].try_into().unwrap(),
                    4,
                    key.as_slice(),
                )
            });
            let master = if multi { &identity } else { &key };
            let identities = if multi {
                std::slice::from_ref(&identity)
            } else {
                &[]
            };
            let client = Ss2022Udp::new(kind, &key, identities).unwrap();
            let server = Ss2022UdpServer::new(kind, master, users.into_iter());
            let target = SocksAddr::parse_host_port("127.0.0.1", 53);

            let first = client.encrypt(&target, b"first").unwrap();
            let decoded = server.decode(&first).unwrap();
            assert_eq!(decoded.target, target);
            assert_eq!(decoded.payload, b"first");
            assert_eq!(decoded.user, multi.then_some(4));
            assert_eq!(decoded.reply.client_session_id(), client.session_id);
            let reply = decoded.reply.encrypt(&target, b"answer").unwrap();
            assert_eq!(
                client.decrypt(&reply).unwrap(),
                (target.clone(), b"answer".to_vec())
            );
            assert!(server.decode(&first).is_err());

            let second = client.encrypt(&target, b"second").unwrap();
            let mut tampered = second.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(server.decode(&tampered).is_err());
            let next = server.decode(&second).unwrap();
            assert_eq!(next.payload, b"second");
            assert!(Arc::ptr_eq(&decoded.reply, &next.reply));
        }
    }

    #[test]
    fn idle_sweep_releases_only_inactive_clients_without_resetting_live_sessions() {
        let kind = SsCipherKind::Blake3Aes128Gcm;
        let key = [0x42; 16];
        let server = Ss2022UdpServer::new(kind, &key, std::iter::empty());
        let target = SocksAddr::parse_host_port("127.0.0.1", 53);
        let active = Ss2022Udp::new(kind, &key, &[]).unwrap();
        let idle = Ss2022Udp::new(kind, &key, &[]).unwrap();
        let first = active.encrypt(&target, b"active").unwrap();
        let live = server.decode(&first).unwrap().reply;
        let opening = idle.encrypt(&target, b"idle").unwrap();
        let expired = Arc::downgrade(&server.decode(&opening).unwrap().reply);
        server
            .sessions
            .lock()
            .unwrap()
            .clients
            .get_mut(&idle.session_id)
            .unwrap()
            .last_seen -= Ss2022UdpServer::IDLE_TIMEOUT;
        server.expire_idle_sessions();
        assert!(expired.upgrade().is_none());
        assert!(server.decode(&first).is_err());
        let next = active.encrypt(&target, b"again").unwrap();
        assert!(Arc::ptr_eq(&live, &server.decode(&next).unwrap().reply));
    }

    #[test]
    fn commits_authenticated_malformed_packets_and_expires_inactive_sessions() {
        let kind = SsCipherKind::Blake3Aes128Gcm;
        let key = [0x42; 16];
        let client = Ss2022Udp::new(kind, &key, &[]).unwrap();
        let server = Ss2022UdpServer::new(kind, &key, std::iter::empty());
        let PacketCipher::Aes(cipher) = &client.cipher else {
            unreachable!();
        };
        let target = SocksAddr::parse_host_port("127.0.0.1", 1234);
        let opening = client.encrypt(&target, b"open").unwrap();
        let first = server.decode(&opening).unwrap();

        let header = packet_header(client.session_id, 1);
        let valid_body = encode_body(&target, b"retry", None).unwrap();
        let mut malformed_body = valid_body.clone();
        malformed_body[0] = 1;
        assert!(
            server
                .decode(&cipher.seal(header, &malformed_body))
                .is_err()
        );
        assert!(server.decode(&cipher.seal(header, &valid_body)).is_err());

        server
            .sessions
            .lock()
            .unwrap()
            .clients
            .get_mut(&client.session_id)
            .unwrap()
            .last_seen -= Ss2022UdpServer::IDLE_TIMEOUT;
        let reopened = server.decode(&opening).unwrap();
        assert!(!Arc::ptr_eq(&first.reply, &reopened.reply));
    }
}
