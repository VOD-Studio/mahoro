//! Messages and key exchange used by both Sudoku's raw and early HTTP handshakes.

use std::collections::HashMap;
use std::io;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Buf, BufMut};
use lru::LruCache;
use mahoro_common::buffer_pool::PooledBuffer;
use mahoro_crypto::sudoku::canonical_key_seed;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

use super::RecordStream;
use super::session_keys::DirectionalKeys;

pub const CLIENT_HELLO: u8 = 0x01;
pub const SERVER_HELLO: u8 = 0x02;
pub const OPEN_TCP: u8 = 0x10;
pub const START_MUX: u8 = 0x11;
pub const START_UOT: u8 = 0x12;
pub const KEEP_ALIVE: u8 = 0x14;

pub const FEAT_OPEN_TCP: u32 = 1 << 0;
pub const FEAT_MUX: u32 = 1 << 1;
pub const FEAT_UOT: u32 = 1 << 2;
pub const FEAT_KEEP_ALIVE: u32 = 1 << 4;
pub const ALL_FEATURES: u32 = FEAT_OPEN_TCP | FEAT_MUX | FEAT_UOT | FEAT_KEEP_ALIVE;

const MAGIC: &[u8; 3] = b"kip";
const HEADER_LEN: usize = 6;
const CLIENT_HELLO_LEN: usize = 68;
const SERVER_HELLO_LEN: usize = 52;
const MAX_PAYLOAD: usize = 64 * 1024;
const HANDSHAKE_WINDOW: Duration = Duration::from_secs(60);
const NONCES_PER_USER: usize = 4097;

type UserHash = [u8; 8];
type Nonce = [u8; 16];

pub struct Message {
    pub kind: u8,
    pub payload: Vec<u8>,
}

pub async fn read_message(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<Message> {
    let mut header = [0; HEADER_LEN];
    reader.read_exact(&mut header).await?;
    if &header[..3] != MAGIC {
        return Err(protocol_error("bad magic"));
    }
    let len = u16::from_be_bytes([header[4], header[5]]);
    let mut payload = vec![0; usize::from(len)];
    reader.read_exact(&mut payload).await?;
    Ok(Message {
        kind: header[3],
        payload,
    })
}

pub async fn write_message(
    writer: &mut (impl AsyncWrite + Unpin),
    kind: u8,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("kip protocol error: payload too large: {}", payload.len()),
        ));
    }
    let mut frame = PooledBuffer::new(HEADER_LEN + payload.len());
    frame[..3].copy_from_slice(MAGIC);
    frame[3] = kind;
    // The reference accepts a 64 KiB payload, whose two-byte length encodes as zero.
    frame[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    frame[HEADER_LEN..].copy_from_slice(payload);
    writer.write_all(&frame).await?;
    writer.flush().await
}

fn protocol_error(detail: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("kip protocol error: {detail}"),
    )
}

/// The peer identifies the original key material separately from its canonical traffic key seed.
pub fn user_hash(key: &str) -> UserHash {
    let key = key.trim();
    let mut hash = UserHash::default();
    if key.is_empty() {
        return hash;
    }
    let decoded = hex::decode(key);
    let bytes = decoded.as_deref().unwrap_or(key.as_bytes());
    hash.copy_from_slice(&Sha256::digest(bytes)[..8]);
    hash
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub timestamp: i64,
    pub user_hash: UserHash,
    pub nonce: Nonce,
    pub public_key: [u8; 32],
    pub features: u32,
    pub table_hint: Option<u32>,
}

impl ClientHello {
    pub fn encode(&self) -> Vec<u8> {
        let mut payload =
            Vec::with_capacity(CLIENT_HELLO_LEN + 4 * usize::from(self.table_hint.is_some()));
        payload.put_i64(self.timestamp);
        payload.put_slice(&self.user_hash);
        payload.put_slice(&self.nonce);
        payload.put_slice(&self.public_key);
        payload.put_u32(self.features);
        if let Some(hint) = self.table_hint {
            payload.put_u32(hint);
        }
        payload
    }

    pub fn decode(mut payload: &[u8]) -> io::Result<Self> {
        if payload.len() < CLIENT_HELLO_LEN {
            return Err(protocol_error("client hello too short"));
        }
        let timestamp = payload.get_i64();
        let mut user_hash = UserHash::default();
        payload.copy_to_slice(&mut user_hash);
        let mut nonce = Nonce::default();
        payload.copy_to_slice(&mut nonce);
        let mut public_key = [0; 32];
        payload.copy_to_slice(&mut public_key);
        let features = payload.get_u32();
        let table_hint = (payload.len() >= 4).then(|| payload.get_u32());
        Ok(Self {
            timestamp,
            user_hash,
            nonce,
            public_key,
            features,
            table_hint,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ServerHello {
    pub nonce: Nonce,
    pub public_key: [u8; 32],
    pub selected_features: u32,
}

impl ServerHello {
    pub fn encode(&self) -> [u8; SERVER_HELLO_LEN] {
        let mut payload = [0; SERVER_HELLO_LEN];
        let mut out = &mut payload[..];
        out.put_slice(&self.nonce);
        out.put_slice(&self.public_key);
        out.put_u32(self.selected_features);
        payload
    }

    pub fn decode(mut payload: &[u8]) -> io::Result<Self> {
        if payload.len() != SERVER_HELLO_LEN {
            return Err(protocol_error(&format!(
                "server hello bad len: {}",
                payload.len()
            )));
        }
        let mut nonce = Nonce::default();
        payload.copy_to_slice(&mut nonce);
        let mut public_key = [0; 32];
        payload.copy_to_slice(&mut public_key);
        let selected_features = payload.get_u32();
        Ok(Self {
            nonce,
            public_key,
            selected_features,
        })
    }
}

/// Holds the private state between sending a client hello and receiving its response.
pub struct ClientExchange {
    pub hello: ClientHello,
    ephemeral: StaticSecret,
}

impl ClientExchange {
    pub fn new(user_hash: UserHash, features: u32, table_hint: Option<u32>) -> io::Result<Self> {
        let ephemeral = ephemeral_key()?;
        let mut nonce = Nonce::default();
        getrandom::fill(&mut nonce).map_err(io::Error::other)?;
        let hello = ClientHello {
            timestamp: unix_seconds()?,
            user_hash,
            nonce,
            public_key: PublicKey::from(&ephemeral).to_bytes(),
            features,
            table_hint,
        };
        Ok(Self { hello, ephemeral })
    }

    pub fn finish(&self, seed: &str, server: &ServerHello) -> io::Result<DirectionalKeys> {
        if server.nonce != self.hello.nonce {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "handshake nonce mismatch",
            ));
        }
        DirectionalKeys::for_session(
            seed,
            &self.ephemeral,
            &PublicKey::from(server.public_key),
            &server.nonce,
        )
    }
}

pub fn server_reply(seed: &str, hello: &ClientHello) -> io::Result<(ServerHello, DirectionalKeys)> {
    let ephemeral = ephemeral_key()?;
    let keys = DirectionalKeys::for_session(
        seed,
        &ephemeral,
        &PublicKey::from(hello.public_key),
        &hello.nonce,
    )?;
    let reply = ServerHello {
        nonce: hello.nonce,
        public_key: PublicKey::from(&ephemeral).to_bytes(),
        selected_features: hello.features & ALL_FEATURES,
    };
    Ok((reply, keys))
}

fn ephemeral_key() -> io::Result<StaticSecret> {
    let mut key = [0; 32];
    getrandom::fill(&mut key).map_err(io::Error::other)?;
    Ok(StaticSecret::from(key))
}

fn unix_seconds() -> io::Result<i64> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    i64::try_from(now.as_secs()).map_err(io::Error::other)
}

type NonceCache = LruCache<Nonce, Instant>;

#[derive(Default)]
struct ReplayHistory(Mutex<HashMap<UserHash, NonceCache>>);

static REPLAY_HISTORY: LazyLock<ReplayHistory> = LazyLock::new(ReplayHistory::default);

impl ReplayHistory {
    fn allow(&self, hello: &ClientHello, now: Instant) -> bool {
        let mut users = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let nonces = users
            .entry(hello.user_hash)
            .or_insert_with(LruCache::unbounded);
        while nonces
            .peek_lru()
            .is_some_and(|(_, &expires)| expires <= now)
        {
            nonces.pop_lru();
        }
        if nonces.contains(&hello.nonce) {
            return false;
        }
        if nonces.len() == NONCES_PER_USER {
            nonces.pop_lru();
        }
        nonces.put(hello.nonce, now + HANDSHAKE_WINDOW);
        true
    }
}

pub(super) fn validate_client_time(hello: &ClientHello) -> io::Result<()> {
    if unix_seconds()?.abs_diff(hello.timestamp) > HANDSHAKE_WINDOW.as_secs() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "time skew/replay",
        ));
    }
    Ok(())
}

pub fn validate_client_hello(hello: &ClientHello) -> io::Result<()> {
    validate_client_time(hello)?;
    if !REPLAY_HISTORY.allow(hello, Instant::now()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "replay"));
    }
    Ok(())
}

pub async fn read_client_hello(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<ClientHello> {
    let message = read_message(reader).await?;
    if message.kind != CLIENT_HELLO {
        return Err(unexpected_message(message.kind));
    }
    ClientHello::decode(&message.payload)
}

pub async fn read_server_hello(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<ServerHello> {
    let message = read_message(reader).await?;
    if message.kind != SERVER_HELLO {
        return Err(unexpected_message(message.kind));
    }
    ServerHello::decode(&message.payload)
}

fn unexpected_message(kind: u8) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("unexpected handshake message: {kind}"),
    )
}

/// Completes the KIP handshake over the stream supplied by the Sudoku obfuscation layer.
pub async fn client_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    inner: IO,
    method: &str,
    key: &str,
    features: u32,
    table_hint: Option<u32>,
) -> io::Result<(RecordStream<IO>, u32)> {
    let seed = canonical_key_seed(key);
    let psk = DirectionalKeys::initial(&seed);
    let mut records =
        RecordStream::new(inner, method, &psk.client_to_server, &psk.server_to_client)?;
    let client = ClientExchange::new(user_hash(key), features, table_hint)?;
    write_message(&mut records, CLIENT_HELLO, &client.hello.encode()).await?;
    let reply = read_server_hello(&mut records).await?;
    let keys = client.finish(&seed, &reply)?;
    records
        .rekey(&keys.client_to_server, &keys.server_to_client)
        .await?;
    Ok((records, reply.selected_features))
}

/// Installs the initial server keys for probing and processing a client hello.
pub fn server_records<IO>(inner: IO, method: &str, seed: &str) -> io::Result<RecordStream<IO>> {
    let psk = DirectionalKeys::initial(seed);
    RecordStream::new(inner, method, &psk.server_to_client, &psk.client_to_server)
}

/// Runs the server key exchange and gives the caller a chance to apply a negotiated table hint.
pub async fn server_handshake<IO: AsyncRead + AsyncWrite + Unpin>(
    records: &mut RecordStream<IO>,
    seed: &str,
    select_table: impl FnOnce(&mut IO, &ClientHello) -> io::Result<()>,
) -> io::Result<UserHash> {
    let client = read_client_hello(records).await?;
    validate_client_hello(&client)?;
    select_table(records.get_mut(), &client)?;
    let (reply, keys) = server_reply(seed, &client)?;
    write_message(records, SERVER_HELLO, &reply.encode()).await?;
    records
        .rekey(&keys.server_to_client, &keys.client_to_server)
        .await?;
    Ok(client.user_hash)
}

#[cfg(test)]
mod tests;
