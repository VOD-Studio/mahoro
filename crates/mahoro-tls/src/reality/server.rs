//! REALITY TLS server handshake, active-probe camouflage, and rate-limited fallback relay.

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::time::{Duration, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, sleep_until};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

use super::tls13::{
    DestHandshakeProfile, GROUP_X25519, GROUP_X25519_MLKEM768, MLKEM768_ENCAP_KEY_LEN,
    ParsedClientHello, RECORD_HEADER_LEN, RealityServerStream, complete_reality_server_handshake,
    parse_client_hello, parse_dest_server_hello,
};
use super::{
    REALITY_MAX_SHORT_ID_LEN, ShortIdError, decode_raw_url_key, decode_short_id, derive_auth_key,
    open_session_id,
};

const REALITY_SIZE: usize = 16384;
const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APPLICATION_DATA: u8 = 23;
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;

/// Token-bucket fallback rate limit matching `utls.RealityLimitFallback`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RealityLimitFallback {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes_per_sec: u64,
}

/// Validated REALITY server configuration matching `listener/reality/reality.go`.
#[derive(Clone)]
pub struct RealityServerConfig {
    pub private_key: Zeroizing<[u8; 32]>,
    pub short_ids: HashSet<[u8; REALITY_MAX_SHORT_ID_LEN]>,
    pub server_names: HashSet<String>,
    /// Microseconds matching pinned Mihomo `time.Duration(c.MaxTimeDifference) * time.Microsecond`.
    pub max_time_diff_micros: i64,
    pub limit_fallback_upload: RealityLimitFallback,
    pub limit_fallback_download: RealityLimitFallback,
}

impl fmt::Debug for RealityServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealityServerConfig")
            .field("short_id_count", &self.short_ids.len())
            .field("server_names", &self.server_names)
            .field("max_time_diff_micros", &self.max_time_diff_micros)
            .field("limit_fallback_upload", &self.limit_fallback_upload)
            .field("limit_fallback_download", &self.limit_fallback_download)
            .finish_non_exhaustive()
    }
}

impl RealityServerConfig {
    /// Parses and validates REALITY server configuration with pinned Mihomo error strings.
    pub fn build(
        private_key: &str,
        short_ids: &[String],
        server_names: &[String],
        max_time_difference: i64,
        limit_fallback_upload: RealityLimitFallback,
        limit_fallback_download: RealityLimitFallback,
    ) -> Result<Self, String> {
        let decoded = decode_raw_url_key(private_key)
            .map_err(|error| format!("decode private key: {error}"))?;
        let key_bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| "invalid private key".to_owned())?;
        let mut parsed_short_ids = HashSet::with_capacity(short_ids.len());
        for (index, raw) in short_ids.iter().enumerate() {
            let sid = decode_short_id(raw).map_err(|error| match error {
                ShortIdError::TooLong => format!("invalid short_id[{index}]: {raw}"),
                ShortIdError::Hex(err) => format!("decode short_id[{index}] '{raw}': {err}"),
            })?;
            parsed_short_ids.insert(sid);
        }
        Ok(Self {
            private_key: Zeroizing::new(key_bytes),
            short_ids: parsed_short_ids,
            server_names: server_names.iter().cloned().collect(),
            max_time_diff_micros: max_time_difference,
            limit_fallback_upload,
            limit_fallback_download,
        })
    }
}

/// REALITY server acceptor.
#[derive(Clone, Debug)]
pub struct RealityServer {
    config: RealityServerConfig,
}

impl RealityServer {
    #[must_use]
    pub fn new(config: RealityServerConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &RealityServerConfig {
        &self.config
    }

    /// Accepts a client connection with an already-dialed cover destination `dest`.
    ///
    /// Returns:
    /// - `Ok(Some(stream))` when the client authenticates as a REALITY peer and completes
    ///   the TLS 1.3 handshake;
    /// - `Ok(None)` after transparently relaying an unauthenticated (or invalid-dest)
    ///   connection to `dest` with the configured fallback rate limiters;
    /// - `Err(_)` when an authenticated client fails the post-ServerHello TLS 1.3 handshake.
    pub async fn accept<C, D>(
        &self,
        mut client: C,
        mut dest: D,
    ) -> io::Result<Option<RealityServerStream<C>>>
    where
        C: AsyncRead + AsyncWrite + Unpin,
        D: AsyncRead + AsyncWrite + Unpin,
    {
        let mut raw_client = Vec::with_capacity(1024);
        let mut s2c_saved = Vec::with_capacity(2048);
        let mut c2s_buf = [0u8; 4096];
        let mut s2c_buf = [0u8; 4096];
        let mut authenticated: Option<(ParsedClientHello, Zeroizing<[u8; 32]>, Vec<u8>)> = None;
        let mut client_eof = false;

        // Phase 1: Read ClientHello from client while mirroring every raw byte to dest.
        loop {
            tokio::select! {
                res = client.read(&mut c2s_buf) => {
                    let n = res?;
                    if n == 0 {
                        client_eof = true;
                        break;
                    }
                    let chunk = &c2s_buf[..n];
                    let _ = dest.write_all(chunk).await;
                    let _ = dest.flush().await;
                    raw_client.extend_from_slice(chunk);
                    match extract_client_hello(&raw_client) {
                        ClientHelloExtract::NeedMore => {
                            if raw_client.len() > REALITY_SIZE {
                                break;
                            }
                        }
                        ClientHelloExtract::Invalid => break,
                        ClientHelloExtract::Complete { hello_msg, consumed } => {
                            let leftover = raw_client[consumed..].to_vec();
                            if let Some((hello, auth_key)) = self.authenticate_client_hello(hello_msg) {
                                authenticated = Some((hello, auth_key, leftover));
                            }
                            break;
                        }
                    }
                }
                res = dest.read(&mut s2c_buf) => {
                    match res {
                        Ok(0) => break,
                        Ok(n) => {
                            s2c_saved.extend_from_slice(&s2c_buf[..n]);
                            // Target sent data before ClientHello completed -> fall back immediately.
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        let Some((client_hello, auth_key, client_leftover)) = authenticated else {
            relay_fallback(
                client,
                dest,
                Vec::new(),
                s2c_saved,
                client_eof,
                self.config.limit_fallback_upload,
                self.config.limit_fallback_download,
            )
            .await;
            return Ok(None);
        };

        // Phase 2: Read destination's TLS 1.3 handshake records and record-length profile.
        let mut profile = DestHandshakeProfile::default();
        let mut dest_hello = None;
        let mut current_record_len = 0usize;
        let mut offset = 0usize;
        let mut dest_ok = false;

        'dest_loop: loop {
            // Drain any already-buffered s2c_saved bytes before reading more from dest.
            let mut need_more = false;
            for i in 0..7 {
                if profile.handshake_len[i] != 0 {
                    continue;
                }
                let avail = s2c_saved.len() - offset;
                if i == 6 && avail == 0 {
                    dest_ok = true;
                    break 'dest_loop;
                }
                if current_record_len == 0 && avail > RECORD_HEADER_LEN {
                    let rec = &s2c_saved[offset..];
                    let vers = u16::from_be_bytes([rec[1], rec[2]]);
                    let valid = vers == 0x0303
                        && ((i == 0 && rec[0] == RECORD_HANDSHAKE && rec[5] == HS_SERVER_HELLO)
                            || (i == 1 && rec[0] == RECORD_CHANGE_CIPHER_SPEC && rec[5] == 1)
                            || (i > 1 && rec[0] == RECORD_APPLICATION_DATA));
                    if !valid {
                        break 'dest_loop;
                    }
                    current_record_len =
                        RECORD_HEADER_LEN + usize::from(u16::from_be_bytes([rec[3], rec[4]]));
                }
                if current_record_len > REALITY_SIZE {
                    break 'dest_loop;
                }
                if i == 1 && current_record_len > 0 && current_record_len != 6 {
                    break 'dest_loop;
                }
                if i == 2 && current_record_len > 512 {
                    profile.handshake_len[2] = current_record_len as u16;
                    profile.coalesced = true;
                    dest_ok = true;
                    break 'dest_loop;
                }
                if i == 6 && current_record_len > 0 {
                    profile.handshake_len[6] = current_record_len as u16;
                    dest_ok = true;
                    break 'dest_loop;
                }
                if current_record_len == 0 || avail < current_record_len {
                    need_more = true;
                    break;
                }
                if i == 0 {
                    let sh_bytes =
                        &s2c_saved[offset + RECORD_HEADER_LEN..offset + current_record_len];
                    let Some(parsed) = parse_dest_server_hello(sh_bytes) else {
                        break 'dest_loop;
                    };
                    dest_hello = Some(parsed);
                }
                profile.handshake_len[i] = current_record_len as u16;
                offset += current_record_len;
                current_record_len = 0;
            }
            if !need_more {
                dest_ok = true;
                break;
            }
            if s2c_saved.len() > REALITY_SIZE {
                break;
            }
            let mut buf = [0u8; 4096];
            let n = dest.read(&mut buf).await.unwrap_or_default();
            if n == 0 {
                break;
            }
            s2c_saved.extend_from_slice(&buf[..n]);
        }

        if !dest_ok || profile.handshake_len[0] == 0 {
            // If dest failed before a valid TLS 1.3 ServerHello, relay transparently like utls.
            if profile.handshake_len[0] == 0 {
                relay_fallback(
                    client,
                    dest,
                    Vec::new(),
                    s2c_saved,
                    false,
                    self.config.limit_fallback_upload,
                    self.config.limit_fallback_download,
                )
                .await;
                return Ok(None);
            }
            let _ = dest.shutdown().await;
            let _ = client.shutdown().await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "REALITY: processed invalid connection",
            ));
        }

        let Some(dest_hello) = dest_hello else {
            let _ = dest.shutdown().await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "REALITY: processed invalid connection",
            ));
        };

        // Phase 3: Complete forged TLS 1.3 server handshake with client, then close cover dest.
        let result = complete_reality_server_handshake(
            client,
            client_leftover,
            &client_hello,
            &dest_hello,
            profile,
            &auth_key,
        )
        .await;
        let _ = dest.shutdown().await;
        drop(dest);
        result.map(Some)
    }

    fn authenticate_client_hello(
        &self,
        hello_msg: Vec<u8>,
    ) -> Option<(ParsedClientHello, Zeroizing<[u8; 32]>)> {
        let hello = parse_client_hello(hello_msg)?;
        if !hello.supports_tls13 || !self.config.server_names.contains(&hello.server_name) {
            return None;
        }
        if hello.session_id.len() != 32 || hello.raw.len() < 71 || hello.raw[38] != 32 {
            return None;
        }
        let peer_pub: [u8; 32] = hello
            .key_shares
            .iter()
            .find_map(|(group, data)| {
                (*group == GROUP_X25519 && data.len() == 32)
                    .then(|| data.as_slice().try_into().ok())
                    .flatten()
            })
            .or_else(|| {
                hello.key_shares.iter().find_map(|(group, data)| {
                    (*group == GROUP_X25519_MLKEM768 && data.len() == MLKEM768_ENCAP_KEY_LEN + 32)
                        .then(|| data[MLKEM768_ENCAP_KEY_LEN..].try_into().ok())
                        .flatten()
                })
            })?;

        let server_priv = X25519StaticSecret::from(*self.config.private_key);
        let shared = server_priv.diffie_hellman(&X25519PublicKey::from(peer_pub));
        if !shared.was_contributory() {
            return None;
        }
        let salt: [u8; 20] = hello.random[..20].try_into().ok()?;
        let nonce: [u8; 12] = hello.random[20..32].try_into().ok()?;
        let auth_key = derive_auth_key(shared.as_bytes(), &salt);

        let session_id: [u8; 32] = hello.session_id.as_slice().try_into().ok()?;
        let mut aad = hello.raw.clone();
        aad[39..71].fill(0);
        let plaintext = open_session_id(&auth_key, &nonce, &session_id, &aad).ok()?;

        let client_time_secs = u64::from(u32::from_be_bytes([
            plaintext[4],
            plaintext[5],
            plaintext[6],
            plaintext[7],
        ]));
        let client_short_id: [u8; 8] = plaintext[8..16].try_into().ok()?;

        if self.config.max_time_diff_micros != 0 {
            if self.config.max_time_diff_micros < 0 {
                return None;
            }
            let max_diff = Duration::from_micros(self.config.max_time_diff_micros as u64);
            let now = mahoro_common::ntp::now();
            let client_time = UNIX_EPOCH + Duration::from_secs(client_time_secs);
            let diff = now
                .duration_since(client_time)
                .or_else(|_| client_time.duration_since(now))
                .unwrap_or(Duration::MAX);
            if diff > max_diff {
                return None;
            }
        }
        if !self.config.short_ids.contains(&client_short_id) {
            return None;
        }
        Some((hello, auth_key))
    }
}

enum ClientHelloExtract {
    NeedMore,
    Invalid,
    Complete { hello_msg: Vec<u8>, consumed: usize },
}

/// Extracts a (possibly multi-record) ClientHello handshake message from raw TLS record bytes.
fn extract_client_hello(raw: &[u8]) -> ClientHelloExtract {
    let mut pos = 0usize;
    let mut hs_bytes = Vec::new();
    let mut expected_total: Option<usize> = None;

    loop {
        if raw.len() - pos < RECORD_HEADER_LEN {
            return ClientHelloExtract::NeedMore;
        }
        let content_type = raw[pos];
        let major = raw[pos + 1];
        let minor = raw[pos + 2];
        let rec_len = usize::from(u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]));
        if content_type != RECORD_HANDSHAKE
            || major != 0x03
            || minor > 0x04
            || rec_len == 0
            || rec_len > REALITY_SIZE
        {
            return ClientHelloExtract::Invalid;
        }
        if raw.len() - pos < RECORD_HEADER_LEN + rec_len {
            return ClientHelloExtract::NeedMore;
        }
        let rec_payload = &raw[pos + RECORD_HEADER_LEN..pos + RECORD_HEADER_LEN + rec_len];
        pos += RECORD_HEADER_LEN + rec_len;
        hs_bytes.extend_from_slice(rec_payload);
        if hs_bytes.len() > REALITY_SIZE {
            return ClientHelloExtract::Invalid;
        }
        if expected_total.is_none() && hs_bytes.len() >= 4 {
            if hs_bytes[0] != HS_CLIENT_HELLO {
                return ClientHelloExtract::Invalid;
            }
            let body_len = ((usize::from(hs_bytes[1])) << 16)
                | ((usize::from(hs_bytes[2])) << 8)
                | usize::from(hs_bytes[3]);
            let total = 4 + body_len;
            if total > REALITY_SIZE {
                return ClientHelloExtract::Invalid;
            }
            expected_total = Some(total);
        }
        if let Some(total) = expected_total {
            if hs_bytes.len() == total {
                return ClientHelloExtract::Complete {
                    hello_msg: hs_bytes,
                    consumed: pos,
                };
            }
            if hs_bytes.len() > total {
                // Unexpected extra handshake bytes inside the ClientHello record.
                return ClientHelloExtract::Invalid;
            }
        }
    }
}

async fn relay_fallback<C, D>(
    client: C,
    dest: D,
    c2s_prefix: Vec<u8>,
    s2c_prefix: Vec<u8>,
    client_eof: bool,
    upload_limit: RealityLimitFallback,
    download_limit: RealityLimitFallback,
) where
    C: AsyncRead + AsyncWrite + Unpin,
    D: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_rx, mut client_tx) = tokio::io::split(client);
    let (mut dest_rx, mut dest_tx) = tokio::io::split(dest);

    let c2s = async {
        if !c2s_prefix.is_empty() && dest_tx.write_all(&c2s_prefix).await.is_err() {
            return;
        }
        if !client_eof {
            let _ = copy_rate_limited(&mut client_rx, &mut dest_tx, upload_limit).await;
        }
        let _ = dest_tx.shutdown().await;
    };
    let s2c = async {
        if !s2c_prefix.is_empty() && client_tx.write_all(&s2c_prefix).await.is_err() {
            return;
        }
        let _ = copy_rate_limited(&mut dest_rx, &mut client_tx, download_limit).await;
        let _ = client_tx.shutdown().await;
    };
    tokio::join!(c2s, s2c);
}

struct TokenBucket {
    after_remaining: u64,
    bytes_per_sec: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(limit: RealityLimitFallback) -> Option<Self> {
        if limit.bytes_per_sec == 0 {
            return None;
        }
        let burst = limit.burst_bytes_per_sec.max(limit.bytes_per_sec).max(1);
        Some(Self {
            after_remaining: limit.after_bytes,
            bytes_per_sec: limit.bytes_per_sec as f64,
            capacity: burst as f64,
            tokens: burst as f64,
            last_refill: Instant::now(),
        })
    }

    async fn wait(&mut self, bytes: usize) {
        let mut count = bytes as u64;
        if self.after_remaining > 0 {
            if count <= self.after_remaining {
                self.after_remaining -= count;
                return;
            }
            count -= self.after_remaining;
            self.after_remaining = 0;
            self.last_refill = Instant::now();
        }
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.bytes_per_sec).min(self.capacity);
        self.last_refill = now;
        self.tokens -= count as f64;
        if self.tokens < 0.0 {
            let deficit_secs = (-self.tokens) / self.bytes_per_sec;
            let wake = now + Duration::from_secs_f64(deficit_secs);
            sleep_until(wake).await;
            self.tokens = 0.0;
            self.last_refill = Instant::now();
        }
    }
}

async fn copy_rate_limited<R, W>(
    reader: &mut R,
    writer: &mut W,
    limit: RealityLimitFallback,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut bucket = TokenBucket::new(limit);
    let chunk_size = if limit.bytes_per_sec == 0 {
        32 * 1024
    } else {
        (limit.burst_bytes_per_sec.max(limit.bytes_per_sec) as usize).clamp(1024, 32 * 1024)
    };
    let mut buf = vec![0u8; chunk_size];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        if let Some(bucket) = &mut bucket {
            bucket.wait(n).await;
        }
        writer.write_all(&buf[..n]).await?;
    }
}
