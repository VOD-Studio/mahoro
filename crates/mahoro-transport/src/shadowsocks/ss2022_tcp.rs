//! Shadowsocks 2022 TCP server handshake and listener-local replay tracking.

use std::collections::HashMap;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::alphabet::STANDARD;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::replay::ReplayFilter;

use super::{
    AeadInstance, AesHeaderCipher, MAX_NONCE_SIZE, ReadState, SS2022_IDENTITY_KEY,
    SS2022_TIMESTAMP_TOLERANCE, SocksAddr, Ss2022UdpServer, SsCipherKind, SsStream, TAG_SIZE,
    derive_2022_key, increment_nonce_le, unix_timestamp,
};

const IDENTITY_LEN: usize = 16;
const REQUEST_FIXED_LEN: usize = 11;
const REPLAY_TIMEOUT: Duration = Duration::from_secs(60);
const PSK_BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

pub struct Ss2022TcpServer {
    kind: SsCipherKind,
    key: Vec<u8>,
    users: HashMap<[u8; IDENTITY_LEN], (usize, Vec<u8>)>,
    replay: Mutex<ReplayFilter>,
}

impl Ss2022TcpServer {
    pub fn new<'a>(
        kind: SsCipherKind,
        password: &[u8],
        passwords: impl ExactSizeIterator<Item = &'a str>,
    ) -> Result<Self, String> {
        if !kind.is_ss2022() {
            return Err("expected a Shadowsocks 2022 cipher".to_owned());
        }
        if password.is_empty() {
            return Err("missing psk".to_owned());
        }
        let key_len = kind.key_len();
        let key = decode_key(password, key_len)?;
        if passwords.len() != 0 && !kind.supports_ss2022_identities() {
            let method = match kind {
                SsCipherKind::Blake3Chacha8Poly1305 => "2022-blake3-chacha8-poly1305",
                _ => "2022-blake3-chacha20-poly1305",
            };
            return Err(format!(
                "shadowsocks: users is not supported for method: {method}"
            ));
        }
        let mut users = HashMap::new();
        for (index, password) in passwords.enumerate() {
            if password.is_empty() {
                return Err("missing password".to_owned());
            }
            let key = decode_key(password.as_bytes(), key_len)?;
            let hash = blake3::hash(&key);
            users.insert(
                hash.as_bytes()[..IDENTITY_LEN].try_into().unwrap(),
                (index, key),
            );
        }
        Ok(Self {
            kind,
            key,
            users,
            replay: Mutex::new(ReplayFilter::new(REPLAY_TIMEOUT)),
        })
    }

    pub fn udp_server(&self) -> Ss2022UdpServer {
        Ss2022UdpServer::new(
            self.kind,
            &self.key,
            self.users
                .iter()
                .map(|(hash, (index, key))| (*hash, *index, key.as_slice())),
        )
    }

    /// Authenticates the opening request and returns its stream, destination, and user index.
    pub async fn accept<IO: AsyncRead + Unpin>(
        &self,
        mut io: IO,
    ) -> io::Result<(SsStream<IO>, SocksAddr, Option<usize>)> {
        let salt_len = self.kind.key_len();
        let identity_len = if self.users.is_empty() {
            0
        } else {
            IDENTITY_LEN
        };
        let mut request = vec![0; salt_len + identity_len + REQUEST_FIXED_LEN + TAG_SIZE];
        // The first read must contain the entire fixed preface, as in the Go service.
        if io.read(&mut request).await? != request.len() {
            return Err(invalid("incomplete Shadowsocks 2022 request header"));
        }
        let (salt, preface) = request.split_at_mut(salt_len);
        if !self
            .replay
            .lock()
            .expect("Shadowsocks TCP replay filter")
            .check(salt, Instant::now())
        {
            return Err(invalid("reused Shadowsocks 2022 request salt"));
        }

        let (identity, header) = preface.split_at_mut(identity_len);
        let (index, key) = if self.users.is_empty() {
            (None, &self.key)
        } else {
            let identity_key = derive_2022_key(SS2022_IDENTITY_KEY, &self.key, salt);
            let user_hash =
                AesHeaderCipher::new(&identity_key).decrypt(identity.try_into().unwrap());
            let (index, key) = self
                .users
                .get(&user_hash)
                .ok_or_else(|| invalid("unknown Shadowsocks 2022 identity"))?;
            (Some(*index), key)
        };
        let aead = AeadInstance::new(self.kind, &self.kind.derive_subkey(key, salt));
        let mut nonce = [0; MAX_NONCE_SIZE];
        aead.open_in_place(&nonce, header)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let timestamp = u64::from_be_bytes(header[1..9].try_into().unwrap());
        if header[0] != 0 || timestamp.abs_diff(unix_timestamp()?) > SS2022_TIMESTAMP_TOLERANCE {
            return Err(invalid("invalid Shadowsocks 2022 request header"));
        }

        increment_nonce_le(&mut nonce);
        let length = u16::from_be_bytes(header[9..11].try_into().unwrap());
        let mut body = vec![0; usize::from(length) + TAG_SIZE];
        io.read_exact(&mut body).await?;
        let plain_len = aead
            .open_in_place(&nonce, &mut body)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let plain = &body[..plain_len];
        let (target, end) = SocksAddr::decode_slice(plain)?;
        let padding_len = plain
            .get(end..end + 2)
            .ok_or_else(|| invalid("missing Shadowsocks 2022 padding length"))?;
        let padding = usize::from(u16::from_be_bytes(padding_len.try_into().unwrap()));
        let payload_start = end + 2 + padding;
        let payload = plain
            .get(payload_start..)
            .ok_or_else(|| invalid("invalid Shadowsocks 2022 padding"))?;
        if padding == 0 && payload.is_empty() {
            return Err(invalid("missing Shadowsocks 2022 padding and payload"));
        }

        increment_nonce_le(&mut nonce);
        let mut stream = SsStream::new(io, self.kind, key.clone());
        stream.read_state = ReadState::Records {
            aead,
            nonce,
            payload_len: None,
        };
        if !payload.is_empty() {
            stream.verified = payload_start..plain_len;
            stream.read_raw = body;
        }
        stream.response_request_salt = Some(salt.to_vec());
        Ok((stream, target, index))
    }
}

fn decode_key(password: &[u8], key_len: usize) -> Result<Vec<u8>, String> {
    let password: Vec<_> = password
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
    let key = PSK_BASE64
        .decode(password)
        .map_err(|error| format!("decode psk: {error}"))?;
    match key.len().cmp(&key_len) {
        std::cmp::Ordering::Less => Err("bad key".to_owned()),
        std::cmp::Ordering::Equal => Ok(key),
        std::cmp::Ordering::Greater => Ok(Sha256::digest(key)[..key_len].to_vec()),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn partial_request_payload_precedes_a_maximum_size_record() {
        use base64::Engine as _;

        let kind = SsCipherKind::Blake3Aes128Gcm;
        let key = [0x33; 16];
        let server =
            Ss2022TcpServer::new(kind, PSK_BASE64.encode(key).as_bytes(), [].into_iter()).unwrap();
        let target = SocksAddr::parse_host_port("127.0.0.1", 8080);
        let mut request = target.to_bytes().unwrap();
        request.extend_from_slice(b"\0\x01\xfffirst");
        let mut header = [0; REQUEST_FIXED_LEN];
        header[1..9].copy_from_slice(&unix_timestamp().unwrap().to_be_bytes());
        header[9..].copy_from_slice(&(request.len() as u16).to_be_bytes());
        let mut wire = vec![0x44; 16];
        let cipher = AeadInstance::new(kind, &kind.derive_subkey(&key, &wire));
        let mut nonce = [0; MAX_NONCE_SIZE];
        let payload = vec![0x5a; usize::from(u16::MAX)];
        for part in [
            header.as_slice(),
            &request,
            &u16::MAX.to_be_bytes(),
            &payload,
        ] {
            cipher.seal_into(&nonce, part, &mut wire);
            increment_nonce_le(&mut nonce);
        }

        let (mut reader, address, _) = server.accept(wire.as_slice()).await.unwrap();
        assert_eq!(address, target);
        assert_eq!(reader.read_u8().await.unwrap(), b'f');
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(&rest[..4], b"irst");
        assert_eq!(&rest[4..], &payload);
    }

    #[test]
    fn rejected_duplicates_do_not_extend_the_salt_lifetime() {
        let mut replay = ReplayFilter::new(REPLAY_TIMEOUT);
        let start = Instant::now();
        let salt = [0x5a; 16];
        assert!(replay.check(&salt, start));
        assert!(!replay.check(&salt, start + REPLAY_TIMEOUT));
        let expired = start + REPLAY_TIMEOUT + Duration::from_millis(1);
        assert!(replay.check(&salt, expired));
        assert!(!replay.check(&salt, expired));
    }
}
