//! VMess legacy request timestamps and encrypted headers.

use std::collections::HashMap;
use std::io;
use std::sync::Mutex;
use std::time::Instant;

use aes::Aes128;
use aes::cipher::KeyIvInit;
use cfb_mode::BufDecryptor;
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

use crate::replay::ReplayFilter;

use super::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, AUTH_WINDOW, CMD_MUX, VmessRequestHeader, legacy_header_iv,
    next_alter_id, parse_request_header_body,
};

const REFRESH: u64 = 10;

pub(super) struct LegacyCredentials {
    keys: Vec<(usize, Hmac<Md5>)>,
    started: Instant,
    index: Mutex<LegacyIndex>,
    replay: Mutex<ReplayFilter>,
}

#[derive(Default)]
struct LegacyIndex {
    generation: Option<u64>,
    tokens: HashMap<[u8; 16], (usize, u64)>,
}

impl LegacyCredentials {
    pub(super) fn new(users: impl IntoIterator<Item = (Uuid, usize)>) -> Option<Self> {
        let mut keys = Vec::new();
        for (user, (mut id, count)) in users.into_iter().enumerate() {
            for _ in 0..count {
                id = Uuid::from_bytes(next_alter_id(id));
                let key = <Hmac<Md5> as KeyInit>::new_from_slice(id.as_bytes())
                    .expect("16-byte HMAC key");
                keys.push((user, key));
            }
        }
        (!keys.is_empty()).then(|| Self {
            keys,
            started: Instant::now(),
            index: Mutex::default(),
            replay: Mutex::new(ReplayFilter::new(AUTH_WINDOW * 2)),
        })
    }

    pub(super) fn find(&self, auth: &[u8; 16], now: u64) -> Option<(usize, u64)> {
        self.find_at(auth, now, self.started.elapsed().as_secs())
    }

    fn find_at(&self, auth: &[u8; 16], now: u64, elapsed: u64) -> Option<(usize, u64)> {
        let generation = elapsed / REFRESH;
        let mut index = self.index.lock().unwrap();
        if index.generation.is_none_or(|current| current < generation) {
            let tick = now.saturating_sub(elapsed % REFRESH);
            // The reference uses a wider look-back until the first key refresh.
            let window = AUTH_WINDOW.as_secs();
            let back = if generation == 0 { window } else { REFRESH };
            let range = tick.saturating_sub(back)..=tick.saturating_add(window);
            index.tokens.clear();
            for (user, key) in &self.keys {
                for timestamp in range.clone() {
                    let mut mac = key.clone();
                    mac.update(&timestamp.to_be_bytes());
                    let token = mac.finalize().into_bytes().into();
                    index.tokens.insert(token, (*user, timestamp));
                }
            }
            index.generation = Some(generation);
        }
        index.tokens.get(auth).copied()
    }

    pub(super) fn check_request(&self, request: &VmessRequestHeader) -> io::Result<()> {
        // Separate connections can share a timestamp credential. Track the request
        // key and IV for the full span of timestamps accepted by the listener.
        let key = [request.data_key, request.data_iv];
        if self
            .replay
            .lock()
            .unwrap()
            .check(key.as_flattened(), Instant::now())
        {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "replayed VMess legacy request",
        ))
    }
}

pub(super) async fn read_request(
    io: &mut (impl AsyncRead + Unpin),
    command_key: &[u8; 16],
    timestamp: u64,
) -> io::Result<VmessRequestHeader> {
    let iv = legacy_header_iv(timestamp.to_be_bytes());
    let mut cipher = BufDecryptor::<Aes128>::new(command_key.into(), &iv.into());
    let mut header = vec![0; 38];
    io.read_exact(&mut header).await?;
    cipher.decrypt(&mut header);

    if header[37] != CMD_MUX {
        let mut address = [0; 3];
        io.read_exact(&mut address).await?;
        cipher.decrypt(&mut address);
        header.extend_from_slice(&address);
        let length = match address[2] {
            ATYP_IPV4 => 4,
            ATYP_IPV6 => 16,
            ATYP_DOMAIN => {
                let mut size = [io.read_u8().await?];
                cipher.decrypt(&mut size);
                header.push(size[0]);
                usize::from(size[0])
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown VMess address type",
                ));
            }
        };
        let start = header.len();
        header.resize(start + length, 0);
        io.read_exact(&mut header[start..]).await?;
        cipher.decrypt(&mut header[start..]);
    }

    let start = header.len();
    header.resize(start + usize::from(header[35] >> 4) + 4, 0);
    io.read_exact(&mut header[start..]).await?;
    cipher.decrypt(&mut header[start..]);
    parse_request_header_body(&header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks5::SocksAddr;
    use crate::vmess::VmessSecurity;

    fn token(uuid: Uuid, timestamp: u64) -> [u8; 16] {
        let mut mac = <Hmac<Md5> as KeyInit>::new_from_slice(uuid.as_bytes()).unwrap();
        mac.update(&timestamp.to_be_bytes());
        mac.finalize().into_bytes().into()
    }

    #[test]
    fn accepts_every_alter_id_and_rotates_the_timestamp_window() {
        let uuid = Uuid::from_bytes([17; 16]);
        let first = Uuid::from_bytes(next_alter_id(uuid));
        let second = Uuid::from_bytes(next_alter_id(first));
        let legacy = LegacyCredentials::new([(uuid, 2)]).unwrap();
        let now = 1_000;
        let old = token(first, now - 100);
        assert_eq!(legacy.find_at(&old, now, 0), Some((0, now - 100)));
        assert_eq!(legacy.find_at(&token(second, now), now, 0), Some((0, now)));

        assert_eq!(legacy.find_at(&old, now + 11, 11), None);
        assert_eq!(
            legacy.find_at(&token(second, now + 11), now + 11, 11),
            Some((0, now + 11))
        );
    }

    #[test]
    fn rejects_the_same_request_key_and_iv() {
        let legacy = LegacyCredentials::new([(Uuid::from_bytes([17; 16]), 1)]).unwrap();
        let mut request = VmessRequestHeader {
            data_iv: [1; 16],
            data_key: [2; 16],
            resp_v: 3,
            security: VmessSecurity::Aes128Gcm,
            options: 0,
            command: CMD_MUX,
            target: SocksAddr::from_socket_addr("127.0.0.1:1".parse().unwrap()),
        };
        legacy.check_request(&request).unwrap();
        assert_eq!(
            legacy.check_request(&request).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        request.data_iv[0] = 4;
        legacy.check_request(&request).unwrap();
    }
}
