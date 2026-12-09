//! Authentication and request decoding for the VMess AEAD listener.

use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::Aes128;
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

use crate::replay::ReplayFilter;

use super::{
    CMD_MUX, CMD_TCP, CMD_UDP, TAG_SIZE, VmessRequestHeader, VmessStream, aead_request_length,
    auth_id_cipher, command_key, decode_request_fields, decrypt_auth_id, open_aead_request_payload,
};

const AUTH_WINDOW: Duration = Duration::from_secs(120);

struct UserKey {
    command: [u8; 16],
    auth_id: Aes128,
}

pub struct VmessAeadServer {
    keys: Vec<UserKey>,
    replay: Mutex<ReplayFilter>,
}

impl VmessAeadServer {
    pub fn new(uuids: impl IntoIterator<Item = [u8; 16]>) -> Self {
        let keys = uuids
            .into_iter()
            .map(|uuid| {
                let command = command_key(Uuid::from_bytes(uuid));
                UserKey {
                    auth_id: auth_id_cipher(&command),
                    command,
                }
            })
            .collect();
        Self {
            keys,
            replay: Mutex::new(ReplayFilter::new(AUTH_WINDOW)),
        }
    }

    /// Accepts a request and reports the authenticated index in the listener's user list.
    pub async fn accept<IO: AsyncRead + Unpin>(
        &self,
        mut io: IO,
    ) -> io::Result<(usize, VmessRequestHeader, VmessStream<IO>)> {
        let mut prefix = [0; 42];
        io.read_exact(&mut prefix[..16]).await?;
        let auth_id = prefix.first_chunk::<16>().expect("16-byte AuthID");
        let (user, key) = self.authenticate(auth_id)?;

        io.read_exact(&mut prefix[16..]).await?;
        let length = aead_request_length(&key.command, &prefix)?;
        let mut payload = vec![0; length + TAG_SIZE];
        io.read_exact(&mut payload).await?;
        let header = open_aead_request_payload(&key.command, &prefix, &payload)?;
        // The AEAD tag authenticates the entire header. The reference consumes the
        // trailing legacy checksum without checking its value on this path.
        let (fields, _) = header
            .split_last_chunk::<4>()
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        let request = decode_request_fields(fields)?;
        match request.command {
            CMD_UDP if request.options == 0 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "bad VMess packet connection",
                ));
            }
            CMD_TCP | CMD_UDP | CMD_MUX => {}
            command => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown VMess command: {command}"),
                ));
            }
        }
        let stream = VmessStream::server_from_parsed(io, &request, Vec::new());
        Ok((user, request, stream))
    }

    fn authenticate(&self, auth_id: &[u8; 16]) -> io::Result<(usize, &UserKey)> {
        let (index, key, decoded) = self
            .keys
            .iter()
            .enumerate()
            .find_map(|(index, key)| {
                decrypt_auth_id(&key.auth_id, auth_id).map(|decoded| (index, key, decoded))
            })
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::PermissionDenied, "unknown VMess AuthID")
            })?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let timestamp = i64::from_be_bytes(decoded[..8].try_into().expect("8-byte timestamp"));
        if now.as_secs().abs_diff(timestamp.unsigned_abs()) > AUTH_WINDOW.as_secs() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "expired VMess AuthID",
            ));
        }
        if !self.replay.lock().unwrap().check(&decoded, Instant::now()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "replayed VMess AuthID",
            ));
        }
        Ok((index, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmess::create_auth_id;

    #[test]
    fn rejects_expired_and_reused_ids_for_known_users() {
        let uuid = Uuid::from_bytes([42; 16]);
        let server = VmessAeadServer::new([*uuid.as_bytes()]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let key = command_key(uuid);
        let expired = create_auth_id(&key, now - 121);
        let fresh = create_auth_id(&key, now);

        assert_eq!(
            server.authenticate(&expired).err().unwrap().to_string(),
            "expired VMess AuthID"
        );
        assert!(server.authenticate(&fresh).is_ok());
        assert_eq!(
            server.authenticate(&fresh).err().unwrap().to_string(),
            "replayed VMess AuthID"
        );
    }
}
