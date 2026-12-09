//! Authentication and request decoding for VMess listeners.

use std::io;
use std::sync::Mutex;
use std::time::{Instant, UNIX_EPOCH};

use aes::Aes128;
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

use crate::replay::ReplayFilter;

use super::{
    AUTH_WINDOW, CMD_MUX, CMD_TCP, CMD_UDP, TAG_SIZE, VmessRequestHeader, VmessStream,
    aead_request_length, auth_id_cipher, command_key, decode_request_fields, decrypt_auth_id,
    legacy, open_aead_request_payload,
};

struct UserKey {
    command: [u8; 16],
    auth_id: Aes128,
}

pub struct VmessServer {
    keys: Vec<UserKey>,
    replay: Mutex<ReplayFilter>,
    legacy: Option<legacy::LegacyCredentials>,
}

impl VmessServer {
    pub fn new(uuids: impl IntoIterator<Item = [u8; 16]>) -> Self {
        Self::with_alter_ids(uuids.into_iter().map(|uuid| (uuid, 0)))
    }

    pub fn with_alter_ids(users: impl IntoIterator<Item = ([u8; 16], usize)>) -> Self {
        let users: Vec<_> = users
            .into_iter()
            .map(|(uuid, count)| (Uuid::from_bytes(uuid), count))
            .collect();
        let keys = users
            .iter()
            .map(|&(uuid, _)| {
                let command = command_key(uuid);
                UserKey {
                    auth_id: auth_id_cipher(&command),
                    command,
                }
            })
            .collect();
        Self {
            keys,
            replay: Mutex::new(ReplayFilter::new(AUTH_WINDOW)),
            legacy: legacy::LegacyCredentials::new(users),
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
        let (user, legacy_auth) = self.authenticate(auth_id)?;
        let key = &self.keys[user].command;

        let request = if let Some((legacy, timestamp)) = legacy_auth {
            let request = legacy::read_request(&mut io, key, timestamp).await?;
            legacy.check_request(&request)?;
            request
        } else {
            io.read_exact(&mut prefix[16..]).await?;
            let length = aead_request_length(key, &prefix)?;
            let mut payload = vec![0; length + TAG_SIZE];
            io.read_exact(&mut payload).await?;
            let header = open_aead_request_payload(key, &prefix, &payload)?;
            // The AEAD tag authenticates the entire header. The reference consumes
            // the trailing legacy checksum without checking it on this path.
            let (fields, _) = header
                .split_last_chunk::<4>()
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            decode_request_fields(fields)?
        };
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
        let stream = VmessStream::server_stream(io, &request, Vec::new(), legacy_auth.is_some());
        Ok((user, request, stream))
    }

    fn authenticate(
        &self,
        auth_id: &[u8; 16],
    ) -> io::Result<(usize, Option<(&legacy::LegacyCredentials, u64)>)> {
        let now = mahoro_common::ntp::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let aead = self.keys.iter().enumerate().find_map(|(index, key)| {
            decrypt_auth_id(&key.auth_id, auth_id).map(|decoded| (index, decoded))
        });
        if let Some((index, decoded)) = aead {
            let timestamp = i64::from_be_bytes(decoded[..8].try_into().expect("8-byte timestamp"));
            if now.abs_diff(timestamp.unsigned_abs()) > AUTH_WINDOW.as_secs() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "expired VMess AuthID",
                ));
            }
            self.check_replay(&decoded)?;
            return Ok((index, None));
        }
        self.legacy
            .as_ref()
            .and_then(|legacy| {
                let (index, timestamp) = legacy.find(auth_id, now)?;
                Some((index, Some((legacy, timestamp))))
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown VMess AuthID"))
    }

    fn check_replay(&self, key: &[u8]) -> io::Result<()> {
        if !self.replay.lock().unwrap().check(key, Instant::now()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "replayed VMess AuthID",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmess::create_auth_id;

    #[test]
    fn rejects_expired_and_reused_ids_for_known_users() {
        let uuid = Uuid::from_bytes([42; 16]);
        let server = VmessServer::new([*uuid.as_bytes()]);
        let now = mahoro_common::ntp::now()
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
