//! SSH direct-tcpip outbound with explicit host key verification.

use std::borrow::Cow;
use std::io;
use std::path::Path;
use std::sync::Arc;

use mahoro_common::metadata::Metadata;
use mahoro_common::safe_path::SafePath;
use mahoro_common::structure::StructureDecoder;
use mahoro_net::dialer::DEFAULT_TCP_TIMEOUT;
use russh::client;
use russh::keys::{
    Algorithm, EcdsaCurve, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
    decode_secret_key,
    ssh_key::{Cipher, Kdf},
};
use tokio::sync::Mutex;
use tokio::time::timeout;

use super::dial_server_transport;
use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, ProxyAdapter, ProxyType,
    with_remote_ip,
};

const MAX_OPENSSH_BCRYPT_ROUNDS: u32 = 64;
const KEY_ALGORITHMS: [Algorithm; 3] = [
    Algorithm::MlDsa44Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ed25519,
];

struct HostPins(Arc<[PublicKey]>);

impl client::Handler for HostPins {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(matches!(key, PublicKeyOrCertificate::PublicKey { key, .. }
            if self.0.iter().any(|pin| pin.key_data() == key.key_data())))
    }
}

type Session = (Arc<client::Handle<HostPins>>, Option<std::net::IpAddr>);

pub(super) struct Ssh {
    name: String,
    server: String,
    port: u16,
    profile: Profile,
    config: Arc<client::Config>,
    session: Mutex<Option<Session>>,
    delays: DelayStore,
}

struct Profile {
    username: String,
    password: String,
    identity: Option<Arc<PrivateKey>>,
    host_keys: Arc<[PublicKey]>,
}

impl Profile {
    fn parse(
        fields: &StructureDecoder<'_>,
        home: Option<&Path>,
        provider_name: Option<&str>,
    ) -> Result<(Self, Vec<Algorithm>), String> {
        let text = |key| {
            fields
                .get_string_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        let list = |key| {
            fields
                .get_string_slice_opt(key)
                .map(Option::unwrap_or_default)
                .map_err(|error| error.to_string())
        };
        if !text("interface-name")?.is_empty() {
            return Err("interface-name is unsupported in this SSH profile".to_owned());
        }
        let mark = fields
            .get_i64_opt("routing-mark")
            .map_err(|error| error.to_string())?;
        if mark.unwrap_or_default() != 0 {
            return Err("nonzero routing-mark is unsupported in this SSH profile".to_owned());
        }
        if !matches!(text("ip-version")?.as_str(), "" | "dual") {
            return Err("ip-version must be dual in this SSH profile".to_owned());
        }
        let passphrase = text("private-key-passphrase")?;
        if provider_name.is_some() && !passphrase.is_empty() {
            return Err("SSH private-key-passphrase requires a top-level named proxy".to_owned());
        }

        let host_keys = list("host-key")?
            .iter()
            .map(|value| {
                PublicKey::from_openssh(value).map_err(|error| format!("SSH host key: {error}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if host_keys.is_empty() {
            return Err("SSH requires at least one pinned host key".to_owned());
        }
        if host_keys
            .iter()
            .any(|key| !KEY_ALGORITHMS.contains(&key.algorithm()))
        {
            return Err(
                "this SSH profile supports ssh-mldsa44-ed25519, ssh-ed25519 and ecdsa-sha2-nistp256 host keys"
                    .to_owned(),
            );
        }

        let names = list("host-key-algorithms")?;
        let host_key_algorithms = if names.is_empty() {
            KEY_ALGORITHMS
                .into_iter()
                .filter(|algorithm| host_keys.iter().any(|key| key.algorithm() == *algorithm))
                .collect()
        } else {
            names.iter()
                .map(|name| {
                    KEY_ALGORITHMS
                        .into_iter()
                        .find(|algorithm| algorithm.as_str() == name)
                        .ok_or_else(|| {
                            "this SSH profile supports ssh-mldsa44-ed25519, ssh-ed25519 and ecdsa-sha2-nistp256 host-key algorithms"
                                .to_owned()
                        })
                })
                .collect::<Result<_, _>>()?
        };
        let configured = text("private-key")?;
        let has_identity = !configured.is_empty();
        let material = if !has_identity {
            None
        } else if configured.contains("PRIVATE KEY") {
            Some(configured)
        } else {
            home.map(|home| {
                let path = SafePath::new(home, Path::new(&configured))?.checked_path()?;
                std::fs::read_to_string(path).map_err(|error| format!("SSH private key: {error}"))
            })
            .transpose()?
        };
        let identity = material
            .map(|pem| {
                let key = load_identity(&pem, &passphrase)?;
                if !KEY_ALGORITHMS.contains(&key.algorithm()) {
                    return Err("this SSH profile supports ssh-mldsa44-ed25519, ssh-ed25519 and ecdsa-sha2-nistp256 private keys".to_owned());
                }
                Ok(Arc::new(key))
            })
            .transpose()?;
        let password = text("password")?;
        if !has_identity && password.is_empty() {
            return Err("this SSH profile requires a password or private key".to_owned());
        }

        Ok((
            Self {
                username: text("username")?,
                password,
                identity,
                host_keys: host_keys.into(),
            },
            host_key_algorithms,
        ))
    }
}

pub(super) fn validate(fields: &StructureDecoder<'_>, home: Option<&Path>) -> Result<(), String> {
    Profile::parse(fields, home, None).map(drop)
}

impl Ssh {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
        home: &Path,
        provider_name: Option<&str>,
    ) -> Result<Self, String> {
        let (profile, host_key_algorithms) = Profile::parse(fields, Some(home), provider_name)?;
        let mut config = client::Config::default();
        config.preferred.key = Cow::Owned(host_key_algorithms);
        Ok(Self {
            name,
            server,
            port,
            profile,
            config: Arc::new(config),
            session: Mutex::new(None),
            delays: DelayStore::default(),
        })
    }

    async fn session(&self, ctx: &DialContext) -> io::Result<Session> {
        let mut cached = self.session.lock().await;
        if let Some((handle, peer)) = cached.as_ref()
            && !handle.is_closed()
        {
            return Ok((handle.clone(), *peer));
        }
        let context = ctx.without_brutal_socket();
        let connection = timeout(DEFAULT_TCP_TIMEOUT, async {
            let (stream, peer) =
                dial_server_transport(&self.server, self.port, None, false, &context).await?;
            let mut handle = client::connect_stream(
                self.config.clone(),
                stream,
                HostPins(self.profile.host_keys.clone()),
            )
            .await
            .map_err(io::Error::other)?;
            let mut accepted = false;
            if let Some(key) = &self.profile.identity {
                accepted = handle
                    .authenticate_publickey(
                        self.profile.username.clone(),
                        PrivateKeyWithHashAlg::new(key.clone(), None),
                    )
                    .await
                    .map_err(io::Error::other)?
                    .success();
            }
            if !accepted && !self.profile.password.is_empty() {
                accepted = handle
                    .authenticate_password(
                        self.profile.username.clone(),
                        self.profile.password.clone(),
                    )
                    .await
                    .map_err(io::Error::other)?
                    .success();
            }
            if !accepted {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SSH authentication failed",
                ));
            }
            Ok((Arc::new(handle), peer))
        })
        .await??;
        *cached = Some(connection.clone());
        Ok(connection)
    }
}

fn load_identity(pem: &str, passphrase: &str) -> Result<PrivateKey, String> {
    if pem.trim_start().starts_with("PuTTY-User-Key-File-") {
        return Err("PuTTY private keys are unsupported in this SSH profile".to_owned());
    }
    if passphrase.is_empty() {
        return decode_secret_key(pem, None).map_err(|error| format!("SSH private key: {error}"));
    }

    let encrypted =
        PrivateKey::from_openssh(pem).map_err(|error| format!("SSH private key: {error}"))?;
    if !encrypted.is_encrypted() {
        return Err("SSH private key is not password protected".to_owned());
    }
    if encrypted.algorithm() != Algorithm::Ed25519 {
        return Err("this SSH profile supports only ssh-ed25519 encrypted private keys".to_owned());
    }
    if !matches!(encrypted.cipher(), Cipher::Aes256Ctr | Cipher::Aes256Cbc) {
        return Err("SSH encrypted private keys require AES-256-CTR or AES-256-CBC".to_owned());
    }
    let Kdf::Bcrypt { rounds, .. } = encrypted.kdf() else {
        return Err("SSH encrypted private keys require the bcrypt KDF".to_owned());
    };
    validate_openssh_bcrypt_rounds(*rounds)?;
    encrypted
        .decrypt(passphrase)
        .map_err(|_| "SSH private key decryption failed".to_owned())
}

fn validate_openssh_bcrypt_rounds(rounds: u32) -> Result<(), String> {
    if (1..=MAX_OPENSSH_BCRYPT_ROUNDS).contains(&rounds) {
        Ok(())
    } else {
        Err(format!(
            "SSH encrypted private keys require 1 to {MAX_OPENSSH_BCRYPT_ROUNDS} bcrypt rounds"
        ))
    }
}

impl ProxyAdapter for Ssh {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Ssh
    }

    fn support_udp(&self) -> bool {
        false
    }

    fn dial_tcp<'a>(
        &'a self,
        metadata: &'a Metadata,
        ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async move {
            let (handle, peer) = self.session(ctx).await?;
            let channel = handle
                .channel_open_direct_tcpip(
                    metadata.host_or_ip(),
                    u32::from(metadata.dst_port),
                    "0.0.0.0",
                    0,
                )
                .await
                .map_err(io::Error::other)?;
            Ok(with_remote_ip(Box::new(channel.into_stream()), peer))
        })
    }

    fn record_delay(&self, delay_ms: u16) {
        self.delays.push(delay_ms);
    }

    fn delay_history(&self) -> Vec<DelayHistory> {
        self.delays.history()
    }

    fn delay_store(&self) -> Option<&DelayStore> {
        Some(&self.delays)
    }
}

#[cfg(test)]
mod tests {
    use indexmap::IndexMap;
    use mahoro_common::structure::{DynValue, StructureDecoder};
    use russh::keys::{Algorithm, PrivateKey, ssh_key::LineEnding};

    use super::{MAX_OPENSSH_BCRYPT_ROUNDS, Profile, validate_openssh_bcrypt_rounds};

    #[test]
    fn rejects_bcrypt_round_counts_outside_profile_without_deriving() {
        for rounds in [1, 32, MAX_OPENSSH_BCRYPT_ROUNDS] {
            assert_eq!(validate_openssh_bcrypt_rounds(rounds), Ok(()));
        }
        for rounds in [0, MAX_OPENSSH_BCRYPT_ROUNDS + 1] {
            assert_eq!(
                validate_openssh_bcrypt_rounds(rounds)
                    .as_ref()
                    .map_err(String::as_str),
                Err("SSH encrypted private keys require 1 to 64 bcrypt rounds"),
            );
        }
    }

    #[test]
    fn accepts_mldsa44_ed25519_host_keys_algorithms_and_private_keys() {
        let mut rng = rand::rng();
        let host_key = PrivateKey::random(&mut rng, Algorithm::MlDsa44Ed25519).unwrap();
        let client_key = PrivateKey::random(&mut rng, Algorithm::MlDsa44Ed25519).unwrap();
        let host_pub = host_key.public_key().to_openssh().unwrap();
        let client_pem = client_key.to_openssh(LineEnding::LF).unwrap().to_string();

        let map = IndexMap::from([
            ("username".to_owned(), DynValue::String("alice".into())),
            ("private-key".to_owned(), DynValue::String(client_pem)),
            (
                "host-key".to_owned(),
                DynValue::Seq(vec![DynValue::String(host_pub)]),
            ),
            (
                "host-key-algorithms".to_owned(),
                DynValue::Seq(vec![DynValue::String("ssh-mldsa44-ed25519".into())]),
            ),
        ]);
        let fields = StructureDecoder::new_proxy_or_inbound(&map);
        let (profile, algorithms) = Profile::parse(&fields, None, None).unwrap();
        assert_eq!(algorithms, [Algorithm::MlDsa44Ed25519]);
        assert_eq!(profile.host_keys[0].algorithm(), Algorithm::MlDsa44Ed25519);
        assert_eq!(
            profile.identity.as_ref().unwrap().algorithm(),
            Algorithm::MlDsa44Ed25519
        );
    }
}
