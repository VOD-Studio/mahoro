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
    Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
    decode_secret_key,
};
use tokio::sync::Mutex;
use tokio::time::timeout;

use super::dial_server_transport;
use crate::adapter::{
    BoxFuture, BoxedStream, DelayHistory, DelayStore, DialContext, ProxyAdapter, ProxyType,
    with_remote_ip,
};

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
    fn parse(fields: &StructureDecoder<'_>, home: Option<&Path>) -> Result<Self, String> {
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
        if !text("private-key-passphrase")?.is_empty() {
            return Err("private-key-passphrase is unsupported in this SSH profile".to_owned());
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
            .any(|key| key.algorithm() != Algorithm::Ed25519)
        {
            return Err("this SSH profile supports ssh-ed25519 host keys".to_owned());
        }

        let names = list("host-key-algorithms")?;
        if names.iter().any(|name| name != "ssh-ed25519") {
            return Err("this SSH profile supports the ssh-ed25519 host-key algorithm".to_owned());
        }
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
                let key = decode_secret_key(&pem, None)
                    .map_err(|error| format!("SSH private key: {error}"))?;
                if key.algorithm() != Algorithm::Ed25519 {
                    return Err("this SSH profile supports ssh-ed25519 private keys".to_owned());
                }
                Ok(Arc::new(key))
            })
            .transpose()?;
        let password = text("password")?;
        if !has_identity && password.is_empty() {
            return Err("this SSH profile requires a password or private key".to_owned());
        }

        Ok(Self {
            username: text("username")?,
            password,
            identity,
            host_keys: host_keys.into(),
        })
    }
}

pub(super) fn validate(fields: &StructureDecoder<'_>, home: Option<&Path>) -> Result<(), String> {
    Profile::parse(fields, home).map(drop)
}

impl Ssh {
    pub(super) fn from_config(
        name: String,
        server: String,
        port: u16,
        fields: &StructureDecoder<'_>,
        home: &Path,
    ) -> Result<Self, String> {
        let profile = Profile::parse(fields, Some(home))?;
        let mut config = client::Config::default();
        config.preferred.key = Cow::Borrowed(&[Algorithm::Ed25519]);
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
